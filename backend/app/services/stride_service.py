from __future__ import annotations

from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.errors import ApiError
from app.engines.common import STRIDE_ORDER, max_severity
from app.knowledge import guided_prompts
from app.models import STRIDE_CATEGORIES, STRIDE_TARGET_TYPES, EvidenceAttachment, Project, StrideAssessment, User
from app.services.analysis_service import analyze_project
from app.services.audit_service import write_audit
from app.services.evidence_service import serialize_evidence
from app.services.ingest_service import ensure_project_writable


def _prompt_element(kind: str) -> str:
    upper = str(kind or "").upper()
    if upper == "DATA_STORE":
        return "DATA_STORE"
    if upper == "EXTERNAL_ENTITY":
        return "EXTERNAL_ENTITY"
    return "PROCESS"


def build_stride_matrix(session: Session, project: Project) -> dict[str, Any]:
    analysis = analyze_project(session, project)
    raw = analysis["raw"]
    findings = raw["findings"]
    verif_by_ref = {v["finding_ref_id"]: v for v in raw["verifications"]}
    manual_rows = session.scalars(select(StrideAssessment).where(StrideAssessment.project_id == project.id)).all()
    manual_map = {(row.target_type, row.target_key, row.stride_category): row for row in manual_rows}
    evidence_by_stride: dict[str, list[dict[str, Any]]] = {}
    for evidence in session.scalars(
        select(EvidenceAttachment).where(EvidenceAttachment.project_id == project.id).order_by(EvidenceAttachment.created_at.desc())
    ).all():
        if evidence.stride_assessment_id:
            evidence_by_stride.setdefault(str(evidence.stride_assessment_id), []).append(serialize_evidence(evidence))
    prompts = guided_prompts()

    findings_by_asset: dict[str, list[dict[str, Any]]] = {}
    for finding in findings:
        findings_by_asset.setdefault(str(finding["asset_key"]), []).append(finding)

    def finding_item(finding: dict[str, Any]) -> dict[str, Any]:
        verification = verif_by_ref.get(finding["finding_ref_id"])
        residual = verification["residual_severity"] if verification else finding["severity"]
        return {
            "ref_id": finding["finding_ref_id"],
            "vuln_id": finding["vuln_id"],
            "cve": finding.get("cve"),
            "title": finding["title"],
            "severity": finding["severity"],
            "residual_severity": residual,
            "asset_key": finding["asset_key"],
            "asset_name": finding["asset_name"],
            "source_domain": finding["source_domain"],
            "evidence": finding.get("evidence") or {},
            "required_evidence_hint": finding.get("required_evidence_hint") or "",
            "kind": "FINDING",
        }

    def cell(target_type: str, target_key: str, category: str, auto: list[dict[str, Any]], element: str) -> dict[str, Any]:
        manual = manual_map.get((target_type, target_key, category))
        note = manual.manual_note if manual else ""
        status = "MANUAL" if note else ("AUTO" if auto else "EMPTY")
        return {
            "category": category,
            "auto": auto,
            "auto_count": len(auto),
            "manual_note": note,
            "manual_result": manual.manual_result if manual else None,
            "manual_updated_at": manual.updated_at.isoformat() if manual and manual.updated_at else None,
            "assessment_id": str(manual.id) if manual else None,
            "evidences": evidence_by_stride.get(str(manual.id), []) if manual else [],
            "status": status,
            "guided_prompts": prompts.get(element, {}).get(category, []),
        }

    rows: list[dict[str, Any]] = []
    mapped_refs: set[str] = set()
    unmapped_findings: dict[str, dict[str, Any]] = {}

    for cluster in analysis["all_clusters"]:
        member_keys = set(cluster["member_keys"])
        cluster_findings: list[dict[str, Any]] = []
        for key in member_keys:
            cluster_findings.extend(findings_by_asset.get(key, []))
        by_category: dict[str, list[dict[str, Any]]] = {cat: [] for cat in STRIDE_ORDER}
        for finding in cluster_findings:
            labels = [str(x).upper() for x in (finding.get("stride_labels") or []) if str(x).upper() in STRIDE_ORDER]
            if not labels or finding.get("stride_unmapped"):
                unmapped_findings[finding["finding_ref_id"]] = {
                    "finding_ref_id": finding["finding_ref_id"],
                    "vuln_id": finding["vuln_id"],
                    "cve": finding.get("cve"),
                    "title": finding["title"],
                    "severity": finding["severity"],
                    "asset_name": finding["asset_name"],
                    "source_domain": finding["source_domain"],
                }
                continue
            mapped_refs.add(finding["finding_ref_id"])
            for cat in labels:
                by_category[cat].append(finding_item(finding))
        element = _prompt_element(cluster["kind"])
        cells = {cat: cell("NODE_CLUSTER", cluster["id"], cat, by_category[cat], element) for cat in STRIDE_ORDER}
        rows.append(
            {
                "target_type": "NODE_CLUSTER",
                "target_key": cluster["id"],
                "label": cluster["label"],
                "sublabel": f"{cluster['trust_boundary']} · {cluster['member_count']} thành phần",
                "kind": cluster["kind"],
                "layer": cluster["layer"],
                "layers": sorted({str(x).upper() for x in (cluster.get("layers") or [cluster.get("layer")]) if x}),
                "trust_boundary": cluster["trust_boundary"],
                "severity": cluster["severity"],
                "is_crown_jewel": cluster["is_crown_jewel"],
                "is_outlier": cluster["outlier"],
                "member_count": cluster["member_count"],
                "cells": cells,
            }
        )

    cluster_by_id = analysis["cluster_by_id"]
    for edge in analysis["all_edges"]:
        src_cluster = cluster_by_id.get(edge["source"])
        dst_cluster = cluster_by_id.get(edge["target"])
        if not src_cluster or not dst_cluster:
            continue
        segregation_break = src_cluster.get("machine_segregation") != dst_cluster.get("machine_segregation")
        boundary = bool(edge.get("is_boundary_crossing"))
        if not boundary and not segregation_break:
            continue
        signals: dict[str, list[dict[str, Any]]] = {cat: [] for cat in STRIDE_ORDER}
        base_evidence = {
            "edge_id": edge["id"],
            "label": edge["label"],
            "provenance": edge["provenance"],
            "status": edge["status"],
            "has_tls": edge.get("has_tls"),
            "has_auth": edge.get("has_auth"),
            "boundary_crossing": boundary,
            "machine_segregation_break": segregation_break,
            "source": src_cluster["label"],
            "target": dst_cluster["label"],
        }
        if not edge.get("has_tls"):
            for cat in ("I", "T"):
                signals[cat].append(
                    {
                        "ref_id": f"flow:{edge['id']}:{cat}:tls",
                        "vuln_id": "EVAT-FLOW-TLS",
                        "cve": None,
                        "title": "Luồng cắt biên chưa có TLS/mã hóa",
                        "severity": "MEDIUM",
                        "residual_severity": "MEDIUM",
                        "asset_key": edge["id"],
                        "asset_name": f"{src_cluster['label']} → {dst_cluster['label']}",
                        "source_domain": "FLOW",
                        "evidence": base_evidence,
                        "required_evidence_hint": "Xác nhận cấu hình TLS/mTLS thực tế và chứng chỉ hai đầu luồng.",
                        "kind": "CONTROL_GAP",
                    }
                )
        if not edge.get("has_auth"):
            signals["S"].append(
                {
                    "ref_id": f"flow:{edge['id']}:S:auth",
                    "vuln_id": "EVAT-FLOW-AUTH",
                    "cve": None,
                    "title": "Luồng cắt biên chưa xác nhận cơ chế xác thực",
                    "severity": "MEDIUM",
                    "residual_severity": "MEDIUM",
                    "asset_key": edge["id"],
                    "asset_name": f"{src_cluster['label']} → {dst_cluster['label']}",
                    "source_domain": "FLOW",
                    "evidence": base_evidence,
                    "required_evidence_hint": "Thu thập bằng chứng xác thực (token/mTLS/OAuth) tại điểm vào của luồng.",
                    "kind": "CONTROL_GAP",
                }
            )
        if edge.get("provenance") == "INFERRED" and edge.get("status") != "CONFIRMED":
            signals["T"].append(
                {
                    "ref_id": f"flow:{edge['id']}:T:inferred",
                    "vuln_id": "EVAT-FLOW-INFERRED",
                    "cve": None,
                    "title": "Luồng suy luận [Inferred] chưa được xác nhận",
                    "severity": "LOW",
                    "residual_severity": "LOW",
                    "asset_key": edge["id"],
                    "asset_name": f"{src_cluster['label']} → {dst_cluster['label']}",
                    "source_domain": "FLOW",
                    "evidence": base_evidence,
                    "required_evidence_hint": "Xác nhận luồng bằng log/cấu hình thực tế hoặc bỏ luồng nếu không tồn tại.",
                    "kind": "CONTROL_GAP",
                }
            )
        cells = {cat: cell("FLOW", edge["id"], cat, signals[cat], "FLOW") for cat in STRIDE_ORDER}
        signal_count = sum(len(v) for v in signals.values())
        rows.append(
            {
                "target_type": "FLOW",
                "target_key": edge["id"],
                "label": f"{src_cluster['label']} → {dst_cluster['label']}",
                "sublabel": f"{edge['label']} · {edge['provenance']} · {'Cắt biên' if boundary else 'Khác miền cách ly'}",
                "kind": "FLOW",
                "layer": edge["layer"],
                "layers": sorted(
                    {str(x).upper() for x in ([edge.get("layer")] + list(src_cluster.get("layers") or []) + list(dst_cluster.get("layers") or [])) if x}
                ),
                "trust_boundary": f"{src_cluster['trust_boundary']} → {dst_cluster['trust_boundary']}",
                "severity": "MEDIUM" if signal_count else "LOW",
                "is_crown_jewel": bool(src_cluster.get("is_crown_jewel") or dst_cluster.get("is_crown_jewel")),
                "is_outlier": False,
                "member_count": 1,
                "edge": edge,
                "cells": cells,
            }
        )

    total_cells = len(rows) * len(STRIDE_ORDER)
    auto_cells = sum(1 for row in rows for cat in STRIDE_ORDER if row["cells"][cat]["status"] == "AUTO")
    manual_cells = sum(1 for row in rows for cat in STRIDE_ORDER if row["cells"][cat]["status"] == "MANUAL")
    empty_cells = total_cells - auto_cells - manual_cells
    summary = {
        "rows": len(rows),
        "node_rows": sum(1 for r in rows if r["target_type"] == "NODE_CLUSTER"),
        "flow_rows": sum(1 for r in rows if r["target_type"] == "FLOW"),
        "total_cells": total_cells,
        "auto_cells": auto_cells,
        "manual_cells": manual_cells,
        "empty_cells": empty_cells,
        "coverage_pct": round((auto_cells + manual_cells) / total_cells * 100.0, 1) if total_cells else 0.0,
        "findings_mapped": len(mapped_refs),
        "unmapped_count": len(unmapped_findings),
    }
    return {
        "project": {"id": str(project.id), "name": project.name, "status": project.status},
        "rows": rows,
        "summary": summary,
        "unmapped_findings": sorted(unmapped_findings.values(), key=lambda f: (str(f.get("cve") or f["vuln_id"]), f["finding_ref_id"])),
    }


def save_stride_note(session: Session, project: Project, user: User, payload: dict[str, Any]) -> dict[str, Any]:
    ensure_project_writable(project, user)
    target_type = str(payload.get("target_type") or "").upper()
    target_key = str(payload.get("target_key") or "")
    category = str(payload.get("stride_category") or "").upper()
    if target_type not in STRIDE_TARGET_TYPES:
        raise ApiError(422, "INVALID_STRIDE_TARGET", "target_type phải là NODE_CLUSTER hoặc FLOW.")
    if category not in STRIDE_CATEGORIES:
        raise ApiError(422, "INVALID_STRIDE_CATEGORY", "stride_category phải là một trong S, T, R, I, D, E.")
    note = str(payload.get("manual_note") or "").strip()
    manual_result = payload.get("manual_result")
    if len(note) > 4000:
        raise ApiError(422, "NOTE_TOO_LONG", "Ghi chú tối đa 4000 ký tự.")
    matrix = build_stride_matrix(session, project)
    row = next((r for r in matrix["rows"] if r["target_type"] == target_type and r["target_key"] == target_key), None)
    if row is None:
        raise ApiError(404, "STRIDE_TARGET_NOT_FOUND", "Không tìm thấy thành phần hoặc luồng cần đánh giá STRIDE.")
    existing = session.scalar(
        select(StrideAssessment).where(
            StrideAssessment.project_id == project.id,
            StrideAssessment.target_type == target_type,
            StrideAssessment.target_key == target_key,
            StrideAssessment.stride_category == category,
        )
    )
    if not note:
        if existing is not None:
            evidence_count = len(
                session.scalars(
                    select(EvidenceAttachment.id).where(
                        EvidenceAttachment.project_id == project.id,
                        EvidenceAttachment.stride_assessment_id == existing.id,
                    )
                ).all()
            )
            if evidence_count:
                raise ApiError(
                    409,
                    "STRIDE_NOTE_HAS_EVIDENCE",
                    "Ghi chú STRIDE đã có bằng chứng đính kèm; hãy xóa bằng chứng trước khi xóa ghi chú.",
                )
            session.delete(existing)
            session.flush()
        write_audit(session, tenant_id=project.tenant_id, project_id=project.id, actor=user, action="stride.note_cleared", target_type="stride", target_id=f"{target_type}:{target_key}:{category}", detail={"category": category})
    else:
        if existing is None:
            existing = StrideAssessment(
                tenant_id=project.tenant_id,
                project_id=project.id,
                target_type=target_type,
                target_key=target_key,
                stride_category=category,
                manual_note=note,
                manual_result=str(manual_result).strip() if manual_result else None,
                updated_by=user.id,
            )
            session.add(existing)
        else:
            existing.manual_note = note
            existing.manual_result = str(manual_result).strip() if manual_result else None
            existing.updated_by = user.id
        session.flush()
        write_audit(session, tenant_id=project.tenant_id, project_id=project.id, actor=user, action="stride.note_saved", target_type="stride", target_id=f"{target_type}:{target_key}:{category}", detail={"category": category, "manual_result": manual_result})
    refreshed = build_stride_matrix(session, project)
    new_row = next((r for r in refreshed["rows"] if r["target_type"] == target_type and r["target_key"] == target_key), None)
    return {"cell": new_row["cells"][category] if new_row else None, "summary": refreshed["summary"]}
