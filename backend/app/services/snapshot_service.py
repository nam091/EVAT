from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.errors import ApiError
from app.engines.attack_simulator import simulate_attack_paths
from app.engines.clustering import compute_clusters, short_name
from app.engines.verification import effective_severity
from app.models import AssessmentSnapshot, Project, User
from app.services.analysis_service import load_raw
from app.services.audit_service import write_audit


def _state_payload(session: Session, project: Project) -> dict[str, Any]:
    raw = load_raw(session, project)
    verif_by_ref = {v["finding_ref_id"]: v for v in raw["verifications"]}
    findings = []
    for finding in raw["findings"]:
        verification = verif_by_ref.get(finding["finding_ref_id"])
        findings.append(
            {
                "finding_ref_id": finding["finding_ref_id"],
                "source_domain": finding["source_domain"],
                "vuln_id": finding["vuln_id"],
                "cve": finding.get("cve"),
                "title": finding["title"],
                "asset_name": finding["asset_name"],
                "severity": finding["severity"],
                "residual_severity": effective_severity(finding["severity"], verification),
                "verification_status": verification["status"] if verification else "UNVERIFIED",
            }
        )
    sim = simulate_attack_paths(
        nodes=raw["nodes"],
        edges=raw["edges"],
        findings=raw["findings"],
        verifications=raw["verifications"],
        crown_jewel_roles=project.crown_jewel_roles or ["Database"],
    )
    clusters = compute_clusters(
        nodes=raw["nodes"],
        edges=raw["edges"],
        findings=raw["findings"],
        verifications=raw["verifications"],
        on_attack_path_keys={k for p in sim["paths"] for k in p["node_keys"]},
        crown_jewel_roles=project.crown_jewel_roles or ["Database"],
    )
    cluster_by_id = {c["id"]: c for c in clusters["clusters"]}
    node_to_cluster = clusters["node_to_cluster"]
    paths = []
    for path in sim["paths"]:
        labels = []
        for key in path["node_keys"]:
            cid = node_to_cluster.get(key, key)
            labels.append(str(cluster_by_id.get(cid, {}).get("label") or short_name(key)))
        paths.append(
            {
                "hash": path["hash"],
                "cost": path["cost"],
                "narrative": " → ".join(labels),
                "crown_jewel_key": path["crown_jewel_key"],
                "crosses_domains": path["crosses_domains"],
            }
        )
    return {
        "findings": sorted(findings, key=lambda f: (f["source_domain"], f["finding_ref_id"])),
        "paths": sorted(paths, key=lambda p: (p["cost"], p["hash"])),
        "summary": {
            "findings": len(findings),
            "paths": len(paths),
            "critical_high": sum(1 for f in findings if f["residual_severity"] in {"CRITICAL", "HIGH"}),
        },
    }


def _serialize(snapshot: AssessmentSnapshot, include_payload: bool = False) -> dict[str, Any]:
    payload = snapshot.payload or {}
    data = {
        "id": str(snapshot.id),
        "label": snapshot.label,
        "kind": snapshot.kind,
        "created_at": snapshot.created_at.isoformat() if snapshot.created_at else None,
        "summary": payload.get("summary") or {},
    }
    if include_payload:
        data["payload"] = payload
    return data


def capture_snapshot(session: Session, project: Project, user: User, *, label: str, kind: str) -> dict[str, Any]:
    clean_label = str(label or "").strip()
    if len(clean_label) < 2:
        raise ApiError(422, "INVALID_SNAPSHOT_LABEL", "Tên snapshot cần tối thiểu 2 ký tự.")
    normalized_kind = str(kind or "BASELINE").strip().upper()
    if normalized_kind not in {"BASELINE", "RETEST"}:
        raise ApiError(422, "INVALID_SNAPSHOT_KIND", "kind phải là BASELINE hoặc RETEST.")
    payload = _state_payload(session, project)
    snapshot = AssessmentSnapshot(
        tenant_id=project.tenant_id,
        project_id=project.id,
        label=clean_label,
        kind=normalized_kind,
        payload=payload,
        created_by=user.id,
        created_at=datetime.now(timezone.utc),
    )
    session.add(snapshot)
    session.flush()
    write_audit(
        session,
        tenant_id=project.tenant_id,
        project_id=project.id,
        actor=user,
        action="snapshot.created",
        target_type="assessment_snapshot",
        target_id=str(snapshot.id),
        detail={"label": clean_label, "kind": normalized_kind, "summary": payload["summary"]},
    )
    return _serialize(snapshot, include_payload=False)


def list_snapshots(session: Session, project: Project) -> list[dict[str, Any]]:
    rows = session.scalars(
        select(AssessmentSnapshot).where(AssessmentSnapshot.project_id == project.id).order_by(AssessmentSnapshot.created_at.desc())
    ).all()
    return [_serialize(row) for row in rows]


def retest_diff(session: Session, project: Project, baseline_id: str, current_id: str | None = None) -> dict[str, Any]:
    baseline = session.get(AssessmentSnapshot, baseline_id)
    if baseline is None or baseline.project_id != project.id:
        raise ApiError(404, "SNAPSHOT_NOT_FOUND", "Không tìm thấy snapshot baseline.")
    base_payload = baseline.payload or {}
    current_snapshot = None
    if current_id:
        current_snapshot = session.get(AssessmentSnapshot, current_id)
        if current_snapshot is None or current_snapshot.project_id != project.id:
            raise ApiError(404, "SNAPSHOT_NOT_FOUND", "Không tìm thấy snapshot so sánh.")
        current = current_snapshot.payload or {}
    else:
        current = _state_payload(session, project)

    def key_of(item: dict[str, Any]) -> str:
        return f"{item['source_domain']}:{item['finding_ref_id']}"

    base_findings = {key_of(f): f for f in base_payload.get("findings", [])}
    cur_findings = {key_of(f): f for f in current["findings"]}
    fixed = [base_findings[k] for k in sorted(set(base_findings) - set(cur_findings))]
    new = [cur_findings[k] for k in sorted(set(cur_findings) - set(base_findings))]
    still_open = []
    for k in sorted(set(base_findings) & set(cur_findings)):
        b, c = base_findings[k], cur_findings[k]
        still_open.append(
            {
                "finding_ref_id": c["finding_ref_id"],
                "source_domain": c["source_domain"],
                "vuln_id": c["vuln_id"],
                "cve": c.get("cve"),
                "title": c["title"],
                "asset_name": c["asset_name"],
                "baseline_severity": b["severity"],
                "current_severity": c["severity"],
                "baseline_residual": b["residual_severity"],
                "current_residual": c["residual_severity"],
                "verification_status": c["verification_status"],
                "severity_changed": b["severity"] != c["severity"] or b["residual_severity"] != c["residual_severity"],
            }
        )
    base_paths = {p["hash"]: p for p in base_payload.get("paths", [])}
    cur_paths = {p["hash"]: p for p in current["paths"]}
    paths_blocked = [base_paths[h] for h in sorted(set(base_paths) - set(cur_paths))]
    paths_new = [cur_paths[h] for h in sorted(set(cur_paths) - set(base_paths))]
    paths_still_open = [cur_paths[h] for h in sorted(set(base_paths) & set(cur_paths))]
    return {
        "baseline": _serialize(baseline),
        "current": _serialize(current_snapshot) if current_snapshot is not None else {"label": "Trạng thái hiện tại", "kind": "LIVE", "summary": current["summary"], "live": True},
        "findings": {"fixed": fixed, "still_open": still_open, "new": new},
        "paths": {"blocked": paths_blocked, "still_open": paths_still_open, "new": paths_new},
        "summary": {
            "fixed": len(fixed),
            "still_open": len(still_open),
            "new": len(new),
            "paths_blocked": len(paths_blocked),
            "paths_still_open": len(paths_still_open),
            "paths_new": len(paths_new),
        },
    }
