from __future__ import annotations

from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.errors import ApiError
from app.engines.attack_simulator import feedback_after_change, simulate_attack_paths
from app.engines.clustering import is_crown_jewel
from app.engines.common import severity_rank
from app.engines.verification import (
    VerificationValidationError,
    compute_residual,
    effective_severity,
    infer_lateral_movement_warning,
    is_finding_excluded,
    validate_verification_payload,
)
from app.models import VERIFICATION_STATUSES, Finding, FindingVerification, GraphNode, Project, User
from app.services.analysis_service import load_raw, verification_to_dict
from app.services.audit_service import write_audit
from app.services.ingest_service import ensure_project_writable

RISK_WEIGHTS = {"CRITICAL": 10.0, "HIGH": 5.0, "MEDIUM": 2.0, "LOW": 1.0, "INFO": 0.5, "NONE": 0.0}


def _simulate(session: Session, project: Project) -> dict[str, Any]:
    data = load_raw(session, project)
    return simulate_attack_paths(
        nodes=data["nodes"],
        edges=data["edges"],
        findings=data["findings"],
        verifications=data["verifications"],
        crown_jewel_roles=project.crown_jewel_roles or ["Database"],
    )


def _lateral_context(session: Session, project: Project) -> dict[str, Any]:
    data = load_raw(session, project)
    crown_roles = project.crown_jewel_roles or ["Database"]
    structural_sim = simulate_attack_paths(
        nodes=data["nodes"],
        edges=data["edges"],
        findings=data["findings"],
        verifications=[],
        crown_jewel_roles=crown_roles,
    )
    exploited_refs = {
        str(f.get("finding_ref_id"))
        for path in structural_sim["paths"]
        for f in path.get("findings", [])
        if f.get("finding_ref_id")
    }
    nodes_by_key = {str(n["node_key"]): n for n in data["nodes"]}
    return {"nodes": nodes_by_key, "exploited_refs": exploited_refs, "crown_roles": crown_roles}


def _infer_lateral_for(
    finding: Finding,
    node: GraphNode | None,
    context: dict[str, Any] | None,
) -> bool:
    flags = finding.structured_flags or {}
    node_attrs = (node.attributes if node is not None else None) or {}
    if context is None:
        return infer_lateral_movement_warning(finding_flags=flags, node_attributes=node_attrs)
    crown_roles = context["crown_roles"]
    node_dict = {
        "kind": node.kind if node is not None else "",
        "role_tech": node.role_tech if node is not None else "",
        "attributes": node_attrs,
    }
    return infer_lateral_movement_warning(
        finding_flags=flags,
        finding_severity=str(finding.severity),
        node_attributes=node_attrs,
        is_crown_jewel=is_crown_jewel(node_dict, crown_roles),
        exploited_on_path=str(finding.finding_ref_id) in context["exploited_refs"],
    )


def _finding_view(
    finding: Finding,
    verification: FindingVerification | None,
    node: GraphNode | None,
    *,
    lateral_context: dict[str, Any] | None = None,
) -> dict[str, Any]:
    flags = finding.structured_flags or {}
    node_attrs = (node.attributes if node is not None else None) or {}
    status = verification.status if verification else "UNVERIFIED"
    residual = effective_severity(finding.severity, verification) if verification else finding.severity
    exposure = verification.effective_exposure if verification else "PUBLIC"
    lateral = _infer_lateral_for(finding, node, lateral_context)
    return {
        "finding_ref_id": finding.finding_ref_id,
        "source_domain": finding.source_domain,
        "asset_key": finding.asset_key,
        "asset_name": finding.asset_name,
        "vuln_id": finding.vuln_id,
        "cve": finding.cve,
        "cwe": finding.cwe or [],
        "title": finding.title,
        "description": finding.description,
        "recommendation": finding.recommendation,
        "severity": finding.severity,
        "original_severity": finding.severity,
        "residual_severity": residual,
        "effective_exposure": exposure,
        "verification_status": status,
        "lateral_movement_warning": lateral,
        "stride_labels": finding.stride_labels or [],
        "stride_unmapped": finding.stride_unmapped,
        "structured_flags": flags,
        "evidence": finding.evidence or {},
        "required_evidence_hint": finding.required_evidence_hint,
        "cvss_score": float(finding.cvss_score) if finding.cvss_score is not None else None,
        "cvss_vector": finding.cvss_vector,
        "port": finding.port,
        "protocol": finding.protocol,
        "is_active": finding.is_active,
        "verification": verification_to_dict(verification) if verification else None,
    }


def build_summary(items: list[dict[str, Any]]) -> dict[str, Any]:
    original_counts = {sev: 0 for sev in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO")}
    residual_counts = {sev: 0 for sev in ("NONE", "INFO", "LOW", "MEDIUM", "HIGH", "CRITICAL")}
    status_counts = {status: 0 for status in VERIFICATION_STATUSES}
    exposure_counts = {exp: 0 for exp in ("PUBLIC", "FILTERED_INTERNAL", "ISOLATED", "NOT_APPLICABLE")}
    domain_stats: dict[str, dict[str, Any]] = {}
    score_original = 0.0
    score_residual = 0.0
    lateral_count = 0
    for item in items:
        sev = str(item["severity"]).upper()
        res = str(item["residual_severity"]).upper()
        status = str(item["verification_status"]).upper()
        exposure = str(item["effective_exposure"]).upper()
        if sev in original_counts:
            original_counts[sev] += 1
        if res in residual_counts:
            residual_counts[res] += 1
        status_counts[status] = status_counts.get(status, 0) + 1
        exposure_counts[exposure] = exposure_counts.get(exposure, 0) + 1
        if item.get("lateral_movement_warning"):
            lateral_count += 1
        score_original += RISK_WEIGHTS.get(sev, 0.0)
        score_residual += RISK_WEIGHTS.get(res, 0.0)
        domain = str(item["source_domain"]).upper()
        bucket = domain_stats.setdefault(domain, {"total": 0, "unverified": 0, "original_high_critical": 0, "residual_high_critical": 0})
        bucket["total"] += 1
        if status == "UNVERIFIED":
            bucket["unverified"] += 1
        if severity_rank(sev) >= severity_rank("HIGH"):
            bucket["original_high_critical"] += 1
        if severity_rank(res) >= severity_rank("HIGH"):
            bucket["residual_high_critical"] += 1
    total = len(items)
    verified = total - status_counts.get("UNVERIFIED", 0)
    reduction = round((score_original - score_residual) / score_original * 100.0, 1) if score_original > 0 else 0.0
    return {
        "total_findings": total,
        "verified_count": verified,
        "unverified_count": status_counts.get("UNVERIFIED", 0),
        "coverage_pct": round(verified / total * 100.0, 1) if total else 0.0,
        "original_counts": original_counts,
        "status_counts": status_counts,
        "residual_counts": residual_counts,
        "exposure_counts": exposure_counts,
        "risk_score_original": round(score_original, 1),
        "risk_score_residual": round(score_residual, 1),
        "reduction_pct": reduction,
        "lateral_warning_count": lateral_count,
        "by_domain": domain_stats,
    }


def list_findings_with_verification(
    session: Session,
    project: Project,
    *,
    domain: str | None = None,
    status: str | None = None,
    severity: str | None = None,
    search: str | None = None,
    include_inactive: bool = False,
) -> dict[str, Any]:
    query = select(Finding).where(Finding.project_id == project.id)
    if not include_inactive:
        query = query.where(Finding.is_active.is_(True))
    findings = session.scalars(query.order_by(Finding.severity, Finding.finding_ref_id)).all()
    verifications = {
        v.finding_ref_id: v
        for v in session.scalars(select(FindingVerification).where(FindingVerification.project_id == project.id))
    }
    nodes = {n.node_key: n for n in session.scalars(select(GraphNode).where(GraphNode.project_id == project.id))}
    lateral_context = _lateral_context(session, project)
    items: list[dict[str, Any]] = []
    term = (search or "").strip().lower()
    for finding in findings:
        view = _finding_view(
            finding,
            verifications.get(finding.finding_ref_id),
            nodes.get(finding.asset_key),
            lateral_context=lateral_context,
        )
        if domain and view["source_domain"].upper() != domain.upper():
            continue
        if status and view["verification_status"].upper() != status.upper():
            continue
        if severity and view["severity"].upper() != severity.upper():
            continue
        if term:
            haystack = " ".join(
                str(x or "")
                for x in (
                    view["vuln_id"],
                    view["cve"],
                    view["title"],
                    view["asset_name"],
                    view["description"],
                )
            ).lower()
            if term not in haystack:
                continue
        items.append(view)
    order = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4}
    items.sort(key=lambda item: (order.get(item["severity"], 9), str(item["cve"] or item["vuln_id"]), item["finding_ref_id"]))
    return {"findings": items, "summary": build_summary(items), "total": len(items)}


def _apply_verification(
    session: Session,
    project: Project,
    user: User,
    finding: Finding,
    node: GraphNode | None,
    *,
    status: str,
    evidence_note: str,
    control: str | None,
    lateral_warning: bool,
    existing: FindingVerification | None,
) -> FindingVerification:
    original = str(finding.severity).upper()
    residual, exposure = compute_residual(
        original_severity=original,
        status=status,
        compensating_control_type=control,
        lateral_movement_warning=lateral_warning,
    )
    if existing is None:
        row = FindingVerification(
            tenant_id=project.tenant_id,
            project_id=project.id,
            finding_ref_id=finding.finding_ref_id,
            source_domain=finding.source_domain,
            status=status,
            evidence_note=evidence_note,
            compensating_control_type=control,
            original_severity=original,
            residual_severity=residual,
            effective_exposure=exposure,
            lateral_movement_warning=lateral_warning,
            verified_by=user.id,
        )
        session.add(row)
        session.flush()
        return row
    existing.status = status
    existing.evidence_note = evidence_note
    existing.compensating_control_type = control
    existing.original_severity = original
    existing.residual_severity = residual
    existing.effective_exposure = exposure
    existing.lateral_movement_warning = lateral_warning
    existing.verified_by = user.id
    session.flush()
    return existing


def upsert_verification(session: Session, project: Project, user: User, payload: dict[str, Any]) -> dict[str, Any]:
    ensure_project_writable(project, user)
    finding_ref_id = str(payload.get("finding_ref_id") or "").strip()
    finding = session.scalar(select(Finding).where(Finding.project_id == project.id, Finding.finding_ref_id == finding_ref_id))
    if finding is None:
        raise ApiError(404, "FINDING_NOT_FOUND", "Không tìm thấy phát hiện cần xác minh.")
    try:
        status, note, control = validate_verification_payload(
            status=payload.get("status"),
            evidence_note=payload.get("evidence_note"),
            compensating_control_type=payload.get("compensating_control_type"),
        )
    except VerificationValidationError as exc:
        raise ApiError(422, "VERIFICATION_INVALID", str(exc)) from exc
    node = session.scalar(select(GraphNode).where(GraphNode.project_id == project.id, GraphNode.node_key == finding.asset_key))
    existing = session.scalar(
        select(FindingVerification).where(FindingVerification.project_id == project.id, FindingVerification.finding_ref_id == finding_ref_id)
    )
    before = _simulate(session, project)
    lateral_context = _lateral_context(session, project)
    lateral = _infer_lateral_for(finding, node, lateral_context)
    updated = existing is not None
    row = _apply_verification(
        session,
        project,
        user,
        finding,
        node,
        status=status,
        evidence_note=note,
        control=control,
        lateral_warning=lateral,
        existing=existing,
    )
    after = _simulate(session, project)
    feedback = feedback_after_change(before, after, lateral_movement_warning=lateral)
    write_audit(
        session,
        tenant_id=project.tenant_id,
        project_id=project.id,
        actor=user,
        action="verification.recorded",
        target_type="finding_verification",
        target_id=finding_ref_id,
        detail={
            "finding_ref_id": finding_ref_id,
            "source_domain": finding.source_domain,
            "status": status,
            "residual_severity": row.residual_severity,
            "effective_exposure": row.effective_exposure,
            "compensating_control_type": control,
            "lateral_movement_warning": lateral,
            "updated": updated,
        },
    )
    return {
        "verification": verification_to_dict(row),
        "finding": _finding_view(finding, row, node),
        "feedback": feedback,
    }


def patch_verification(session: Session, project: Project, user: User, verification_id: Any, payload: dict[str, Any]) -> dict[str, Any]:
    ensure_project_writable(project, user)
    row = session.get(FindingVerification, verification_id)
    if row is None or row.project_id != project.id:
        raise ApiError(404, "VERIFICATION_NOT_FOUND", "Không tìm thấy bản ghi xác minh.")
    finding = session.scalar(select(Finding).where(Finding.project_id == project.id, Finding.finding_ref_id == row.finding_ref_id))
    if finding is None:
        raise ApiError(404, "FINDING_NOT_FOUND", "Không tìm thấy phát hiện gốc của bản ghi xác minh.")
    status_in = payload.get("status", row.status)
    note_in = payload.get("evidence_note", row.evidence_note)
    control_in = payload.get("compensating_control_type", row.compensating_control_type) if "compensating_control_type" in payload or "status" in payload else row.compensating_control_type
    try:
        status, note, control = validate_verification_payload(
            status=status_in,
            evidence_note=note_in,
            compensating_control_type=control_in,
        )
    except VerificationValidationError as exc:
        raise ApiError(422, "VERIFICATION_INVALID", str(exc)) from exc
    node = session.scalar(select(GraphNode).where(GraphNode.project_id == project.id, GraphNode.node_key == finding.asset_key))
    before = _simulate(session, project)
    lateral_context = _lateral_context(session, project)
    lateral = _infer_lateral_for(finding, node, lateral_context)
    updated_row = _apply_verification(
        session,
        project,
        user,
        finding,
        node,
        status=status,
        evidence_note=note,
        control=control,
        lateral_warning=lateral,
        existing=row,
    )
    after = _simulate(session, project)
    feedback = feedback_after_change(before, after, lateral_movement_warning=lateral)
    write_audit(
        session,
        tenant_id=project.tenant_id,
        project_id=project.id,
        actor=user,
        action="verification.recorded",
        target_type="finding_verification",
        target_id=row.finding_ref_id,
        detail={
            "finding_ref_id": row.finding_ref_id,
            "source_domain": finding.source_domain,
            "status": status,
            "residual_severity": updated_row.residual_severity,
            "effective_exposure": updated_row.effective_exposure,
            "compensating_control_type": control,
            "lateral_movement_warning": lateral,
            "updated": True,
        },
    )
    return {
        "verification": verification_to_dict(updated_row),
        "finding": _finding_view(finding, updated_row, node),
        "feedback": feedback,
    }


def delete_verification(session: Session, project: Project, user: User, verification_id: Any) -> dict[str, Any]:
    ensure_project_writable(project, user)
    row = session.get(FindingVerification, verification_id)
    if row is None or row.project_id != project.id:
        raise ApiError(404, "VERIFICATION_NOT_FOUND", "Không tìm thấy bản ghi xác minh.")
    before = _simulate(session, project)
    detail = {
        "finding_ref_id": row.finding_ref_id,
        "source_domain": row.source_domain,
        "status": row.status,
        "residual_severity": row.residual_severity,
    }
    lateral = bool(row.lateral_movement_warning)
    session.delete(row)
    session.flush()
    after = _simulate(session, project)
    feedback = feedback_after_change(before, after, lateral_movement_warning=lateral)
    write_audit(
        session,
        tenant_id=project.tenant_id,
        project_id=project.id,
        actor=user,
        action="verification.deleted",
        target_type="finding_verification",
        target_id=row.finding_ref_id,
        detail=detail,
    )
    return {"deleted": True, "feedback": feedback}


def preview_residual(original_severity: str, status: str, control: str | None, lateral: bool) -> dict[str, str]:
    try:
        residual, exposure = compute_residual(
            original_severity=original_severity,
            status=status,
            compensating_control_type=control,
            lateral_movement_warning=lateral,
        )
        return {"residual_severity": residual, "effective_exposure": exposure}
    except VerificationValidationError as exc:
        raise ApiError(422, "VERIFICATION_INVALID", str(exc)) from exc
