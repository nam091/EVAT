from __future__ import annotations

from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.errors import ApiError
from app.engines.attack_simulator import feedback_after_change
from app.engines.verification import VerificationValidationError, compute_residual, validate_verification_payload
from app.models import Finding, FindingVerification, GraphNode, Project, User
from app.services.analysis_service import verification_to_dict
from app.services.audit_service import write_audit
from app.services.ingest_service import ensure_project_writable
from app.services.verification_service import (
    _apply_verification,
    _finding_view,
    _infer_lateral_for,
    _lateral_context,
    _simulate,
)


def bulk_upsert_verifications(session: Session, project: Project, user: User, payload: dict[str, Any]) -> dict[str, Any]:
    ensure_project_writable(project, user)
    try:
        status, note, control = validate_verification_payload(
            status=payload.get("status"),
            evidence_note=payload.get("evidence_note"),
            compensating_control_type=payload.get("compensating_control_type"),
        )
    except VerificationValidationError as exc:
        raise ApiError(422, "VERIFICATION_INVALID", str(exc)) from exc

    raw_refs = payload.get("finding_ref_ids") or []
    if not isinstance(raw_refs, list):
        raise ApiError(422, "INVALID_BULK_FILTER", "finding_ref_ids phải là danh sách.")
    refs: list[str] = []
    for raw in raw_refs:
        token = str(raw or "").strip()
        if token and token not in refs:
            refs.append(token)
    vuln_id = str(payload.get("vuln_id") or "").strip()
    cve = str(payload.get("cve") or "").strip()
    source_domain = str(payload.get("source_domain") or "").strip().upper()
    asset_keys = [str(x).strip() for x in (payload.get("asset_keys") or []) if str(x).strip()] if isinstance(payload.get("asset_keys"), list) else []
    if not refs and not (vuln_id or cve or source_domain or asset_keys):
        raise ApiError(422, "BULK_FILTER_REQUIRED", "Cần truyền finding_ref_ids hoặc ít nhất một bộ lọc (vuln_id, cve, asset_keys, source_domain).")

    query = select(Finding).where(Finding.project_id == project.id, Finding.is_active.is_(True))
    if refs:
        found = session.scalars(query.where(Finding.finding_ref_id.in_(refs))).all()
        found_by_ref = {f.finding_ref_id: f for f in found}
        missing = [ref for ref in refs if ref not in found_by_ref]
        if missing:
            raise ApiError(422, "FINDINGS_NOT_FOUND", "Một hoặc nhiều phát hiện không tồn tại hoặc đã ngừng hoạt động.", details={"missing": missing})
        targets = [found_by_ref[ref] for ref in refs]
    else:
        targets = []
    if vuln_id:
        query = query.where(Finding.vuln_id == vuln_id)
    if cve:
        escaped = cve.upper().replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
        query = query.where(Finding.cve.ilike(f"%{escaped}%", escape="\\"))
    if source_domain:
        query = query.where(Finding.source_domain == source_domain)
    if asset_keys:
        query = query.where(Finding.asset_key.in_(asset_keys))
    if refs:
        ref_set = {f.finding_ref_id for f in targets}
        if vuln_id or cve or source_domain or asset_keys:
            filtered = session.scalars(query.where(Finding.finding_ref_id.in_(list(ref_set)))).all()
            targets = [f for f in targets if f.finding_ref_id in {x.finding_ref_id for x in filtered}]
    else:
        targets = list(session.scalars(query.order_by(Finding.finding_ref_id)).all())
    if not targets:
        raise ApiError(422, "BULK_NO_FINDINGS", "Không có phát hiện nào khớp bộ lọc để xác minh hàng loạt.")

    nodes = {n.node_key: n for n in session.scalars(select(GraphNode).where(GraphNode.project_id == project.id))}
    existing_rows = {
        row.finding_ref_id: row
        for row in session.scalars(select(FindingVerification).where(FindingVerification.project_id == project.id))
    }
    lateral_context = _lateral_context(session, project)
    before = _simulate(session, project)

    # Validate and compute every row before mutating anything (all-or-nothing 422).
    plans: list[dict[str, Any]] = []
    for finding in targets:
        original = str(finding.severity).upper()
        node = nodes.get(finding.asset_key)
        lateral = _infer_lateral_for(finding, node, lateral_context)
        try:
            residual, exposure = compute_residual(
                original_severity=original,
                status=status,
                compensating_control_type=control,
                lateral_movement_warning=lateral,
            )
        except VerificationValidationError as exc:
            raise ApiError(422, "VERIFICATION_INVALID", str(exc)) from exc
        plans.append(
            {
                "finding": finding,
                "node": node,
                "lateral": lateral,
                "residual": residual,
                "exposure": exposure,
                "existing": existing_rows.get(finding.finding_ref_id),
            }
        )

    updated_count = 0
    created_count = 0
    rows: list[FindingVerification] = []
    for plan in plans:
        finding = plan["finding"]
        existing = plan["existing"]
        row = _apply_verification(
            session,
            project,
            user,
            finding,
            plan["node"],
            status=status,
            evidence_note=note,
            control=control,
            lateral_warning=plan["lateral"],
            existing=existing,
        )
        rows.append(row)
        if existing is None:
            created_count += 1
        else:
            updated_count += 1
    session.flush()
    after = _simulate(session, project)
    any_lateral = any(plan["lateral"] for plan in plans)
    feedback = feedback_after_change(before, after, lateral_movement_warning=any_lateral)
    evidence_ref = str(payload.get("evidence_ref") or "").strip() or None
    write_audit(
        session,
        tenant_id=project.tenant_id,
        project_id=project.id,
        actor=user,
        action="verification.bulk_recorded",
        target_type="finding_verification",
        target_id=",".join(f.finding_ref_id for f in targets)[:500],
        detail={
            "count": len(targets),
            "created": created_count,
            "updated": updated_count,
            "status": status,
            "compensating_control_type": control,
            "finding_ref_ids": [f.finding_ref_id for f in targets],
            "filters": {"vuln_id": vuln_id or None, "cve": cve or None, "source_domain": source_domain or None, "asset_keys": asset_keys},
            "evidence_ref": evidence_ref,
            "lateral_movement_warning_count": sum(1 for plan in plans if plan["lateral"]),
            "residual_severity_counts": {
                sev: sum(1 for plan in plans if plan["residual"] == sev)
                for sev in sorted({plan["residual"] for plan in plans})
            },
        },
    )
    return {
        "total": len(targets),
        "created_count": created_count,
        "updated_count": updated_count,
        "finding_ref_ids": [f.finding_ref_id for f in targets],
        "verifications": [verification_to_dict(row) for row in rows],
        "findings": [_finding_view(plan["finding"], row, plan["node"], lateral_context=lateral_context) for plan, row in zip(plans, rows)],
        "feedback": feedback,
    }
