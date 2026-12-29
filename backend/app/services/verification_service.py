from __future__ import annotations

from collections import Counter
from collections.abc import Mapping
from datetime import datetime, timezone
from typing import Any
from uuid import UUID, uuid4

from sqlalchemy import or_, select
from sqlalchemy.orm import Session

from app.engines.verification_engine import compute_verification_outcome
from app.models import Finding, FindingVerification


def _iso(value: datetime | None) -> str | None:
    return value.isoformat() if value is not None else None


def serialize_verification(row: FindingVerification) -> dict[str, Any]:
    return {
        "id": str(row.id),
        "verification_id": str(row.id),
        "tenant_id": row.tenant_id,
        "project_id": str(row.project_id),
        "source_domain": row.source_domain,
        "finding_ref_id": row.finding_ref_id,
        "original_severity": row.original_severity,
        "verification_status": row.verification_status,
        "compensating_control_type": row.compensating_control_type,
        "evidence_note": row.evidence_note,
        "evidence_ref": row.evidence_ref,
        "residual_severity": row.residual_severity,
        "effective_exposure": row.effective_exposure,
        "lateral_movement_warning": bool(row.lateral_movement_warning),
        "verified_by": row.verified_by,
        "verified_at": _iso(row.verified_at),
        "created_at": _iso(row.created_at),
        "updated_at": _iso(row.updated_at),
    }


def _auto_finding_context(
    session: Session,
    project_id: UUID,
    source_domain: str,
    finding_ref_id: str,
) -> dict[str, Any]:
    if source_domain != "VA":
        return {}
    finding: Finding | None = None
    try:
        finding_uuid = UUID(str(finding_ref_id))
    except (ValueError, AttributeError, TypeError):
        finding_uuid = None
    if finding_uuid is not None:
        finding = session.scalars(
            select(Finding).where(
                Finding.project_id == project_id,
                Finding.finding_id == finding_uuid,
            )
        ).first()
    if finding is None:
        finding = session.scalars(
            select(Finding)
            .where(
                Finding.project_id == project_id,
                or_(Finding.fingerprint == finding_ref_id, Finding.rule_id == finding_ref_id),
            )
            .order_by(Finding.created_at)
        ).first()
    if finding is None:
        return {}
    is_cve = finding.jira_tag in ("VA-CVE", "COMPLIANCE")
    context: dict[str, Any] = {
        "title": finding.title,
        "rule_id": finding.rule_id,
        "evidence_summary": finding.evidence_summary,
        "target_key": finding.target_key,
        "original_severity": finding.severity,
        "jira_tag": finding.jira_tag,
        "is_cve": is_cve,
        "va_metadata": finding.va_metadata or {},
    }
    if is_cve and finding.rule_id:
        context["cve_id"] = finding.rule_id
    return context


def _merged_context(
    session: Session,
    project_id: UUID,
    source_domain: str,
    finding_ref_id: str,
    request_context: Mapping[str, Any] | None,
) -> dict[str, Any]:
    context = _auto_finding_context(session, project_id, source_domain, finding_ref_id)
    if request_context:
        for key, value in request_context.items():
            if value is not None:
                context[key] = value
    return context


def list_verifications(
    session: Session,
    project_id: UUID,
    *,
    source_domain: str | None = None,
    verification_status: str | None = None,
    residual_severity: str | None = None,
) -> list[dict[str, Any]]:
    stmt = select(FindingVerification).where(FindingVerification.project_id == project_id)
    if source_domain:
        stmt = stmt.where(FindingVerification.source_domain == source_domain.strip().upper())
    if verification_status:
        stmt = stmt.where(FindingVerification.verification_status == verification_status.strip().upper())
    if residual_severity:
        stmt = stmt.where(FindingVerification.residual_severity == residual_severity.strip().upper())
    rows = session.scalars(
        stmt.order_by(
            FindingVerification.source_domain,
            FindingVerification.finding_ref_id,
            FindingVerification.created_at,
        )
    ).all()
    return [serialize_verification(row) for row in rows]


def get_verification(session: Session, project_id: UUID, verification_id: UUID) -> FindingVerification | None:
    row = session.get(FindingVerification, verification_id)
    if row is None or row.project_id != project_id:
        return None
    return row


def get_verification_by_ref(
    session: Session,
    project_id: UUID,
    source_domain: str,
    finding_ref_id: str,
) -> FindingVerification | None:
    return session.scalars(
        select(FindingVerification).where(
            FindingVerification.project_id == project_id,
            FindingVerification.source_domain == source_domain.strip().upper(),
            FindingVerification.finding_ref_id == finding_ref_id.strip(),
        )
    ).first()


def _apply_outcome(
    row: FindingVerification,
    *,
    outcome: dict[str, Any],
    verified_by: str,
) -> None:
    row.source_domain = outcome["source_domain"]
    row.finding_ref_id = outcome["finding_ref_id"]
    row.original_severity = outcome["original_severity"]
    row.verification_status = outcome["verification_status"]
    row.compensating_control_type = outcome["compensating_control_type"]
    row.evidence_note = outcome["evidence_note"]
    row.evidence_ref = outcome["evidence_ref"]
    row.residual_severity = outcome["residual_severity"]
    row.effective_exposure = outcome["effective_exposure"]
    row.lateral_movement_warning = bool(outcome["lateral_movement_warning"])
    row.verified_by = verified_by
    row.verified_at = datetime.now(timezone.utc)


def record_verification(
    session: Session,
    *,
    tenant_id: str,
    project_id: UUID,
    payload: Mapping[str, Any],
    verified_by: str,
) -> tuple[FindingVerification, bool]:
    context = _merged_context(
        session,
        project_id,
        str(payload.get("source_domain") or "").strip().upper(),
        str(payload.get("finding_ref_id") or "").strip(),
        payload.get("finding_context") if isinstance(payload.get("finding_context"), Mapping) else None,
    )
    outcome = compute_verification_outcome(
        source_domain=payload.get("source_domain"),
        finding_ref_id=payload.get("finding_ref_id"),
        original_severity=payload.get("original_severity"),
        verification_status=payload.get("verification_status"),
        compensating_control_type=payload.get("compensating_control_type"),
        evidence_note=payload.get("evidence_note"),
        evidence_ref=payload.get("evidence_ref"),
        finding_context=context,
    )
    existing = get_verification_by_ref(
        session,
        project_id,
        outcome["source_domain"],
        outcome["finding_ref_id"],
    )
    if existing is not None:
        _apply_outcome(existing, outcome=outcome, verified_by=verified_by)
        session.flush()
        return existing, False
    row = FindingVerification(
        id=uuid4(),
        tenant_id=tenant_id,
        project_id=project_id,
    )
    _apply_outcome(row, outcome=outcome, verified_by=verified_by)
    session.add(row)
    session.flush()
    return row, True


def update_verification(
    session: Session,
    *,
    row: FindingVerification,
    payload: Mapping[str, Any],
    fields_set: set[str] | None,
    verified_by: str,
) -> FindingVerification:
    fields = fields_set if fields_set is not None else set(payload.keys())
    merged: dict[str, Any] = {
        "source_domain": row.source_domain,
        "finding_ref_id": row.finding_ref_id,
        "original_severity": row.original_severity,
        "verification_status": row.verification_status,
        "compensating_control_type": row.compensating_control_type,
        "evidence_note": row.evidence_note,
        "evidence_ref": row.evidence_ref,
    }
    for key in merged:
        if key in fields and key in payload:
            merged[key] = payload[key]
    context = _merged_context(
        session,
        row.project_id,
        str(merged["source_domain"]).strip().upper(),
        str(merged["finding_ref_id"]).strip(),
        payload.get("finding_context") if isinstance(payload.get("finding_context"), Mapping) else None,
    )
    outcome = compute_verification_outcome(
        source_domain=merged["source_domain"],
        finding_ref_id=merged["finding_ref_id"],
        original_severity=merged["original_severity"],
        verification_status=merged["verification_status"],
        compensating_control_type=merged["compensating_control_type"],
        evidence_note=merged["evidence_note"],
        evidence_ref=merged["evidence_ref"],
        finding_context=context,
    )
    duplicate = get_verification_by_ref(
        session,
        row.project_id,
        outcome["source_domain"],
        outcome["finding_ref_id"],
    )
    if duplicate is not None and duplicate.id != row.id:
        raise ValueError("A verification overlay already exists for this source_domain and finding_ref_id")
    _apply_outcome(row, outcome=outcome, verified_by=verified_by)
    session.flush()
    return row


def delete_verification(session: Session, row: FindingVerification) -> None:
    session.delete(row)
    session.flush()


def verification_summary(session: Session, project_id: UUID) -> dict[str, Any]:
    rows = session.scalars(
        select(FindingVerification).where(FindingVerification.project_id == project_id)
    ).all()
    by_status = Counter(row.verification_status for row in rows)
    by_domain = Counter(row.source_domain for row in rows)
    by_residual = Counter(row.residual_severity for row in rows)
    by_exposure = Counter(row.effective_exposure for row in rows)
    return {
        "total": len(rows),
        "by_status": dict(sorted(by_status.items())),
        "by_source_domain": dict(sorted(by_domain.items())),
        "by_residual_severity": dict(sorted(by_residual.items())),
        "by_effective_exposure": dict(sorted(by_exposure.items())),
        "lateral_movement_warnings": sum(1 for row in rows if row.lateral_movement_warning),
    }
