from __future__ import annotations

from app.core.crypto import EnvelopeCipher
from app.core.rbac import Role, can_view_exploit_notes
from app.models import Finding
from app.schemas.finding import FindingOut

MASKED_FINDING_FIELDS = ("sac_exploit_notes", "va_raw_evidence")


def decrypt_finding_secrets(
    finding: Finding,
    cipher: EnvelopeCipher,
    *,
    role: Role,
    actor_role: str,
) -> tuple[str | None, str | None]:
    """Decrypt SAC-only payloads. Returns (None, None) for roles that must never see them."""
    if not can_view_exploit_notes(role) or finding.dek_wrapped is None:
        return None, None
    notes = None
    raw_evidence = None
    if finding.sac_exploit_notes_enc is not None:
        notes = cipher.decrypt_column(
            finding.sac_exploit_notes_enc,
            finding.dek_wrapped,
            table="findings",
            column="sac_exploit_notes_enc",
            tenant_id=finding.tenant_id,
            project_id=str(finding.project_id),
            row_id=str(finding.finding_id),
            actor_role=actor_role,
        ).decode("utf-8")
    if finding.va_raw_evidence_enc is not None:
        raw_evidence = cipher.decrypt_column(
            finding.va_raw_evidence_enc,
            finding.dek_wrapped,
            table="findings",
            column="va_raw_evidence_enc",
            tenant_id=finding.tenant_id,
            project_id=str(finding.project_id),
            row_id=str(finding.finding_id),
            actor_role=actor_role,
        ).decode("utf-8")
    return notes, raw_evidence


def serialize_finding(
    finding: Finding,
    asset_keys: list[str],
    *,
    role: Role,
    notes: str | None = None,
    raw_evidence: str | None = None,
) -> dict:
    payload = FindingOut(
        finding_id=finding.finding_id,
        project_id=finding.project_id,
        fingerprint=finding.fingerprint,
        jira_tag=finding.jira_tag,
        owner_type=finding.owner_type,
        owner_team=finding.owner_team,
        severity=finding.severity,
        vex_status=finding.vex_status,
        status=finding.status,
        disposition=finding.disposition,
        risk_acceptance_review_date=finding.risk_acceptance_review_date,
        external_approver_name=finding.external_approver_name,
        approval_reference=finding.approval_reference,
        jira_issue_key=finding.jira_issue_key,
        jira_pushed_at=finding.jira_pushed_at,
        rule_id=finding.rule_id,
        target_key=finding.target_key,
        title=finding.title,
        evidence_summary=finding.evidence_summary,
        recommendation=finding.recommendation,
        va_metadata=finding.va_metadata or {},
        affected_asset_keys=asset_keys,
        sac_exploit_notes=notes,
        va_raw_evidence=raw_evidence,
        created_at=finding.created_at,
        updated_at=finding.updated_at,
    ).model_dump(mode="json")
    if not can_view_exploit_notes(role):
        for field in MASKED_FINDING_FIELDS:
            payload.pop(field, None)
    return payload
