from __future__ import annotations

from datetime import datetime, timezone
from typing import Any
from uuid import UUID

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models import Asset, Finding, FindingAffectedAsset
from app.ports.issue_tracker import IIssueTracker, IssueDraft

JIRA_STATUS_MAP = {
    "to do": "OPEN",
    "open": "OPEN",
    "backlog": "OPEN",
    "reopened": "OPEN",
    "new": "OPEN",
    "in progress": "IN_PROGRESS",
    "in review": "IN_PROGRESS",
    "in development": "IN_PROGRESS",
    "ready for retest": "READY_FOR_RETEST",
    "ready for qa": "READY_FOR_RETEST",
    "ready for test": "READY_FOR_RETEST",
}
JIRA_CLOSING_STATUSES = frozenset(
    {"done", "closed", "resolved", "complete", "completed", "won't do", "wont do", "cancelled", "canceled", "rejected"}
)
JIRA_EXCLUDED_FINDING_STATUSES = ("SUPPRESSED_BY_VEX", "PENDING_DECOMMISSION", "OBSOLETE")
JIRA_FINAL_FINDING_STATUSES = frozenset({"CLOSED", "SUPPRESSED_BY_VEX", "PENDING_DECOMMISSION", "OBSOLETE"})


def parse_tenant_webhook_secrets(raw: str) -> dict[str, str]:
    """Parse SAC_JIRA_WEBHOOK_TENANT_SECRETS ("tenant-a:secret-a,tenant-b:secret-b")."""
    mapping: dict[str, str] = {}
    for item in (raw or "").split(","):
        item = item.strip()
        if not item or ":" not in item:
            continue
        tenant, _, secret = item.partition(":")
        tenant = tenant.strip()
        secret = secret.strip()
        if tenant and secret:
            mapping[tenant] = secret
    return mapping


def resolve_webhook_secret(settings: Any, tenant_id: str) -> tuple[str | None, bool]:
    """Return (secret_for_tenant, any_secret_configured).

    Per-tenant secrets take precedence and bind each token to exactly one tenant; the global
    SAC_JIRA_WEBHOOK_SECRET is only a fallback when no per-tenant map is configured.
    """
    tenant_map = parse_tenant_webhook_secrets(getattr(settings, "jira_webhook_tenant_secrets", ""))
    if tenant_map:
        return tenant_map.get(tenant_id), True
    global_secret = getattr(settings, "jira_webhook_secret", "")
    if global_secret:
        return global_secret, True
    return None, False


def _affected_keys(session: Session, project_id: UUID) -> dict[UUID, list[str]]:
    rows = session.execute(
        select(FindingAffectedAsset.finding_id, Asset.asset_key)
        .join(Asset, Asset.asset_id == FindingAffectedAsset.asset_id)
        .where(FindingAffectedAsset.project_id == project_id)
        .order_by(Asset.asset_key)
    ).all()
    mapping: dict[UUID, list[str]] = {}
    for finding_id, asset_key in rows:
        mapping.setdefault(finding_id, []).append(asset_key)
    return mapping


def _build_description(finding: Finding, asset_keys: list[str]) -> str:
    lines = [
        f"SAC Threat Modeling finding [{finding.jira_tag}]",
        f"Fingerprint: {finding.fingerprint}",
        f"Rule/CVE: {finding.rule_id or 'N/A'}",
        f"Target: {finding.target_key or 'N/A'}",
        f"Severity: {finding.severity}",
        f"Owner team: {finding.owner_team} ({finding.owner_type})",
        f"Affected assets: {', '.join(asset_keys) or 'none'}",
        f"VEX status: {finding.vex_status}",
        "",
        f"Evidence summary: {finding.evidence_summary or 'N/A'}",
        f"Recommendation: {finding.recommendation or 'N/A'}",
        "",
        "Status sync from Jira is capped at READY_FOR_RETEST; findings are closed only by SAC after retest.",
    ]
    return "\n".join(lines)


def sync_findings_to_jira(
    session: Session,
    *,
    project_id: UUID,
    tracker: IIssueTracker,
    project_key: str,
    actor_role: str | None = None,
) -> dict[str, Any]:
    conditions = [
        Finding.project_id == project_id,
        Finding.jira_issue_key.is_(None),
        Finding.status.not_in(JIRA_EXCLUDED_FINDING_STATUSES),
    ]
    if actor_role != "VA_LEAD":
        conditions.append(Finding.disposition != "ACCEPT")
    findings = list(
        session.scalars(
            select(Finding)
            .where(*conditions)
            .order_by(Finding.created_at, Finding.fingerprint)
        ).all()
    )
    keys_map = _affected_keys(session, project_id)
    pushed: list[dict[str, Any]] = []
    for finding in findings:
        draft = IssueDraft(
            fingerprint=finding.fingerprint,
            tag=finding.jira_tag,
            summary=f"[{finding.jira_tag}] {finding.title}",
            description=_build_description(finding, keys_map.get(finding.finding_id, [])),
            owner_team=finding.owner_team,
            severity=finding.severity,
            project_key=project_key,
            labels=(finding.jira_tag, "sac-tm", f"fp-{finding.fingerprint[:12]}"),
        )
        ref = tracker.create_issue(draft)
        finding.jira_issue_key = ref.issue_key
        finding.jira_pushed_at = datetime.now(timezone.utc)
        pushed.append(
            {
                "finding_id": str(finding.finding_id),
                "issue_key": ref.issue_key,
                "jira_tag": finding.jira_tag,
                "fingerprint": finding.fingerprint,
            }
        )
    session.flush()
    return {"pushed": len(pushed), "issues": pushed}


def handle_jira_webhook(session: Session, *, payload: Any) -> dict[str, Any]:
    """Apply a Jira webhook update to one finding. Never sets CLOSED; status is capped at READY_FOR_RETEST."""
    finding = session.scalars(
        select(Finding).where(
            Finding.tenant_id == payload.tenant_id,
            Finding.project_id == payload.project_id,
            Finding.fingerprint == payload.fingerprint,
            Finding.jira_issue_key == payload.issue_key,
        )
    ).first()
    if finding is None:
        return {"applied": False, "reason": "finding_not_found", "status": None, "issue_key": payload.issue_key}

    result: dict[str, Any] = {
        "applied": False,
        "reason": "no_change",
        "status": finding.status,
        "previous_status": finding.status,
        "issue_key": payload.issue_key,
    }
    if payload.status:
        raw = payload.status.strip().lower()
        if raw in JIRA_CLOSING_STATUSES:
            result["reason"] = "closing_status_rejected"
            return result
        mapped = JIRA_STATUS_MAP.get(raw)
        if mapped is None:
            result["reason"] = "unmapped_status"
            return result
        if finding.status in JIRA_FINAL_FINDING_STATUSES:
            result["reason"] = "finding_finalized"
            return result
        if finding.disposition == "ACCEPT":
            result["reason"] = "finding_risk_accepted"
            return result
        if mapped != finding.status:
            finding.status = mapped
            result["applied"] = True
            result["status"] = mapped
            result["reason"] = "status_synced"
    if payload.comment:
        result["comment_logged"] = True
        if not result["applied"]:
            result["applied"] = True
            result["reason"] = "comment_logged"
    session.flush()
    return result
