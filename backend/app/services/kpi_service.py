"""KPI Dashboard metrics computed directly from PostgreSQL (RLS-scoped session)."""
from __future__ import annotations

from datetime import date, datetime, timedelta, timezone
from uuid import UUID

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models import AiAdvisoryProposal, Assumption, Finding

SEVERITIES = ("Critical", "High", "Medium", "Low")
JIRA_TAGS = ("TM-Design", "VA-CVE")
OWNER_TYPES = ("APP", "INFRA_SIDECAR", "SHARED_BASE")
STATUSES = (
    "OPEN",
    "IN_PROGRESS",
    "READY_FOR_RETEST",
    "NEEDS_CHECK",
    "CLOSED",
    "SUPPRESSED_BY_VEX",
    "PENDING_DECOMMISSION",
    "OBSOLETE",
)


def compute_kpi(session: Session, project_id: UUID, *, today: date | None = None) -> dict:
    today = today or date.today()
    findings = list(session.scalars(select(Finding).where(Finding.project_id == project_id)).all())
    assumptions = list(session.scalars(select(Assumption).where(Assumption.project_id == project_id)).all())
    proposals = list(session.scalars(select(AiAdvisoryProposal).where(AiAdvisoryProposal.project_id == project_id)).all())

    by_severity = {s: 0 for s in SEVERITIES}
    by_jira_tag = {t: 0 for t in JIRA_TAGS}
    by_owner_type = {o: 0 for o in OWNER_TYPES}
    by_status = {s: 0 for s in STATUSES}
    tm_by_severity = {s: 0 for s in SEVERITIES}
    va_by_severity = {s: 0 for s in SEVERITIES}
    compliance_by_severity = {s: 0 for s in SEVERITIES}
    compliance_total = 0
    compliance_needs_check = 0
    for finding in findings:
        if finding.severity in by_severity:
            by_severity[finding.severity] += 1
        if finding.jira_tag in by_jira_tag:
            by_jira_tag[finding.jira_tag] += 1
        if finding.owner_type in by_owner_type:
            by_owner_type[finding.owner_type] += 1
        if finding.status in by_status:
            by_status[finding.status] += 1
        if finding.jira_tag == "TM-Design" and finding.severity in tm_by_severity:
            tm_by_severity[finding.severity] += 1
        if finding.jira_tag == "VA-CVE" and finding.severity in va_by_severity:
            va_by_severity[finding.severity] += 1
        if finding.jira_tag == "COMPLIANCE":
            compliance_total += 1
            if finding.severity in compliance_by_severity:
                compliance_by_severity[finding.severity] += 1
            if finding.status == "NEEDS_CHECK":
                compliance_needs_check += 1
    if compliance_total:
        by_jira_tag["COMPLIANCE"] = compliance_total

    accepted = sum(1 for p in proposals if p.status == "ACCEPTED")
    dismissed = sum(1 for p in proposals if p.status == "DISMISSED")
    pending_review = sum(1 for p in proposals if p.status == "PENDING_REVIEW")
    reviewed = accepted + dismissed
    acceptance_rate = round(accepted / reviewed, 4) if reviewed else None
    false_positive_rate = round(dismissed / reviewed, 4) if reviewed else None

    overdue_assumptions = [
        a for a in assumptions if a.due_date is not None and a.due_date < today and a.status not in ("VERIFIED", "CLOSED")
    ]
    risk_accepted = [f for f in findings if f.disposition == "ACCEPT"]
    overdue_risk_acceptance = [
        f for f in risk_accepted if f.risk_acceptance_review_date is not None and f.risk_acceptance_review_date < today
    ]
    due_soon_cutoff = today + timedelta(days=30)
    due_soon_risk_acceptance = [
        f
        for f in risk_accepted
        if f.risk_acceptance_review_date is not None and today <= f.risk_acceptance_review_date <= due_soon_cutoff
    ]
    tier1 = [f for f in findings if f.severity in ("Critical", "High")]
    tier1_closed = [f for f in tier1 if f.status == "CLOSED"]
    tier1_closure_rate = round(len(tier1_closed) / len(tier1), 4) if tier1 else None

    return {
        "project_id": str(project_id),
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "findings": {
            "total": len(findings),
            "by_severity": by_severity,
            "by_jira_tag": by_jira_tag,
            "by_owner_type": by_owner_type,
            "by_status": by_status,
            "tm_design": {"total": by_jira_tag["TM-Design"], "by_severity": tm_by_severity},
            "va_cve": {"total": by_jira_tag["VA-CVE"], "by_severity": va_by_severity},
            "compliance": {
                "total": compliance_total,
                "by_severity": compliance_by_severity,
                "needs_check": compliance_needs_check,
            },
            "vex_suppressed": sum(1 for f in findings if f.status == "SUPPRESSED_BY_VEX"),
            "pending_decommission": sum(1 for f in findings if f.status == "PENDING_DECOMMISSION"),
        },
        "ai_advisory": {
            "has_proposals": bool(proposals),
            "total": len(proposals),
            "pending_review": pending_review,
            "accepted": accepted,
            "dismissed": dismissed,
            "reviewed": reviewed,
            "acceptance_rate": acceptance_rate,
            "false_positive_rate": false_positive_rate,
        },
        "governance": {
            "assumptions_total": len(assumptions),
            "assumptions_overdue": len(overdue_assumptions),
            "risk_acceptance_total": len(risk_accepted),
            "risk_acceptance_overdue": len(overdue_risk_acceptance),
            "risk_acceptance_due_soon": len(due_soon_risk_acceptance),
            "tier1_total": len(tier1),
            "tier1_closed": len(tier1_closed),
            "tier1_closure_rate": tier1_closure_rate,
        },
    }
