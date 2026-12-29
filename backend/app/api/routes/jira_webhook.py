from __future__ import annotations

import hmac

from fastapi import APIRouter, Header, HTTPException, status

from app.core.container import get_container
from app.core.db import rls_session
from app.schemas.ingestion import JiraWebhookPayload
from app.services import jira_service

router = APIRouter(prefix="/jira", tags=["jira"])


@router.post("/webhook")
def jira_webhook(
    payload: JiraWebhookPayload,
    x_sac_webhook_token: str | None = Header(default=None, alias="X-SAC-Webhook-Token"),
) -> dict:
    container = get_container()
    secret, configured = jira_service.resolve_webhook_secret(container.settings, payload.tenant_id)
    if not configured:
        raise HTTPException(status_code=status.HTTP_503_SERVICE_UNAVAILABLE, detail="Jira webhook is not configured")
    if not x_sac_webhook_token or secret is None or not hmac.compare_digest(x_sac_webhook_token, secret):
        reason = "tenant_token_mismatch" if secret is None else "invalid_webhook_token"
        container.audit.log(
            "jira.webhook_rejected",
            actor_subject="jira-webhook",
            actor_role="SYSTEM",
            tenant_id=payload.tenant_id,
            project_id=payload.project_id,
            outcome="DENIED",
            metadata={"issue_key": payload.issue_key, "reason": reason},
        )
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid webhook token for tenant")
    # Run as DEV_INFRA: the DB RLS policy + trg_findings_guard trigger enforce at PostgreSQL layer
    # that the webhook can only move status within OPEN/IN_PROGRESS/READY_FOR_RETEST and never
    # touches disposition, CLOSED, or any other finding column.
    with rls_session(
        tenant_id=payload.tenant_id,
        role="DEV_INFRA",
        project_scope=str(payload.project_id),
        subject="jira-webhook",
    ) as session:
        result = jira_service.handle_jira_webhook(session, payload=payload)
    container.audit.log(
        "jira.webhook_processed",
        actor_subject="jira-webhook",
        actor_role="SYSTEM",
        tenant_id=payload.tenant_id,
        project_id=payload.project_id,
        resource_type="finding",
        resource_id=payload.issue_key,
        outcome="SUCCESS" if result["applied"] else "NO_CHANGE",
        metadata={
            "issue_key": payload.issue_key,
            "fingerprint": payload.fingerprint,
            "applied": result["applied"],
            "reason": result["reason"],
            "status": result["status"],
        },
    )
    return result
