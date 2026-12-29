"""Secure Cloud AI orchestration: preview -> confirm token -> analyze -> advisory queue -> SAC review.

The NODE_xx/FLOW_xx mapping only ever lives in local variables of a single request; it is
never written to the DB, audit log, or any cache (no Redis).
"""
from __future__ import annotations

import json
import uuid
from datetime import datetime, timezone
from typing import Any
from uuid import UUID

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.ai_gateway import (
    ConfirmTokenError,
    GuardrailViolationError,
    build_outbound_projection,
    de_mask_items,
    ground_items,
    issue_confirm_token,
    scan_payload,
    verify_confirm_token,
)
from app.ai_gateway.prompts import THREAT_MODELING_SYSTEM_PROMPT
from app.core.container import get_container
from app.engines.fingerprint import make_fingerprint
from app.models import AiAdvisoryProposal, Asset, Finding, FindingAffectedAsset, Flow, Project
from app.ports.ai import AiPolicyDisabledError, AiProviderError, AiRequest
from app.schemas.ai import AiProposalOut


class PayloadChangedError(Exception):
    pass


class AiProviderUnavailableError(Exception):
    pass


class AiInvalidResponseError(Exception):
    pass


class ProposalNotFoundError(Exception):
    pass


class ProposalAlreadyReviewedError(Exception):
    pass


def _load_graph(session: Session, project_id: UUID) -> tuple[list[Asset], list[Flow]]:
    assets = list(session.scalars(select(Asset).where(Asset.project_id == project_id).order_by(Asset.asset_key)).all())
    flows = list(session.scalars(select(Flow).where(Flow.project_id == project_id).order_by(Flow.flow_key)).all())
    return assets, flows


def _parse_ai_json(content: str) -> dict[str, Any]:
    text = (content or "").strip()
    if text.startswith("```"):
        text = text.split("```", 2)[1] if text.count("```") >= 2 else text
        if text.lstrip().lower().startswith("json"):
            text = text.lstrip()[4:]
    start = text.find("{")
    end = text.rfind("}")
    if start < 0 or end <= start:
        raise AiInvalidResponseError("AI response is not a JSON object")
    try:
        parsed = json.loads(text[start : end + 1])
    except json.JSONDecodeError as exc:
        raise AiInvalidResponseError("AI response is not valid JSON") from exc
    if not isinstance(parsed, dict):
        raise AiInvalidResponseError("AI response must be a JSON object")
    return parsed


def serialize_proposal(proposal: AiAdvisoryProposal) -> dict[str, Any]:
    return AiProposalOut.model_validate(proposal).model_dump(mode="json")


def preview(session: Session, project: Project, user: Any) -> dict[str, Any]:
    container = get_container()
    assets, flows = _load_graph(session, project.project_id)
    projection = build_outbound_projection(assets, flows)
    violations = scan_payload(projection.payload, project.glossary_terms or [])
    if violations:
        raise GuardrailViolationError(violations)
    token = issue_confirm_token(
        container.settings.ai_confirm_secret,
        tenant_id=project.tenant_id,
        project_id=str(project.project_id),
        actor_sub=user.subject,
        payload_sha256=projection.payload_sha256,
        ttl_seconds=container.settings.ai_confirm_token_ttl_seconds,
    )
    result = {
        "project_id": str(project.project_id),
        "ai_policy": project.ai_policy,
        "payload": projection.payload,
        "payload_sha256": projection.payload_sha256,
        "confirm_token": token,
        "expires_in_seconds": min(max(int(container.settings.ai_confirm_token_ttl_seconds), 1), 600),
        "guardrail": {
            "ok": True,
            "checks": [
                "secret_regex",
                "uri_ip_fqdn_regex",
                "vietnamese_text",
                "prompt_injection",
                "glossary_terms",
            ],
            "violations": [],
        },
        "counts": {"nodes": len(projection.payload["nodes"]), "flows": len(projection.payload["flows"])},
    }
    container.audit.log(
        "ai.preview_generated",
        user=user,
        project_id=project.project_id,
        resource_type="ai_preview",
        metadata={
            "payload_sha256": projection.payload_sha256,
            "node_count": result["counts"]["nodes"],
            "flow_count": result["counts"]["flows"],
        },
    )
    return result


def analyze(session: Session, project: Project, user: Any, confirm_token: str) -> dict[str, Any]:
    container = get_container()
    claims = verify_confirm_token(
        container.settings.ai_confirm_secret,
        confirm_token,
        tenant_id=project.tenant_id,
        project_id=str(project.project_id),
        actor_sub=user.subject,
    )
    assets, flows = _load_graph(session, project.project_id)
    projection = build_outbound_projection(assets, flows)
    if projection.payload_sha256 != claims.payload_sha256:
        raise PayloadChangedError("Project data changed after preview; run preview again")
    violations = scan_payload(projection.payload, project.glossary_terms or [])
    if violations:
        raise GuardrailViolationError(violations)

    provider = container.ai_provider
    if not provider.is_enabled():
        raise AiProviderUnavailableError("Cloud AI provider is not configured or ZDR is not enabled")
    request = AiRequest(
        model=container.settings.ai_model or "sac-zdr",
        system_prompt=THREAT_MODELING_SYSTEM_PROMPT,
        user_payload=projection.payload,
        temperature=0.1,
        max_tokens=2048,
        request_id=str(uuid.uuid4()),
    )
    try:
        response = provider.complete(request)
    except AiPolicyDisabledError as exc:
        raise AiProviderUnavailableError(str(exc)) from exc
    except AiProviderError:
        raise

    parsed = _parse_ai_json(response.content)
    raw_items = parsed.get("items")
    if not isinstance(raw_items, list):
        raise AiInvalidResponseError("AI response must contain an 'items' list")

    grounded, dropped = ground_items(raw_items, projection.payload)
    demasked = de_mask_items(grounded, projection.node_mapping, projection.flow_mapping)

    existing_keys = {
        (row.target_id, row.title, row.evidence_flag)
        for row in session.scalars(
            select(AiAdvisoryProposal).where(
                AiAdvisoryProposal.project_id == project.project_id,
                AiAdvisoryProposal.payload_sha256 == projection.payload_sha256,
            )
        ).all()
    }
    created: list[AiAdvisoryProposal] = []
    duplicates_skipped = 0
    for item in demasked:
        key = (item["target_id"], item["title"], item["evidence_flag"])
        if key in existing_keys:
            duplicates_skipped += 1
            continue
        proposal = AiAdvisoryProposal(
            proposal_id=uuid.uuid4(),
            tenant_id=project.tenant_id,
            project_id=project.project_id,
            target_id=item["target_id"],
            target_kind=item["target_kind"],
            title=item["title"],
            severity=item["severity"],
            evidence_flag=item["evidence_flag"],
            rationale=item["rationale"],
            recommendation=item["recommendation"],
            status="PENDING_REVIEW",
            payload_sha256=projection.payload_sha256,
            model=response.model,
            created_by=user.subject,
        )
        session.add(proposal)
        created.append(proposal)
        existing_keys.add(key)
    session.flush()

    container.audit.log(
        "ai.analysis_completed",
        user=user,
        project_id=project.project_id,
        resource_type="ai_analysis",
        metadata={
            "payload_sha256": projection.payload_sha256,
            "proposed_count": len(raw_items),
            "grounded_count": len(demasked),
            "dropped_count": dropped,
            "duplicates_skipped": duplicates_skipped,
            "model": response.model,
        },
    )
    return {
        "payload_sha256": projection.payload_sha256,
        "model": response.model,
        "proposals": [serialize_proposal(p) for p in created],
        "proposed_count": len(raw_items),
        "grounded_count": len(demasked),
        "dropped_count": dropped,
        "duplicates_skipped": duplicates_skipped,
    }


def list_proposals(session: Session, project_id: UUID, status: str | None = None) -> list[dict[str, Any]]:
    query = select(AiAdvisoryProposal).where(AiAdvisoryProposal.project_id == project_id)
    if status:
        query = query.where(AiAdvisoryProposal.status == status)
    rows = session.scalars(query.order_by(AiAdvisoryProposal.created_at.desc())).all()
    return [serialize_proposal(row) for row in rows]


def _get_proposal(session: Session, project_id: UUID, proposal_id: UUID) -> AiAdvisoryProposal:
    proposal = session.get(AiAdvisoryProposal, proposal_id)
    if proposal is None or proposal.project_id != project_id:
        raise ProposalNotFoundError("AI proposal not found")
    return proposal


def accept_proposal(session: Session, project: Project, user: Any, proposal_id: UUID) -> dict[str, Any]:
    container = get_container()
    proposal = _get_proposal(session, project.project_id, proposal_id)
    if proposal.status != "PENDING_REVIEW":
        raise ProposalAlreadyReviewedError(f"Proposal is already {proposal.status}")

    fingerprint = make_fingerprint(str(project.project_id), proposal.target_id, "AI-ADVISORY", proposal.title)
    finding = session.scalars(
        select(Finding).where(Finding.project_id == project.project_id, Finding.fingerprint == fingerprint)
    ).first()
    finding_created = False
    if finding is None:
        affected_assets: list[Asset] = []
        owner_team = "Team-SAC"
        if proposal.target_kind == "ASSET":
            asset = session.scalars(
                select(Asset).where(Asset.project_id == project.project_id, Asset.asset_key == proposal.target_id)
            ).first()
            if asset is not None:
                affected_assets = [asset]
                owner_team = asset.owner_team
        else:
            flow = session.scalars(
                select(Flow).where(Flow.project_id == project.project_id, Flow.flow_key == proposal.target_id)
            ).first()
            if flow is not None:
                affected_assets = list(
                    session.scalars(
                        select(Asset).where(
                            Asset.project_id == project.project_id,
                            Asset.asset_key.in_([flow.source_asset_key, flow.target_asset_key]),
                        )
                    ).all()
                )
                source_asset = next((a for a in affected_assets if a.asset_key == flow.source_asset_key), None)
                if source_asset is not None:
                    owner_team = source_asset.owner_team
        finding_id = uuid.uuid4()
        finding = Finding(
            finding_id=finding_id,
            tenant_id=project.tenant_id,
            project_id=project.project_id,
            fingerprint=fingerprint,
            jira_tag="TM-Design",
            owner_type="APP",
            owner_team=owner_team,
            severity=proposal.severity,
            vex_status="AFFECTED",
            status="OPEN",
            disposition="MITIGATE",
            rule_id="AI-ADVISORY",
            target_key=proposal.target_id,
            title=proposal.title,
            evidence_summary=f"evidence_flag={proposal.evidence_flag}; {proposal.rationale}"[:4000],
            recommendation=proposal.recommendation[:4000],
        )
        session.add(finding)
        for asset in affected_assets:
            session.add(
                FindingAffectedAsset(
                    finding_id=finding_id,
                    asset_id=asset.asset_id,
                    tenant_id=project.tenant_id,
                    project_id=project.project_id,
                )
            )
        session.flush()
        finding_created = True

    proposal.status = "ACCEPTED"
    proposal.reviewed_by = user.subject
    proposal.reviewed_at = datetime.now(timezone.utc)
    proposal.finding_id = finding.finding_id
    session.flush()
    container.audit.log(
        "ai.proposal_accepted",
        user=user,
        project_id=project.project_id,
        resource_type="ai_proposal",
        resource_id=proposal.proposal_id,
        metadata={
            "proposal_id": str(proposal.proposal_id),
            "finding_id": str(finding.finding_id),
            "payload_sha256": proposal.payload_sha256,
            "target_kind": proposal.target_kind,
            "finding_created": finding_created,
        },
    )
    return {
        "proposal": serialize_proposal(proposal),
        "finding": {
            "finding_id": str(finding.finding_id),
            "fingerprint": finding.fingerprint,
            "jira_tag": finding.jira_tag,
            "rule_id": finding.rule_id,
            "target_key": finding.target_key,
            "title": finding.title,
            "severity": finding.severity,
            "status": finding.status,
        },
        "finding_created": finding_created,
    }


def dismiss_proposal(session: Session, project: Project, user: Any, proposal_id: UUID, reason: str) -> dict[str, Any]:
    container = get_container()
    proposal = _get_proposal(session, project.project_id, proposal_id)
    if proposal.status != "PENDING_REVIEW":
        raise ProposalAlreadyReviewedError(f"Proposal is already {proposal.status}")
    proposal.status = "DISMISSED"
    proposal.reviewed_by = user.subject
    proposal.reviewed_at = datetime.now(timezone.utc)
    proposal.dismiss_reason = reason.strip()
    session.flush()
    container.audit.log(
        "ai.proposal_dismissed",
        user=user,
        project_id=project.project_id,
        resource_type="ai_proposal",
        resource_id=proposal.proposal_id,
        metadata={
            "proposal_id": str(proposal.proposal_id),
            "payload_sha256": proposal.payload_sha256,
        },
    )
    return {"proposal": serialize_proposal(proposal)}
