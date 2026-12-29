"""Risk service: auto-generate, CRUD, review workflow and grounded AI enrichment."""
from __future__ import annotations

import hashlib
import json
import uuid
from typing import Any
from uuid import UUID

from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.ai_gateway import GuardrailViolationError, build_outbound_projection, de_mask_items, ground_items, scan_payload
from app.ai_gateway.prompts import RISK_ENRICH_SYSTEM_PROMPT
from app.core.container import get_container
from app.engines.risk_generator import generate_risks
from app.models import Asset, AttackScenario, DiagramRisk, Finding, FindingAffectedAsset, Flow, Project
from app.ports.ai import AiPolicyDisabledError, AiProviderError, AiRequest
from app.schemas.risk import RiskCreate, RiskUpdate
from app.services.ai_service import AiInvalidResponseError, AiProviderUnavailableError

AI_RISK_RULE_PREFIX = "AI-RISK-"


class RiskNotFoundError(Exception):
    pass


class RiskValidationError(Exception):
    pass


class RiskConflictError(Exception):
    pass


def load_finding_dicts(session: Session, project_id: UUID) -> list[dict[str, Any]]:
    findings = list(
        session.scalars(select(Finding).where(Finding.project_id == project_id).order_by(Finding.created_at)).all()
    )
    keys_map: dict[UUID, list[str]] = {}
    for finding_id, asset_key in session.execute(
        select(FindingAffectedAsset.finding_id, Asset.asset_key)
        .join(Asset, Asset.asset_id == FindingAffectedAsset.asset_id)
        .where(FindingAffectedAsset.project_id == project_id)
        .order_by(Asset.asset_key)
    ).all():
        keys_map.setdefault(finding_id, []).append(asset_key)
    return [
        {
            "finding_id": str(f.finding_id),
            "jira_tag": f.jira_tag,
            "severity": f.severity,
            "status": f.status,
            "rule_id": f.rule_id,
            "target_key": f.target_key,
            "affected_asset_keys": keys_map.get(f.finding_id, []),
        }
        for f in findings
    ]


def _asset_maps(session: Session, project_id: UUID) -> tuple[list[Asset], dict[str, Asset]]:
    assets = list(session.scalars(select(Asset).where(Asset.project_id == project_id).order_by(Asset.asset_key)).all())
    return assets, {str(a.asset_id): a for a in assets}


def _flow_maps(session: Session, project_id: UUID) -> tuple[list[Flow], dict[str, Flow]]:
    flows = list(session.scalars(select(Flow).where(Flow.project_id == project_id).order_by(Flow.flow_key)).all())
    return flows, {str(f.flow_id): f for f in flows}


def serialize_risk(risk: DiagramRisk, assets_by_id: dict[str, Asset], flows_by_id: dict[str, Flow]) -> dict[str, Any]:
    asset = assets_by_id.get(str(risk.asset_id)) if risk.asset_id else None
    flow = flows_by_id.get(str(risk.flow_id)) if risk.flow_id else None
    return {
        "risk_id": risk.risk_id,
        "project_id": risk.project_id,
        "target_type": risk.target_type,
        "asset_id": risk.asset_id,
        "flow_id": risk.flow_id,
        "asset_key": asset.asset_key if asset else None,
        "flow_key": flow.flow_key if flow else None,
        "rule_id": risk.rule_id,
        "source_origin": risk.source_origin,
        "sources": list(risk.sources or []),
        "mitre_tactic": risk.mitre_tactic,
        "mitre_technique": risk.mitre_technique,
        "title": risk.title,
        "severity": risk.severity,
        "confidence": risk.confidence,
        "review_status": risk.review_status,
        "required_privilege": risk.required_privilege,
        "granted_privilege": risk.granted_privilege,
        "condition_tree": risk.condition_tree or {},
        "compensating_control": risk.compensating_control,
        "exploit_action_template": risk.exploit_action_template,
        "created_at": risk.created_at,
        "updated_at": risk.updated_at,
    }


def list_risks(session: Session, project_id: UUID) -> list[dict[str, Any]]:
    risks = list(
        session.scalars(
            select(DiagramRisk).where(DiagramRisk.project_id == project_id).order_by(DiagramRisk.created_at, DiagramRisk.rule_id)
        ).all()
    )
    _, assets_by_id = _asset_maps(session, project_id)
    _, flows_by_id = _flow_maps(session, project_id)
    return [serialize_risk(risk, assets_by_id, flows_by_id) for risk in risks]


def _apply_payload(risk: DiagramRisk, payload: dict[str, Any]) -> None:
    for field in (
        "target_type",
        "asset_id",
        "flow_id",
        "rule_id",
        "source_origin",
        "sources",
        "mitre_tactic",
        "mitre_technique",
        "title",
        "severity",
        "confidence",
        "review_status",
        "required_privilege",
        "granted_privilege",
        "condition_tree",
        "compensating_control",
        "exploit_action_template",
    ):
        if field in payload:
            setattr(risk, field, payload[field])


def auto_generate(session: Session, project: Project, user: Any) -> dict[str, Any]:
    container = get_container()
    assets, assets_by_id = _asset_maps(session, project.project_id)
    flows, flows_by_id = _flow_maps(session, project.project_id)
    findings = load_finding_dicts(session, project.project_id)
    existing = list(session.scalars(select(DiagramRisk).where(DiagramRisk.project_id == project.project_id)).all())
    result = generate_risks(assets, flows, findings, existing_risks=existing)
    created_risks: list[DiagramRisk] = []
    for payload in result["create"]:
        risk = DiagramRisk(
            risk_id=uuid.uuid4(),
            tenant_id=project.tenant_id,
            project_id=project.project_id,
            **payload,
        )
        session.add(risk)
        created_risks.append(risk)
    for payload in result["update"]:
        risk = session.get(DiagramRisk, payload["risk_id"])
        if risk is None or risk.project_id != project.project_id:
            continue
        _apply_payload(risk, payload)
    session.flush()
    container.audit.log(
        "risks.auto_generated",
        user=user,
        project_id=project.project_id,
        resource_type="project",
        resource_id=project.project_id,
        metadata={
            "created": len(result["create"]),
            "updated": len(result["update"]),
            "preserved": result["preserved"],
            "skipped": result["skipped"],
        },
    )
    risks = list(
        session.scalars(select(DiagramRisk).where(DiagramRisk.project_id == project.project_id).order_by(DiagramRisk.created_at, DiagramRisk.rule_id)).all()
    )
    return {
        "created": len(result["create"]),
        "updated": len(result["update"]),
        "preserved": result["preserved"],
        "skipped": result["skipped"],
        "total": len(risks),
        "risks": [serialize_risk(risk, assets_by_id, flows_by_id) for risk in risks],
    }


def _validate_target(session: Session, project_id: UUID, payload: RiskCreate) -> None:
    if payload.target_type == "NODE":
        if payload.asset_id is None or payload.flow_id is not None:
            raise RiskValidationError("NODE risk requires asset_id and no flow_id")
        asset = session.get(Asset, payload.asset_id)
        if asset is None or asset.project_id != project_id:
            raise RiskValidationError("asset_id does not belong to project")
    else:
        if payload.flow_id is None or payload.asset_id is not None:
            raise RiskValidationError("FLOW risk requires flow_id and no asset_id")
        flow = session.get(Flow, payload.flow_id)
        if flow is None or flow.project_id != project_id:
            raise RiskValidationError("flow_id does not belong to project")


def create_risk(session: Session, project: Project, user: Any, payload: RiskCreate) -> dict[str, Any]:
    container = get_container()
    _validate_target(session, project.project_id, payload)
    risk = DiagramRisk(
        risk_id=uuid.uuid4(),
        tenant_id=project.tenant_id,
        project_id=project.project_id,
        **payload.model_dump(),
    )
    session.add(risk)
    try:
        session.flush()
    except IntegrityError as exc:
        raise RiskConflictError("Risk already exists for this target and rule_id") from exc
    container.audit.log(
        "risk.created",
        user=user,
        project_id=project.project_id,
        resource_type="risk",
        resource_id=risk.risk_id,
        metadata={"rule_id": risk.rule_id, "target_type": risk.target_type, "severity": risk.severity},
    )
    _, assets_by_id = _asset_maps(session, project.project_id)
    _, flows_by_id = _flow_maps(session, project.project_id)
    return serialize_risk(risk, assets_by_id, flows_by_id)


def _get_risk(session: Session, project_id: UUID, risk_id: UUID) -> DiagramRisk:
    risk = session.get(DiagramRisk, risk_id)
    if risk is None or risk.project_id != project_id:
        raise RiskNotFoundError("Risk not found")
    return risk


def update_risk(session: Session, project: Project, user: Any, risk_id: UUID, payload: RiskUpdate) -> dict[str, Any]:
    container = get_container()
    risk = _get_risk(session, project.project_id, risk_id)
    changes = payload.model_dump(exclude_unset=True)
    for field, value in changes.items():
        setattr(risk, field, value)
    session.flush()
    container.audit.log(
        "risk.updated",
        user=user,
        project_id=project.project_id,
        resource_type="risk",
        resource_id=risk.risk_id,
        metadata={"rule_id": risk.rule_id, "fields": sorted(changes.keys()), "review_status": risk.review_status},
    )
    _, assets_by_id = _asset_maps(session, project.project_id)
    _, flows_by_id = _flow_maps(session, project.project_id)
    return serialize_risk(risk, assets_by_id, flows_by_id)


def delete_risk(session: Session, project: Project, user: Any, risk_id: UUID) -> None:
    container = get_container()
    risk = _get_risk(session, project.project_id, risk_id)
    rule_id = risk.rule_id
    session.delete(risk)
    session.flush()
    container.audit.log(
        "risk.deleted",
        user=user,
        project_id=project.project_id,
        resource_type="risk",
        resource_id=risk_id,
        metadata={"rule_id": rule_id},
    )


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


def _condition_from_evidence(evidence_flag: str) -> dict[str, Any]:
    key, _, raw_value = evidence_flag.partition("=")
    value = raw_value.strip()
    if key.startswith("exposure_flags."):
        flag = key.split(".", 1)[1]
        leaf = {"type": "exposure_flag", "flag": flag, "value": value.lower() == "true"}
    elif key in ("has_object_id_param", "crosses_trust_boundary"):
        leaf = {"type": "flow_attr", "field": key, "op": "eq", "value": value.lower() == "true"}
    elif key == "data_class":
        leaf = {"type": "flow_attr", "field": "data_class", "op": "contains_any", "value": [value]}
    elif key.startswith("verification."):
        leaf = {"type": "flow_attr", "field": key.split(".", 1)[1], "op": "eq", "value": value}
    elif key in ("auth_mode", "op_type"):
        leaf = {"type": "flow_attr", "field": key, "op": "eq", "value": value}
    else:
        leaf = {"type": "actor_mode", "value": "COMPROMISED"}
    return {"op": "AND", "children": [leaf]}


def ai_enrich(session: Session, project: Project, user: Any) -> dict[str, Any]:
    container = get_container()
    if project.ai_policy != "CLOUD_ZDR":
        raise AiPolicyDisabledError("AI is disabled for this project (ai_policy=DISABLED)")
    assets, assets_by_id = _asset_maps(session, project.project_id)
    flows, flows_by_id = _flow_maps(session, project.project_id)
    assets_by_key = {asset.asset_key: asset for asset in assets}
    flows_by_key = {flow.flow_key: flow for flow in flows}
    projection = build_outbound_projection(assets, flows)
    violations = scan_payload(projection.payload, project.glossary_terms or [])
    if violations:
        raise GuardrailViolationError(violations)
    provider = container.ai_provider
    if not provider.is_enabled():
        raise AiProviderUnavailableError("Cloud AI provider is not configured or ZDR is not enabled")
    request = AiRequest(
        model=container.settings.ai_model or "sac-zdr",
        system_prompt=RISK_ENRICH_SYSTEM_PROMPT,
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
    existing = list(session.scalars(select(DiagramRisk).where(DiagramRisk.project_id == project.project_id)).all())
    asset_key_by_id = {str(asset.asset_id): asset.asset_key for asset in assets}
    flow_key_by_id = {str(flow.flow_id): flow.flow_key for flow in flows}
    existing_keys = {
        (
            r.target_type,
            asset_key_by_id.get(str(r.asset_id)) if r.target_type == "NODE" else flow_key_by_id.get(str(r.flow_id)),
            r.rule_id,
        )
        for r in existing
    }
    created: list[DiagramRisk] = []
    skipped = 0
    for item in demasked:
        target_id = str(item["target_id"])
        target_kind = str(item["target_kind"])
        target_type = "NODE" if target_kind == "ASSET" else "FLOW"
        asset = assets_by_key.get(target_id) if target_type == "NODE" else None
        flow = flows_by_key.get(target_id) if target_type == "FLOW" else None
        if (target_type == "NODE" and asset is None) or (target_type == "FLOW" and flow is None):
            skipped += 1
            continue
        rule_id = AI_RISK_RULE_PREFIX + hashlib.sha256(f"{target_id}|{item['title']}".encode()).hexdigest()[:12]
        key = (target_type, target_id, rule_id)
        if key in existing_keys:
            skipped += 1
            continue
        risk = DiagramRisk(
            risk_id=uuid.uuid4(),
            tenant_id=project.tenant_id,
            project_id=project.project_id,
            target_type=target_type,
            asset_id=asset.asset_id if asset else None,
            flow_id=flow.flow_id if flow else None,
            rule_id=rule_id,
            source_origin="AI_ADVISORY",
            sources=["AI:ADVISORY"],
            mitre_tactic="AI Advisory",
            mitre_technique="AI",
            title=item["title"],
            severity=item["severity"],
            confidence="INFERRED",
            review_status="PENDING",
            required_privilege="STANDARD_USER",
            granted_privilege="OPERATOR",
            condition_tree=_condition_from_evidence(item["evidence_flag"]),
            compensating_control=None,
            exploit_action_template=item.get("recommendation") or item.get("rationale") or item["title"],
        )
        session.add(risk)
        created.append(risk)
        existing_keys.add(key)
    session.flush()
    container.audit.log(
        "risks.ai_enriched",
        user=user,
        project_id=project.project_id,
        resource_type="project",
        resource_id=project.project_id,
        metadata={
            "payload_sha256": projection.payload_sha256,
            "created": len(created),
            "skipped": skipped,
            "dropped": dropped,
            "model": response.model,
        },
    )
    return {
        "created": len(created),
        "skipped": skipped,
        "dropped": dropped,
        "risks": [serialize_risk(risk, assets_by_id, flows_by_id) for risk in created],
    }


def serialize_scenario(scenario: AttackScenario, assets_by_id: dict[str, Asset]) -> dict[str, Any]:
    entry = assets_by_id.get(str(scenario.entry_asset_id))
    target = assets_by_id.get(str(scenario.target_asset_id)) if scenario.target_asset_id else None
    return {
        "scenario_id": scenario.scenario_id,
        "project_id": scenario.project_id,
        "name": scenario.name,
        "entry_asset_id": scenario.entry_asset_id,
        "entry_asset_key": entry.asset_key if entry else None,
        "target_asset_id": scenario.target_asset_id,
        "target_asset_key": target.asset_key if target else None,
        "actor_mode": scenario.actor_mode,
        "description": scenario.description,
        "created_by": scenario.created_by,
        "created_at": scenario.created_at,
        "updated_at": scenario.updated_at,
    }
