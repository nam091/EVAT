"""Simulation service: run deterministic attack simulation + scenario presets."""
from __future__ import annotations

import uuid
from datetime import datetime, timezone
from typing import Any
from uuid import UUID

from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.core.container import get_container
from app.engines.attack_simulator import simulate_attack
from app.engines.posture_suite import run_posture_suite
from app.models import Asset, AttackScenario, DiagramRisk, Flow, Project, UnmappedVaQueue
from app.schemas.risk import ScenarioCreate, SimulationRunRequest
from app.services.risk_service import (
    RiskConflictError,
    RiskNotFoundError,
    RiskValidationError,
    load_finding_dicts,
    serialize_scenario,
)


def _load_graph(session: Session, project_id: UUID) -> tuple[list[Asset], list[Flow], list[DiagramRisk], list[dict[str, Any]]]:
    assets = list(session.scalars(select(Asset).where(Asset.project_id == project_id).order_by(Asset.asset_key)).all())
    flows = list(session.scalars(select(Flow).where(Flow.project_id == project_id).order_by(Flow.flow_key)).all())
    risks = list(session.scalars(select(DiagramRisk).where(DiagramRisk.project_id == project_id)).all())
    findings = load_finding_dicts(session, project_id)
    return assets, flows, risks, findings


def run_simulation(session: Session, project: Project, user: Any, payload: SimulationRunRequest) -> dict[str, Any]:
    container = get_container()
    assets, flows, risks, findings = _load_graph(session, project.project_id)
    overrides = payload.what_if_overrides.model_dump(mode="json") if payload.what_if_overrides else None
    try:
        result = simulate_attack(
            assets,
            flows,
            risks,
            findings,
            entry_asset_id=str(payload.entry_asset_id),
            target_asset_id=str(payload.target_asset_id) if payload.target_asset_id else None,
            actor_mode=payload.actor_mode,
            initial_privilege=payload.initial_privilege,
            what_if_overrides=overrides,
        )
    except ValueError as exc:
        raise RiskValidationError(str(exc)) from exc
    container.audit.log(
        "simulation.executed",
        user=user,
        project_id=project.project_id,
        resource_type="project",
        resource_id=project.project_id,
        metadata={
            "entry_asset_id": result["entry_asset_id"],
            "target_asset_id": result["target_asset_id"],
            "actor_mode": result["actor_mode"],
            "total_steps": result["summary"]["total_steps"],
            "exploited_nodes": result["summary"]["exploited_nodes"],
            "blocked_nodes": result["summary"]["blocked_nodes"],
            "conditional_nodes": result["summary"]["conditional_nodes"],
            "peak_privilege": result["summary"]["peak_privilege"],
            "what_if": bool(overrides),
        },
    )
    return result


def _load_unmapped(session: Session, project_id: UUID) -> list[dict[str, Any]]:
    rows = list(
        session.scalars(
            select(UnmappedVaQueue)
            .where(UnmappedVaQueue.project_id == project_id)
            .order_by(UnmappedVaQueue.total_findings.desc(), UnmappedVaQueue.unmapped_target)
        ).all()
    )
    return [
        {
            "unmapped_target": row.unmapped_target,
            "total_findings": row.total_findings,
            "severity_breakdown": row.severity_breakdown or {},
            "sample_cves": row.sample_cves or [],
            "status": row.status,
        }
        for row in rows
    ]


def run_posture_check(session: Session, project: Project, user: Any) -> dict[str, Any]:
    container = get_container()
    assets, flows, risks, findings = _load_graph(session, project.project_id)
    result = run_posture_suite(assets, flows, risks, findings, _load_unmapped(session, project.project_id))
    result["generated_at"] = datetime.now(timezone.utc).isoformat()
    container.audit.log(
        "posture.checked",
        user=user,
        project_id=project.project_id,
        resource_type="project",
        resource_id=project.project_id,
        metadata={
            "confidence_score": result["confidence"]["score"],
            "summary": result["summary"],
            "choke_points": len(result["choke_points"]),
            "drift_warnings": len(result["confidence"]["drift_warnings"]),
        },
    )
    return result


def list_scenarios(session: Session, project_id: UUID) -> list[dict[str, Any]]:
    assets = list(session.scalars(select(Asset).where(Asset.project_id == project_id)).all())
    assets_by_id = {str(a.asset_id): a for a in assets}
    scenarios = list(
        session.scalars(
            select(AttackScenario).where(AttackScenario.project_id == project_id).order_by(AttackScenario.created_at, AttackScenario.name)
        ).all()
    )
    return [serialize_scenario(scenario, assets_by_id) for scenario in scenarios]


def create_scenario(session: Session, project: Project, user: Any, payload: ScenarioCreate) -> dict[str, Any]:
    container = get_container()
    assets = list(session.scalars(select(Asset).where(Asset.project_id == project.project_id)).all())
    assets_by_id = {str(a.asset_id): a for a in assets}
    if str(payload.entry_asset_id) not in assets_by_id:
        raise RiskValidationError("entry_asset_id does not belong to project")
    if payload.target_asset_id is not None and str(payload.target_asset_id) not in assets_by_id:
        raise RiskValidationError("target_asset_id does not belong to project")
    scenario = AttackScenario(
        scenario_id=uuid.uuid4(),
        tenant_id=project.tenant_id,
        project_id=project.project_id,
        name=payload.name.strip(),
        entry_asset_id=payload.entry_asset_id,
        target_asset_id=payload.target_asset_id,
        actor_mode=payload.actor_mode,
        description=payload.description,
        created_by=user.subject,
    )
    session.add(scenario)
    try:
        session.flush()
    except IntegrityError as exc:
        raise RiskConflictError("Scenario name already exists in project") from exc
    container.audit.log(
        "scenario.saved",
        user=user,
        project_id=project.project_id,
        resource_type="scenario",
        resource_id=scenario.scenario_id,
        metadata={"name": scenario.name, "actor_mode": scenario.actor_mode},
    )
    return serialize_scenario(scenario, assets_by_id)


def delete_scenario(session: Session, project: Project, user: Any, scenario_id: UUID) -> None:
    container = get_container()
    scenario = session.get(AttackScenario, scenario_id)
    if scenario is None or scenario.project_id != project.project_id:
        raise RiskNotFoundError("Scenario not found")
    name = scenario.name
    session.delete(scenario)
    session.flush()
    container.audit.log(
        "scenario.deleted",
        user=user,
        project_id=project.project_id,
        resource_type="scenario",
        resource_id=scenario_id,
        metadata={"name": name},
    )


def run_saved_scenario(session: Session, project: Project, scenario: AttackScenario) -> dict[str, Any]:
    """Pure run used by report bundle (no audit write)."""
    assets, flows, risks, findings = _load_graph(session, project.project_id)
    return simulate_attack(
        assets,
        flows,
        risks,
        findings,
        entry_asset_id=str(scenario.entry_asset_id),
        target_asset_id=str(scenario.target_asset_id) if scenario.target_asset_id else None,
        actor_mode=scenario.actor_mode,
    )
