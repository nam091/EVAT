from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, Mapping
from uuid import UUID

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.engines.k8s_analyzer import EXPOSURE_FLAG_KEYS, analyze_k8s
from app.engines.lifecycle import compute_decommission_plan, is_k8s_managed_asset
from app.engines.rule_engine import evaluate_design_rules
from app.models import Asset, Finding, FindingAffectedAsset, Flow, Project
from app.services.evidence_service import apply_ingested_flags
from app.services.findings_service import upsert_findings


def asset_to_engine_dict(asset: Asset) -> dict[str, Any]:
    return {
        "asset_key": asset.asset_key,
        "owner_team": asset.owner_team,
        "zone": asset.zone,
        "selectors": asset.selectors or {},
        "exposure_flags": asset.exposure_flags or {},
        "lifecycle_status": asset.lifecycle_status,
    }


def flow_to_engine_dict(flow: Flow) -> dict[str, Any]:
    return {
        "flow_key": flow.flow_key,
        "source_asset_key": flow.source_asset_key,
        "target_asset_key": flow.target_asset_key,
        "crosses_trust_boundary": flow.crosses_trust_boundary,
        "data_class": list(flow.data_class or []),
        "auth_mode": flow.auth_mode,
        "op_type": flow.op_type,
        "has_object_id_param": flow.has_object_id_param,
        "idempotency_implemented": flow.idempotency_implemented,
        "object_level_authz_verified": flow.object_level_authz_verified,
        "sensitive_logging_masked": flow.sensitive_logging_masked,
        "rate_limit_and_lockout_verified": flow.rate_limit_and_lockout_verified,
        "webhook_hmac_and_replay_verified": flow.webhook_hmac_and_replay_verified,
    }


def load_project_assets(session: Session, project_id: UUID) -> dict[str, Asset]:
    return {
        a.asset_key: a
        for a in session.scalars(select(Asset).where(Asset.project_id == project_id).order_by(Asset.asset_key)).all()
    }


def load_project_flows(session: Session, project_id: UUID) -> list[Flow]:
    return list(session.scalars(select(Flow).where(Flow.project_id == project_id).order_by(Flow.flow_key)).all())


def sanitize_k8s_analysis(k8s_result: Mapping[str, Any]) -> dict[str, Any]:
    """Whitelist-only projection persisted in projects.last_k8s_analysis.

    Only normalized structural metadata and boolean flags are copied; raw YAML, raw
    annotations, labels and any other free-text fields are never persisted.
    """
    workloads: list[dict[str, Any]] = []
    for wl in k8s_result.get("workloads", []):
        flags = wl.get("exposure_flags") or {}
        netpol = wl.get("netpol_details") or {}
        workloads.append(
            {
                "kind": str(wl.get("kind", "")),
                "name": str(wl.get("name", "")),
                "namespace": str(wl.get("namespace", "")),
                "service_account": str(wl.get("service_account", "")),
                "asset_key": wl.get("asset_key"),
                "services": [str(s) for s in (wl.get("services") or [])],
                "ingress_hosts": [str(h).lower() for h in (wl.get("ingress_hosts") or [])],
                "containers": [
                    {
                        "name": str(c.get("name", "")),
                        "image_repo": str(c.get("image_repo", "")),
                        "is_sidecar": bool(c.get("is_sidecar", False)),
                    }
                    for c in (wl.get("containers") or [])
                ],
                "exposure_flags": {key: bool(flags.get(key, False)) for key in EXPOSURE_FLAG_KEYS},
                "netpol_details": {
                    "overly_permissive_ingress": bool(netpol.get("overly_permissive_ingress", False)),
                    "overly_permissive_egress": bool(netpol.get("overly_permissive_egress", False)),
                },
            }
        )
    ingresses = [
        {
            "ingress_name": str(ing.get("ingress_name", "")),
            "asset_key": ing.get("asset_key"),
            "is_public_ingress": bool(ing.get("is_public_ingress", False)),
            "has_custom_nginx_snippet": bool(ing.get("has_custom_nginx_snippet", False)),
            "hosts": [str(h).lower() for h in (ing.get("hosts") or [])],
            "backend_services": [str(s) for s in (ing.get("backend_services") or [])],
        }
        for ing in k8s_result.get("ingresses", [])
    ]
    rbac_findings = [
        {
            "asset_key": str(rf.get("asset_key", "")),
            "workload": str(rf.get("workload", "")),
            "service_account": str(rf.get("service_account", "")),
            "binding": str(rf.get("binding", "")),
            "role_ref": str(rf.get("role_ref", "")),
            "severity": str(rf.get("severity", "")),
            "reasons": str(rf.get("reasons", "")),
        }
        for rf in k8s_result.get("rbac_findings", [])
    ]
    return {
        "workloads": workloads,
        "ingresses": ingresses,
        "shared_base_repos": sorted(str(r) for r in (k8s_result.get("shared_base_repos") or [])),
        "rbac_findings": rbac_findings,
    }


def _apply_asset_flags(assets_by_key: Mapping[str, Asset], asset_flags: Mapping[str, Mapping[str, bool]]) -> list[str]:
    updated: list[str] = []
    for asset_key, flags in asset_flags.items():
        asset = assets_by_key.get(asset_key)
        if asset is None:
            continue
        if apply_ingested_flags(asset, flags):
            updated.append(asset_key)
    return sorted(updated)


def _finding_asset_keys(session: Session, project_id: UUID, assets_by_key: Mapping[str, Asset]) -> dict[str, list[str]]:
    asset_key_by_id = {a.asset_id: ak for ak, a in assets_by_key.items()}
    mapping: dict[str, list[str]] = {}
    for finding_id, asset_id in session.execute(
        select(FindingAffectedAsset.finding_id, FindingAffectedAsset.asset_id).where(
            FindingAffectedAsset.project_id == project_id
        )
    ).all():
        ak = asset_key_by_id.get(asset_id)
        if ak:
            mapping.setdefault(str(finding_id), []).append(ak)
    return mapping


def run_k8s_ingestion(
    session: Session,
    *,
    tenant_id: str,
    project_id: UUID,
    sanitized_items: list[Mapping[str, Any]],
    crb_items: list[Mapping[str, Any]],
    role_items: list[Mapping[str, Any]],
    ownership_rules: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    project = session.get(Project, project_id)
    assets_by_key = load_project_assets(session, project_id)
    flows = load_project_flows(session, project_id)
    assets_engine = {ak: asset_to_engine_dict(a) for ak, a in assets_by_key.items()}
    flows_engine = [flow_to_engine_dict(f) for f in flows]

    k8s_result = analyze_k8s(sanitized_items, crb_items, role_items, assets_engine, ownership_rules)
    evaluation = evaluate_design_rules(str(project_id), assets_engine, flows_engine, k8s_result)

    flags_updated = _apply_asset_flags(assets_by_key, evaluation.asset_flags)
    upsert = upsert_findings(
        session,
        tenant_id=tenant_id,
        project_id=project_id,
        incoming=evaluation.findings,
        assets_by_key=assets_by_key,
    )

    previous_k8s = {
        ak
        for ak, asset in assets_by_key.items()
        if is_k8s_managed_asset(asset_to_engine_dict(asset))
        and asset.lifecycle_status in ("ACTIVE", "PENDING_DECOMMISSION")
    }
    current_k8s = {wl["asset_key"] for wl in k8s_result["workloads"] if wl.get("asset_key")}
    current_k8s |= {ing["asset_key"] for ing in k8s_result["ingresses"] if ing.get("asset_key")}
    current_k8s &= set(assets_by_key)

    findings = list(session.scalars(select(Finding).where(Finding.project_id == project_id)).all())
    plan = compute_decommission_plan(
        previous_k8s_asset_keys=previous_k8s,
        current_k8s_asset_keys=current_k8s,
        asset_statuses={ak: a.lifecycle_status for ak, a in assets_by_key.items()},
        finding_assets=_finding_asset_keys(session, project_id, assets_by_key),
        finding_statuses={str(f.finding_id): f.status for f in findings},
    )
    for ak in plan.assets_to_pending:
        assets_by_key[ak].lifecycle_status = "PENDING_DECOMMISSION"
    for ak in plan.assets_to_reactivate:
        assets_by_key[ak].lifecycle_status = "ACTIVE"
    findings_by_id = {str(f.finding_id): f for f in findings}
    for fid in plan.findings_to_pending:
        findings_by_id[fid].status = "PENDING_DECOMMISSION"
    for fid in plan.findings_to_reopen:
        findings_by_id[fid].status = "OPEN"

    if project is not None:
        project.last_k8s_analysis = sanitize_k8s_analysis(k8s_result)
        project.last_k8s_ingested_at = datetime.now(timezone.utc)
    session.flush()

    unmatched = sorted({wl["name"] for wl in k8s_result["workloads"] if not wl.get("asset_key")})
    return {
        "workloads": len(k8s_result["workloads"]),
        "ingresses": len(k8s_result["ingresses"]),
        "shared_base_repos": sorted(k8s_result["shared_base_repos"]),
        "rbac_findings": len(k8s_result["rbac_findings"]),
        "unmatched_workloads": unmatched,
        "assets_flags_updated": flags_updated,
        "findings": upsert.as_dict(),
        "questions": evaluation.questions,
        "passed_controls": evaluation.passed_controls,
        "decommission": {
            "assets_pending": plan.assets_to_pending,
            "assets_reactivated": plan.assets_to_reactivate,
            "findings_pending": plan.findings_to_pending,
            "findings_reopened": plan.findings_to_reopen,
        },
    }


def evaluate_rules_for_project(
    session: Session,
    *,
    tenant_id: str,
    project_id: UUID,
    ownership_rules: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    assets_by_key = load_project_assets(session, project_id)
    flows = load_project_flows(session, project_id)
    assets_engine = {ak: asset_to_engine_dict(a) for ak, a in assets_by_key.items()}
    flows_engine = [flow_to_engine_dict(f) for f in flows]
    flags_override = {ak: dict(a.exposure_flags) for ak, a in assets_by_key.items() if a.exposure_flags}
    empty_k8s = {"workloads": [], "ingresses": [], "rbac_findings": [], "shared_base_repos": set()}
    evaluation = evaluate_design_rules(
        str(project_id),
        assets_engine,
        flows_engine,
        empty_k8s,
        asset_flags_override=flags_override,
    )
    upsert = upsert_findings(
        session,
        tenant_id=tenant_id,
        project_id=project_id,
        incoming=evaluation.findings,
        assets_by_key=assets_by_key,
    )
    return {
        "findings": upsert.as_dict(),
        "questions": evaluation.questions,
        "passed_controls": evaluation.passed_controls,
    }


def get_comodeling_questions(session: Session, project_id: UUID) -> dict[str, Any]:
    assets_by_key = load_project_assets(session, project_id)
    flows = load_project_flows(session, project_id)
    assets_engine = {ak: asset_to_engine_dict(a) for ak, a in assets_by_key.items()}
    flows_engine = [flow_to_engine_dict(f) for f in flows]
    flags_override = {ak: dict(a.exposure_flags) for ak, a in assets_by_key.items() if a.exposure_flags}
    empty_k8s = {"workloads": [], "ingresses": [], "rbac_findings": [], "shared_base_repos": set()}
    evaluation = evaluate_design_rules(
        str(project_id),
        assets_engine,
        flows_engine,
        empty_k8s,
        asset_flags_override=flags_override,
    )
    return {"questions": evaluation.questions, "passed_controls": evaluation.passed_controls}
