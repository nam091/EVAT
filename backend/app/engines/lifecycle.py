"""Lifecycle engine: fingerprint dedup state, N-N decommission, immutable snapshot bundle (pure core)."""
from __future__ import annotations

import json
from dataclasses import dataclass, field
from typing import Any, Iterable, Mapping

from app.engines.fingerprint import make_fingerprint
from app.engines.va_correlator import VEX_SUPPRESSED_STATUSES

ACTIVE_FINDING_STATUSES = frozenset({"OPEN", "IN_PROGRESS", "READY_FOR_RETEST", "NEEDS_CHECK"})
K8S_SELECTOR_KEYS = ("k8s_workload", "k8s_service", "k8s_labels", "k8s_ingress", "image_repos", "fqdns")


def is_k8s_managed_asset(asset: Mapping[str, Any]) -> bool:
    selectors = asset.get("selectors") or {}
    return any(selectors.get(key) for key in K8S_SELECTOR_KEYS)


def is_vex_suppressed(vex_status: str | None) -> bool:
    return str(vex_status or "").upper() in VEX_SUPPRESSED_STATUSES


def resolve_status_for_incoming(existing_status: str | None, incoming: Mapping[str, Any]) -> str:
    """Decide the status of a finding after a new scan/rule run (dedup by fingerprint)."""
    incoming_suppressed = is_vex_suppressed(incoming.get("vex_status")) or incoming.get("status") == "SUPPRESSED_BY_VEX"
    if existing_status is None:
        return "SUPPRESSED_BY_VEX" if incoming_suppressed else str(incoming.get("status") or "OPEN")
    if incoming_suppressed:
        if existing_status in ("CLOSED", "OBSOLETE"):
            return existing_status
        return "SUPPRESSED_BY_VEX"
    if existing_status in ("SUPPRESSED_BY_VEX", "PENDING_DECOMMISSION", "OBSOLETE"):
        return "OPEN"
    return existing_status


@dataclass
class DecommissionPlan:
    assets_to_pending: list[str] = field(default_factory=list)
    assets_to_reactivate: list[str] = field(default_factory=list)
    findings_to_pending: list[str] = field(default_factory=list)
    findings_to_reopen: list[str] = field(default_factory=list)


def compute_decommission_plan(
    *,
    previous_k8s_asset_keys: Iterable[str],
    current_k8s_asset_keys: Iterable[str],
    asset_statuses: Mapping[str, str],
    finding_assets: Mapping[str, Iterable[str]],
    finding_statuses: Mapping[str, str],
) -> DecommissionPlan:
    """N-N decommission logic.

    - An asset missing from the new K8s scan becomes PENDING_DECOMMISSION; a reappearing asset is reactivated.
    - A finding becomes PENDING_DECOMMISSION only when ALL of its affected assets are no longer ACTIVE.
    - A PENDING_DECOMMISSION finding reopens to OPEN when all of its affected assets are ACTIVE again.
    """
    previous = set(previous_k8s_asset_keys)
    current = set(current_k8s_asset_keys)
    plan = DecommissionPlan()

    missing = previous - current
    for ak in sorted(missing):
        if asset_statuses.get(ak) == "ACTIVE":
            plan.assets_to_pending.append(ak)
    for ak in sorted(current & previous):
        if asset_statuses.get(ak) == "PENDING_DECOMMISSION":
            plan.assets_to_reactivate.append(ak)

    new_status = dict(asset_statuses)
    for ak in plan.assets_to_pending:
        new_status[ak] = "PENDING_DECOMMISSION"
    for ak in plan.assets_to_reactivate:
        new_status[ak] = "ACTIVE"

    for finding_id, status in finding_statuses.items():
        affected = list(finding_assets.get(finding_id) or [])
        if not affected:
            continue
        all_inactive = all(new_status.get(ak, "ACTIVE") != "ACTIVE" for ak in affected)
        all_active = all(new_status.get(ak, "ACTIVE") == "ACTIVE" for ak in affected)
        if status in ACTIVE_FINDING_STATUSES and all_inactive:
            plan.findings_to_pending.append(finding_id)
        elif status == "PENDING_DECOMMISSION" and all_active:
            plan.findings_to_reopen.append(finding_id)
    return plan


def build_snapshot_bundle(
    *,
    project: Mapping[str, Any],
    assets: list[Mapping[str, Any]],
    flows: list[Mapping[str, Any]],
    findings: list[Mapping[str, Any]],
    keys_map: Mapping[str, list[str]],
    dfd_block: Mapping[str, Any] | None,
    approved_by: str,
    approved_by_username: str,
    review_date: str,
    finding_id: str,
    justification: str,
    external_approver_name: str = "",
    approval_reference: str = "",
    recorded_by: str = "",
) -> dict[str, Any]:
    return {
        "schema": "sac-tm.snapshot.v1",
        "project": {
            "project_id": str(project["project_id"]),
            "tenant_id": project["tenant_id"],
            "name": project["name"],
            "ai_policy": project["ai_policy"],
        },
        "approved_by": approved_by,
        "approved_by_username": approved_by_username,
        "recorded_by": recorded_by or approved_by,
        "external_approver_name": external_approver_name,
        "approval_reference": approval_reference,
        "review_date": review_date,
        "finding_id": finding_id,
        "justification": justification,
        "assets": [
            {
                "asset_key": a["asset_key"],
                "owner_team": a["owner_team"],
                "zone": a["zone"],
                "selectors": a.get("selectors") or {},
                "exposure_flags": a.get("exposure_flags") or {},
                "lifecycle_status": a["lifecycle_status"],
            }
            for a in assets
        ],
        "flows": [
            {
                "flow_key": f["flow_key"],
                "source_asset_key": f["source_asset_key"],
                "target_asset_key": f["target_asset_key"],
                "crosses_trust_boundary": f["crosses_trust_boundary"],
                "data_class": list(f.get("data_class") or []),
                "auth_mode": f["auth_mode"],
                "op_type": f["op_type"],
                "has_object_id_param": f["has_object_id_param"],
                "idempotency_implemented": f["idempotency_implemented"],
                "object_level_authz_verified": f["object_level_authz_verified"],
                "sensitive_logging_masked": f["sensitive_logging_masked"],
                "rate_limit_and_lockout_verified": f["rate_limit_and_lockout_verified"],
                "webhook_hmac_and_replay_verified": f["webhook_hmac_and_replay_verified"],
            }
            for f in flows
        ],
        "findings": [
            {
                "finding_id": str(f["finding_id"]),
                "fingerprint": f["fingerprint"],
                "jira_tag": f["jira_tag"],
                "owner_type": f["owner_type"],
                "owner_team": f["owner_team"],
                "severity": f["severity"],
                "vex_status": f["vex_status"],
                "status": f["status"],
                "disposition": f["disposition"],
                "risk_acceptance_review_date": (
                    f["risk_acceptance_review_date"].isoformat()
                    if hasattr(f.get("risk_acceptance_review_date"), "isoformat")
                    else f.get("risk_acceptance_review_date")
                ),
                "external_approver_name": f.get("external_approver_name"),
                "approval_reference": f.get("approval_reference"),
                "rule_id": f.get("rule_id"),
                "target_key": f.get("target_key"),
                "title": f["title"],
                "evidence_summary": f.get("evidence_summary"),
                "recommendation": f.get("recommendation"),
                "affected_asset_keys": list(keys_map.get(str(f["finding_id"]), [])),
            }
            for f in findings
        ],
        "dfd": dict(dfd_block) if dfd_block else None,
    }


def canonical_bundle_bytes(bundle: Mapping[str, Any]) -> bytes:
    return json.dumps(bundle, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def finding_fingerprint(project_id: str, scope_key: str, rule_or_cve_id: str, sub_id: str | None = None) -> str:
    parts = [project_id, scope_key, rule_or_cve_id] + ([sub_id] if sub_id else [])
    return make_fingerprint(*parts)
