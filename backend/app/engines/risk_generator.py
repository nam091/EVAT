"""Pure auto-risk generator: maps offline knowledge rules onto assets/flows/findings.

Idempotent by (target, rule_id). VA-reviewed risks (CONFIRMED/MITIGATED/DISMISSED) and risks with a
manually edited condition_tree are preserved; only PENDING risks with the default tree are refreshed.
"""
from __future__ import annotations

import copy
from typing import Any, Mapping, Sequence

from app.engines.condition_eval import TRUE, UNKNOWN, evaluate_condition
from app.knowledge.catalog import (
    PEOPLE_COMPONENT_TYPE,
    asset_component_type,
    asset_privilege_tier,
    normalize_privilege_tier,
)
from app.knowledge.loader import load_rules

REVIEWED_STATUSES = ("CONFIRMED", "MITIGATED", "DISMISSED")


def _get(obj: Any, key: str, default: Any = None) -> Any:
    if isinstance(obj, Mapping):
        return obj.get(key, default)
    return getattr(obj, key, default)


def _protocol(flow_key: str) -> str:
    return flow_key.rsplit(":", 1)[-1] if ":" in flow_key else flow_key


def _asset_key(asset: Any) -> str:
    return str(_get(asset, "asset_key", "") or "")


def _flow_key(flow: Any) -> str:
    return str(_get(flow, "flow_key", "") or "")


def _zone(asset: Any) -> str:
    return str(_get(asset, "zone", "APP") or "APP").strip().upper()


def _flags(asset: Any) -> dict[str, bool]:
    raw = _get(asset, "exposure_flags", {}) or {}
    return {str(k): v is True for k, v in raw.items()} if isinstance(raw, Mapping) else {}


def _flag_sources(asset: Any) -> dict[str, str]:
    selectors = _get(asset, "selectors", {}) or {}
    raw = selectors.get("_flag_sources") if isinstance(selectors, Mapping) else None
    return {str(k): str(v) for k, v in raw.items()} if isinstance(raw, Mapping) else {}


def _findings_for_asset(findings: Sequence[Any], asset_key: str) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    for finding in findings:
        affected = _get(finding, "affected_asset_keys", []) or []
        if asset_key in affected or _get(finding, "target_key") == asset_key:
            out.append(_finding_dict(finding))
    return out


def _findings_for_flow(findings: Sequence[Any], flow_key: str, target_asset_key: str) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    for finding in findings:
        affected = _get(finding, "affected_asset_keys", []) or []
        if _get(finding, "target_key") in (flow_key, target_asset_key) or target_asset_key in affected:
            out.append(_finding_dict(finding))
    return out


def _finding_dict(finding: Any) -> dict[str, Any]:
    return {
        "finding_id": str(_get(finding, "finding_id", "") or ""),
        "jira_tag": _get(finding, "jira_tag"),
        "severity": _get(finding, "severity"),
        "status": _get(finding, "status"),
        "rule_id": _get(finding, "rule_id"),
        "target_key": _get(finding, "target_key"),
        "affected_asset_keys": list(_get(finding, "affected_asset_keys", []) or []),
        "va_metadata": dict(_get(finding, "va_metadata", {}) or {}) if isinstance(_get(finding, "va_metadata", {}), Mapping) else {},
    }


def _match_rule(
    rule: Mapping[str, Any],
    *,
    target_type: str,
    asset: Any | None,
    flow: Any | None,
    target_asset: Any | None,
    actor_mode: str | None,
) -> bool:
    match = rule.get("match") or {}
    if not isinstance(match, Mapping):
        return False
    if target_type == "NODE":
        zone = _zone(asset)
        comp = asset_component_type(asset)
        tier = asset_privilege_tier(asset)
        if match.get("zones") and zone not in [str(z).upper() for z in match["zones"]]:
            return False
        if match.get("component_types") and comp not in match["component_types"]:
            return False
        if match.get("privilege_tiers") and tier not in match["privilege_tiers"]:
            return False
        if match.get("actor_modes") and actor_mode not in match["actor_modes"]:
            return False
        return True
    if target_type == "FLOW":
        if not isinstance(flow, Mapping) and flow is None:
            return False
        target_zone = _zone(target_asset) if target_asset is not None else ""
        target_comp = asset_component_type(target_asset) if target_asset is not None else None
        protocol = _protocol(_flow_key(flow))
        if match.get("zones") and target_zone not in [str(z).upper() for z in match["zones"]]:
            return False
        if match.get("component_types") and target_comp not in match["component_types"]:
            return False
        if match.get("protocols") and protocol not in match["protocols"]:
            return False
        if match.get("auth_modes") and _get(flow, "auth_mode") not in match["auth_modes"]:
            return False
        if "cross_trust_boundary" in match and bool(_get(flow, "crosses_trust_boundary")) != bool(match["cross_trust_boundary"]):
            return False
        if match.get("actor_modes") and actor_mode not in match["actor_modes"]:
            return False
        return True
    return False


def _leaf_types(tree: Mapping[str, Any]) -> set[str]:
    if "children" not in tree:
        return {str(tree.get("type"))}
    out: set[str] = set()
    for child in tree.get("children") or []:
        if isinstance(child, Mapping):
            out.update(_leaf_types(child))
    return out


def _flag_keys(tree: Mapping[str, Any]) -> set[str]:
    if "children" not in tree:
        return {str(tree.get("flag"))} if tree.get("type") == "exposure_flag" else set()
    out: set[str] = set()
    for child in tree.get("children") or []:
        if isinstance(child, Mapping):
            out.update(_flag_keys(child))
    return out


def _finding_leaf_true(tree: Mapping[str, Any], context: Mapping[str, Any]) -> bool:
    if "children" not in tree:
        return tree.get("type") == "finding_match" and evaluate_condition(tree, context).value == TRUE
    return any(_finding_leaf_true(child, context) for child in (tree.get("children") or []) if isinstance(child, Mapping))


def _confidence(tree: Mapping[str, Any], context: Mapping[str, Any]) -> str:
    result = evaluate_condition(tree, context)
    if result.value == UNKNOWN:
        return "NEEDS_CHECK"
    if result.value != TRUE:
        return "INFERRED"
    if _finding_leaf_true(tree, context):
        return "VERIFIED"
    leaf_types = _leaf_types(tree)
    if "exposure_flag" in leaf_types:
        sources = context.get("flag_sources") or {}
        flags = _flag_keys(tree)
        if flags and all(sources.get(flag) == "VERIFIED_INGEST" for flag in flags):
            return "VERIFIED"
        return "INFERRED"
    if "cvss_match" in leaf_types:
        return "VERIFIED"
    return "INFERRED"


def _risk_payload(
    rule: Mapping[str, Any],
    *,
    target_type: str,
    asset: Any | None,
    flow: Any | None,
    context: Mapping[str, Any],
) -> dict[str, Any]:
    tree = copy.deepcopy(rule["default_condition"])
    return {
        "target_type": target_type,
        "asset_id": _get(asset, "asset_id") if target_type == "NODE" else None,
        "flow_id": _get(flow, "flow_id") if target_type == "FLOW" else None,
        "rule_id": str(rule["rule_id"]),
        "source_origin": "AUTO_RULE",
        "sources": list(rule.get("sources") or []),
        "mitre_tactic": rule.get("mitre_tactic"),
        "mitre_technique": rule.get("mitre_technique"),
        "title": str(rule["title"]),
        "severity": str(rule["severity"]),
        "confidence": _confidence(tree, context),
        "review_status": "PENDING",
        "required_privilege": normalize_privilege_tier(rule.get("required_privilege"), "ANONYMOUS"),
        "granted_privilege": normalize_privilege_tier(rule.get("granted_privilege"), "STANDARD_USER"),
        "condition_tree": tree,
        "compensating_control": None,
        "exploit_action_template": str(rule.get("exploit_action_template") or ""),
    }


def _existing_key(risk: Any) -> tuple[str, str, str]:
    target_type = str(_get(risk, "target_type", ""))
    target_id = str(_get(risk, "asset_id") if target_type == "NODE" else _get(risk, "flow_id"))
    return target_type, target_id, str(_get(risk, "rule_id", ""))


def generate_risks(
    assets: Sequence[Any],
    flows: Sequence[Any],
    findings: Sequence[Any],
    *,
    rules: Sequence[Mapping[str, Any]] | None = None,
    existing_risks: Sequence[Any] = (),
) -> dict[str, Any]:
    """Return {create, update, preserved, skipped, total} risk payloads for the project."""
    all_rules = list(rules) if rules is not None else list(load_rules())
    node_rules = [rule for rule in all_rules if rule.get("scope") == "NODE"]
    flow_rules = [rule for rule in all_rules if rule.get("scope") == "FLOW"]
    assets_by_key = {_asset_key(asset): asset for asset in assets}
    existing = {_existing_key(risk): risk for risk in existing_risks}
    create: list[dict[str, Any]] = []
    update: list[dict[str, Any]] = []
    preserved = 0
    skipped = 0

    for asset in sorted(assets, key=_asset_key):
        comp = asset_component_type(asset)
        actor_mode = "COMPROMISED" if comp == PEOPLE_COMPONENT_TYPE else None
        context = {
            "asset": {"zone": _zone(asset), "privilege_tier": asset_privilege_tier(asset)},
            "exposure_flags": _flags(asset),
            "flag_sources": _flag_sources(asset),
            "findings": _findings_for_asset(findings, _asset_key(asset)),
            "controls": {},
            "actor_mode": actor_mode,
            "patched_finding_ids": set(),
        }
        for rule in node_rules:
            if not _match_rule(rule, target_type="NODE", asset=asset, flow=None, target_asset=asset, actor_mode=actor_mode):
                skipped += 1
                continue
            payload = _risk_payload(rule, target_type="NODE", asset=asset, flow=None, context=context)
            key = ("NODE", str(_get(asset, "asset_id")), str(rule["rule_id"]))
            current = existing.get(key)
            if current is None:
                create.append(payload)
                continue
            current_tree = _get(current, "condition_tree")
            if _get(current, "review_status") in REVIEWED_STATUSES or current_tree != rule["default_condition"]:
                preserved += 1
                continue
            update.append({"risk_id": _get(current, "risk_id"), **payload})
            existing.pop(key, None)

    for flow in sorted(flows, key=_flow_key):
        target_asset = assets_by_key.get(str(_get(flow, "target_asset_key", "")))
        flow_dict = {
            "flow_key": _flow_key(flow),
            "source_asset_key": _get(flow, "source_asset_key"),
            "target_asset_key": _get(flow, "target_asset_key"),
            "crosses_trust_boundary": bool(_get(flow, "crosses_trust_boundary")),
            "data_class": list(_get(flow, "data_class", []) or []),
            "auth_mode": _get(flow, "auth_mode"),
            "op_type": _get(flow, "op_type"),
            "has_object_id_param": bool(_get(flow, "has_object_id_param")),
            "idempotency_implemented": _get(flow, "idempotency_implemented", "UNKNOWN"),
            "object_level_authz_verified": _get(flow, "object_level_authz_verified", "UNKNOWN"),
            "sensitive_logging_masked": _get(flow, "sensitive_logging_masked", "UNKNOWN"),
            "rate_limit_and_lockout_verified": _get(flow, "rate_limit_and_lockout_verified", "UNKNOWN"),
            "webhook_hmac_and_replay_verified": _get(flow, "webhook_hmac_and_replay_verified", "UNKNOWN"),
        }
        context = {
            "asset": (
                {"zone": _zone(target_asset), "privilege_tier": asset_privilege_tier(target_asset)}
                if target_asset is not None
                else {}
            ),
            "flow": flow_dict,
            "exposure_flags": _flags(target_asset) if target_asset is not None else {},
            "flag_sources": _flag_sources(target_asset) if target_asset is not None else {},
            "findings": _findings_for_flow(findings, _flow_key(flow), str(_get(flow, "target_asset_key", ""))),
            "controls": {},
            "actor_mode": None,
            "patched_finding_ids": set(),
        }
        for rule in flow_rules:
            if not _match_rule(rule, target_type="FLOW", asset=None, flow=flow_dict, target_asset=target_asset, actor_mode=None):
                skipped += 1
                continue
            payload = _risk_payload(rule, target_type="FLOW", asset=None, flow=flow, context=context)
            key = ("FLOW", str(_get(flow, "flow_id")), str(rule["rule_id"]))
            current = existing.get(key)
            if current is None:
                create.append(payload)
                continue
            current_tree = _get(current, "condition_tree")
            if _get(current, "review_status") in REVIEWED_STATUSES or current_tree != rule["default_condition"]:
                preserved += 1
                continue
            update.append({"risk_id": _get(current, "risk_id"), **payload})
            existing.pop(key, None)

    return {
        "create": create,
        "update": update,
        "preserved": preserved,
        "skipped": skipped,
        "total": len(create) + len(update) + preserved,
    }
