"""Deterministic attack-path + privilege-escalation simulator (pure engine, no DB/HTTP).

Traverses the directed asset/flow graph from any entry node, evaluates active diagram_risks with
Kleene 3-valued AND/OR logic, escalates privilege on EXPLOITED risks and emits chronological steps
for the frontend animation + Live Exploitation Log. What-if overrides live only in RAM.
"""
from __future__ import annotations

from collections import deque
from typing import Any, Mapping, Sequence

from app.engines.condition_eval import FALSE, TRUE, UNKNOWN, evaluate_condition, evaluate_condition_classified
from app.knowledge.catalog import (
    PEOPLE_COMPONENT_TYPE,
    asset_component_type,
    asset_privilege_tier,
    max_privilege,
    normalize_privilege_tier,
    privilege_rank,
)

SEVERITY_RANK = {"Critical": 4, "High": 3, "Medium": 2, "Low": 1}
CROWN_JEWEL_TYPES = ("database", "storage_nas", "vault_kms")


def _get(obj: Any, key: str, default: Any = None) -> Any:
    if isinstance(obj, Mapping):
        return obj.get(key, default)
    return getattr(obj, key, default)


def _asset_dict(asset: Any) -> dict[str, Any]:
    flags = _get(asset, "exposure_flags", {}) or {}
    return {
        "asset_id": str(_get(asset, "asset_id", "")),
        "asset_key": str(_get(asset, "asset_key", "")),
        "zone": str(_get(asset, "zone", "APP") or "APP").upper(),
        "component_type": asset_component_type(asset),
        "privilege_tier": asset_privilege_tier(asset),
        "actor_label": str((_get(asset, "selectors", {}) or {}).get("actor_label", "") or ""),
        "selectors": dict(_get(asset, "selectors", {}) or {}) if isinstance(_get(asset, "selectors", {}), Mapping) else {},
        "exposure_flags": {str(k): v is True for k, v in flags.items()} if isinstance(flags, Mapping) else {},
    }


def _flow_dict(flow: Any) -> dict[str, Any]:
    return {
        "flow_id": str(_get(flow, "flow_id", "")),
        "flow_key": str(_get(flow, "flow_key", "")),
        "source_asset_key": str(_get(flow, "source_asset_key", "")),
        "target_asset_key": str(_get(flow, "target_asset_key", "")),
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


def _risk_dict(risk: Any) -> dict[str, Any]:
    return {
        "risk_id": str(_get(risk, "risk_id", "")),
        "target_type": str(_get(risk, "target_type", "")),
        "asset_id": str(_get(risk, "asset_id")) if _get(risk, "asset_id") else None,
        "flow_id": str(_get(risk, "flow_id")) if _get(risk, "flow_id") else None,
        "rule_id": str(_get(risk, "rule_id", "")),
        "title": str(_get(risk, "title", "")),
        "severity": str(_get(risk, "severity", "Medium")),
        "review_status": str(_get(risk, "review_status", "PENDING")),
        "required_privilege": normalize_privilege_tier(_get(risk, "required_privilege"), "ANONYMOUS"),
        "granted_privilege": normalize_privilege_tier(_get(risk, "granted_privilege"), "STANDARD_USER"),
        "condition_tree": _get(risk, "condition_tree", {}) or {},
        "compensating_control": _get(risk, "compensating_control"),
        "exploit_action_template": str(_get(risk, "exploit_action_template", "") or ""),
        "mitre_technique": _get(risk, "mitre_technique"),
    }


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


def asset_view(asset: Any) -> dict[str, Any]:
    return _asset_dict(asset)


def flow_view(flow: Any) -> dict[str, Any]:
    return _flow_dict(flow)


def finding_view(finding: Any) -> dict[str, Any]:
    return _finding_dict(finding)


def _sort_risks(risks: Sequence[dict[str, Any]]) -> list[dict[str, Any]]:
    return sorted(risks, key=lambda r: (-SEVERITY_RANK.get(r["severity"], 0), r["rule_id"], r["risk_id"]))


def _actor_mode_blocks(tree: Mapping[str, Any] | None, actor: str | None) -> bool:
    if actor is None or not isinstance(tree, Mapping):
        return False
    if tree.get("type") == "actor_mode":
        expected = tree.get("value")
        values = expected if isinstance(expected, list) else [expected]
        return actor not in values
    children = tree.get("children") or []
    if not children:
        return False
    op = str(tree.get("op") or "").upper()
    if op == "AND":
        return any(_actor_mode_blocks(child, actor) for child in children if isinstance(child, Mapping))
    if op == "OR":
        return all(_actor_mode_blocks(child, actor) for child in children if isinstance(child, Mapping))
    return False


def simulate_attack(
    assets: Sequence[Any],
    flows: Sequence[Any],
    risks: Sequence[Any],
    findings: Sequence[Any],
    *,
    entry_asset_id: str,
    target_asset_id: str | None = None,
    actor_mode: str | None = None,
    initial_privilege: str | None = None,
    what_if_overrides: Mapping[str, Any] | None = None,
    collect_steps: bool = True,
) -> dict[str, Any]:
    asset_by_id = {str(_get(a, "asset_id")): _asset_dict(a) for a in assets}
    asset_by_key = {a["asset_key"]: a for a in asset_by_id.values()}
    flow_by_id = {str(_get(f, "flow_id")): _flow_dict(f) for f in flows}
    flows_by_source: dict[str, list[dict[str, Any]]] = {}
    for flow in flow_by_id.values():
        source = asset_by_key.get(flow["source_asset_key"])
        if source:
            flows_by_source.setdefault(source["asset_id"], []).append(flow)
    for items in flows_by_source.values():
        items.sort(key=lambda f: f["flow_key"])

    entry = asset_by_id.get(str(entry_asset_id))
    if entry is None:
        raise ValueError("entry_asset_id does not belong to project")
    if target_asset_id is not None and str(target_asset_id) not in asset_by_id:
        raise ValueError("target_asset_id does not belong to project")

    overrides = what_if_overrides or {}
    flag_overrides = overrides.get("exposure_flags") or {}
    controls = {str(k): v is True for k, v in (overrides.get("controls") or {}).items()}
    patched_findings = {str(item) for item in (overrides.get("patched_finding_ids") or [])}
    mitigated_risks = {str(item) for item in (overrides.get("mitigated_risk_ids") or [])}
    effective_flags: dict[str, dict[str, bool]] = {}
    for asset in asset_by_id.values():
        flags = dict(asset["exposure_flags"])
        for source in (flag_overrides.get(asset["asset_key"]), flag_overrides.get(asset["asset_id"])):
            if isinstance(source, Mapping):
                flags.update({str(k): v is True for k, v in source.items()})
        effective_flags[asset["asset_id"]] = flags

    normalized_findings = [_finding_dict(f) for f in findings]

    def findings_for_target(asset_id: str | None, flow_id: str | None) -> list[dict[str, Any]]:
        if asset_id:
            asset_key = asset_by_id.get(asset_id, {}).get("asset_key", "")
            return [
                f
                for f in normalized_findings
                if f["target_key"] == asset_key or asset_key in f["affected_asset_keys"]
            ]
        if flow_id:
            flow = flow_by_id.get(flow_id, {})
            target_key = flow.get("target_asset_key", "")
            return [
                f
                for f in normalized_findings
                if f["target_key"] in (flow.get("flow_key"), target_key) or target_key in f["affected_asset_keys"]
            ]
        return []

    node_risks: dict[str, list[dict[str, Any]]] = {}
    flow_risks: dict[str, list[dict[str, Any]]] = {}
    for raw in risks:
        risk = _risk_dict(raw)
        if risk["review_status"] == "DISMISSED":
            continue
        if risk["target_type"] == "NODE" and risk["asset_id"]:
            node_risks.setdefault(risk["asset_id"], []).append(risk)
        elif risk["target_type"] == "FLOW" and risk["flow_id"]:
            flow_risks.setdefault(risk["flow_id"], []).append(risk)
    for items in node_risks.values():
        items[:] = _sort_risks(items)
    for items in flow_risks.values():
        items[:] = _sort_risks(items)

    resolved_actor = actor_mode or ("COMPROMISED" if entry["component_type"] == PEOPLE_COMPONENT_TYPE else None)
    resolved_initial = normalize_privilege_tier(
        initial_privilege
        or (entry["privilege_tier"] if entry["component_type"] == PEOPLE_COMPONENT_TYPE else None)
        or ("ANONYMOUS" if entry["zone"] == "EXTERNAL" else "STANDARD_USER"),
        "ANONYMOUS",
    )

    steps: list[dict[str, Any]] = []
    step_count = 0
    exploited_nodes: set[str] = set()
    blocked_nodes: set[str] = set()
    conditional_nodes: set[str] = set()
    peak_privilege = resolved_initial
    target_reached = False

    def add_step(
        phase: str,
        *,
        status: str,
        privilege_before: str,
        privilege_after: str,
        asset_id: str | None = None,
        flow_id: str | None = None,
        risk: dict[str, Any] | None = None,
        condition_trace: list[str] | None = None,
        log_message: str,
    ) -> None:
        nonlocal step_count
        step_count += 1
        if not collect_steps:
            return
        asset = asset_by_id.get(asset_id) if asset_id else None
        flow = flow_by_id.get(flow_id) if flow_id else None
        steps.append(
            {
                "step_no": step_count,
                "phase": phase,
                "asset_id": asset_id,
                "asset_key": asset["asset_key"] if asset else None,
                "flow_id": flow_id,
                "flow_key": flow["flow_key"] if flow else None,
                "risk_id": risk["risk_id"] if risk else None,
                "mitre_technique": risk["mitre_technique"] if risk else None,
                "status": status,
                "privilege_before": privilege_before,
                "privilege_after": privilege_after,
                "condition_trace": condition_trace or [],
                "log_message": log_message,
            }
        )

    def evaluate_risk(
        risk: dict[str, Any],
        *,
        asset_id: str | None,
        flow_id: str | None,
        current_privilege: str,
        phase_on_exploit: str,
    ) -> tuple[str, str]:
        before = current_privilege
        risk_id = risk["risk_id"]
        if risk_id in mitigated_risks or risk["review_status"] == "MITIGATED":
            add_step(
                "BLOCKED",
                status="BLOCKED",
                privilege_before=before,
                privilege_after=before,
                asset_id=asset_id,
                flow_id=flow_id,
                risk=risk,
                condition_trace=["Rủi ro đã được đánh dấu giảm thiểu (What-if hoặc MITIGATED)"],
                log_message=(f"Bị chặn bởi kiểm soát giảm thiểu cho {risk['rule_id']} tại {asset_by_id.get(asset_id, {}).get('asset_key') or flow_by_id.get(flow_id, {}).get('flow_key')}." if collect_steps else ""),
            )
            return "BLOCKED", before
        control_disabled = controls.get(f"risk_control:{risk_id}") is False
        if risk["compensating_control"] and not control_disabled:
            add_step(
                "BLOCKED",
                status="BLOCKED",
                privilege_before=before,
                privilege_after=before,
                asset_id=asset_id,
                flow_id=flow_id,
                risk=risk,
                condition_trace=[f"Kiểm soát bù trừ đang bật: {risk['compensating_control']}"],
                log_message=(f"Bị chặn bởi kiểm soát bù trừ '{risk['compensating_control']}' cho {risk['rule_id']}." if collect_steps else ""),
            )
            return "BLOCKED", before
        asset = asset_by_id.get(asset_id) if asset_id else None
        flow = flow_by_id.get(flow_id) if flow_id else None
        context = {
            "asset": asset,
            "flow": flow,
            "exposure_flags": effective_flags.get(asset_id, {}) if asset_id else {},
            "findings": findings_for_target(asset_id, flow_id),
            "controls": controls,
            "actor_mode": resolved_actor,
            "patched_finding_ids": patched_findings,
        }
        result, blocked = evaluate_condition_classified(risk["condition_tree"], context)
        target_label = asset["asset_key"] if asset else (flow["flow_key"] if flow else "mục tiêu")
        technique = risk["mitre_technique"] or "—"
        action = risk["exploit_action_template"] or risk["title"]
        if result.value == FALSE and not blocked:
            add_step(
                "NOT_APPLICABLE",
                status="NOT_APPLICABLE",
                privilege_before=before,
                privilege_after=before,
                asset_id=asset_id,
                flow_id=flow_id,
                risk=risk,
                condition_trace=result.trace,
                log_message=(f"[{technique}] {target_label} · Không áp dụng · {risk['title']}" if collect_steps else ""),
            )
            return "NOT_APPLICABLE", before
        if privilege_rank(before) < privilege_rank(risk["required_privilege"]):
            add_step(
                "BLOCKED",
                status="BLOCKED",
                privilege_before=before,
                privilege_after=before,
                asset_id=asset_id,
                flow_id=flow_id,
                risk=risk,
                condition_trace=[f"Yêu cầu tối thiểu {risk['required_privilege']}, hiện tại {before}"],
                log_message=(f"Chưa đủ bậc quyền {risk['required_privilege']} (hiện tại {before}) để khai thác {risk['rule_id']}." if collect_steps else ""),
            )
            return "BLOCKED", before
        if result.value == TRUE:
            after = max_privilege(before, risk["granted_privilege"])
            add_step(
                phase_on_exploit,
                status="EXPLOITED",
                privilege_before=before,
                privilege_after=after,
                asset_id=asset_id,
                flow_id=flow_id,
                risk=risk,
                condition_trace=result.trace,
                log_message=(f"[{technique}] {target_label} · Điều kiện ĐẠT · {action}" if collect_steps else ""),
            )
            if privilege_rank(after) > privilege_rank(before):
                add_step(
                    "PRIVILEGE_ESCALATION",
                    status="EXPLOITED",
                    privilege_before=before,
                    privilege_after=after,
                    asset_id=asset_id,
                    flow_id=flow_id,
                    risk=risk,
                    condition_trace=result.trace,
                    log_message=(f"Leo thang đặc quyền tại {target_label}: {before} → {after} qua {risk['rule_id']}." if collect_steps else ""),
                )
            return "EXPLOITED", after
        if result.value == UNKNOWN:
            add_step(
                "CONDITIONAL",
                status="CONDITIONAL",
                privilege_before=before,
                privilege_after=before,
                asset_id=asset_id,
                flow_id=flow_id,
                risk=risk,
                condition_trace=result.trace,
                log_message=(f"[{technique}] {target_label} · Điều kiện CHƯA RÕ · cần xác minh trước khi kết luận." if collect_steps else ""),
            )
            return "CONDITIONAL", before
        add_step(
            "BLOCKED",
            status="BLOCKED",
            privilege_before=before,
            privilege_after=before,
            asset_id=asset_id,
            flow_id=flow_id,
            risk=risk,
            condition_trace=result.trace,
            log_message=(f"[{technique}] {target_label} · Điều kiện TRƯỢT · {risk['title']}" if collect_steps else ""),
        )
        return "BLOCKED", before

    def evaluate_node(asset_id: str, current_privilege: str, *, is_entry: bool) -> tuple[str, str]:
        asset = asset_by_id[asset_id]
        before = current_privilege
        risks = [risk for risk in node_risks.get(asset_id, []) if not _actor_mode_blocks(risk["condition_tree"], resolved_actor)]
        if not risks:
            add_step(
                "NODE_EXPLOIT",
                status="EXPLOITED",
                privilege_before=before,
                privilege_after=before,
                asset_id=asset_id,
                log_message=(f"Đã chiếm quyền node {asset['asset_key']} (không có rủi ro chặn)." if collect_steps else ""),
            )
            return "EXPLOITED", before
        any_exploited = False
        any_conditional = False
        any_blocked = False
        for risk in risks:
            status, after = evaluate_risk(
                risk,
                asset_id=asset_id,
                flow_id=None,
                current_privilege=current_privilege,
                phase_on_exploit="NODE_EXPLOIT",
            )
            if status == "EXPLOITED":
                any_exploited = True
                current_privilege = after
            elif status == "CONDITIONAL":
                any_conditional = True
            elif status == "BLOCKED":
                any_blocked = True
        if any_exploited:
            return "EXPLOITED", current_privilege
        if any_conditional:
            return "CONDITIONAL", current_privilege
        if any_blocked:
            return "BLOCKED", current_privilege
        add_step(
            "NODE_EXPLOIT",
            status="NOT_APPLICABLE",
            privilege_before=current_privilege,
            privilege_after=current_privilege,
            asset_id=asset_id,
            log_message=(f"Node {asset['asset_key']} không có rủi ro áp dụng (các rủi ro đều N/A)." if collect_steps else ""),
        )
        return "NOT_APPLICABLE", current_privilege

    def evaluate_flow(flow: dict[str, Any], current_privilege: str) -> tuple[str, str]:
        before = current_privilege
        risks = [risk for risk in flow_risks.get(flow["flow_id"], []) if not _actor_mode_blocks(risk["condition_tree"], resolved_actor)]
        if not risks:
            add_step(
                "FLOW_TRAVERSE",
                status="EXPLOITED",
                privilege_before=before,
                privilege_after=before,
                flow_id=flow["flow_id"],
                log_message=(f"Di chuyển qua luồng {flow['flow_key']} (không có rủi ro chặn)." if collect_steps else ""),
            )
            return "EXPLOITED", before
        any_exploited = False
        any_conditional = False
        any_blocked = False
        for risk in risks:
            status, after = evaluate_risk(
                risk,
                asset_id=None,
                flow_id=flow["flow_id"],
                current_privilege=current_privilege,
                phase_on_exploit="FLOW_TRAVERSE",
            )
            if status == "EXPLOITED":
                any_exploited = True
                current_privilege = after
            elif status == "CONDITIONAL":
                any_conditional = True
            elif status == "BLOCKED":
                any_blocked = True
        if any_exploited:
            return "EXPLOITED", current_privilege
        if any_conditional:
            return "CONDITIONAL", current_privilege
        if any_blocked:
            return "BLOCKED", current_privilege
        add_step(
            "FLOW_TRAVERSE",
            status="NOT_APPLICABLE",
            privilege_before=current_privilege,
            privilege_after=current_privilege,
            flow_id=flow["flow_id"],
            log_message=(f"Luồng {flow['flow_key']} không có rủi ro áp dụng (các rủi ro đều N/A)." if collect_steps else ""),
        )
        return "NOT_APPLICABLE", current_privilege

    add_step(
        "ENTRY",
        status="EXPLOITED",
        privilege_before=resolved_initial,
        privilege_after=resolved_initial,
        asset_id=entry["asset_id"],
        log_message=(f"Bắt đầu mô phỏng từ {entry['asset_key']} với bậc quyền {resolved_initial} (tác nhân {resolved_actor or 'mặc định'})." if collect_steps else ""),
    )
    queue: deque[tuple[str, str, bool]] = deque([(entry["asset_id"], resolved_initial, True)])
    best_privilege: dict[str, str] = {entry["asset_id"]: resolved_initial}
    processed_states: set[tuple[str, int]] = set()
    traversed_flows: set[tuple[str, int]] = set()

    while queue:
        asset_id, current_privilege, is_entry = queue.popleft()
        state = (asset_id, privilege_rank(current_privilege))
        if state in processed_states:
            continue
        processed_states.add(state)
        node_status, current_privilege = evaluate_node(asset_id, current_privilege, is_entry=is_entry)
        peak_privilege = max_privilege(peak_privilege, current_privilege)
        if node_status == "BLOCKED":
            blocked_nodes.add(asset_id)
            continue
        if node_status == "CONDITIONAL":
            conditional_nodes.add(asset_id)
            continue
        if node_status == "NOT_APPLICABLE":
            if target_asset_id and asset_id == str(target_asset_id):
                target_reached = True
        else:
            exploited_nodes.add(asset_id)
            if target_asset_id and asset_id == str(target_asset_id):
                target_reached = True
        for flow in flows_by_source.get(asset_id, []):
            flow_state = (flow["flow_id"], privilege_rank(current_privilege))
            if flow_state in traversed_flows:
                continue
            traversed_flows.add(flow_state)
            flow_status, after_flow = evaluate_flow(flow, current_privilege)
            peak_privilege = max_privilege(peak_privilege, after_flow)
            if flow_status not in ("EXPLOITED", "NOT_APPLICABLE"):
                continue
            target = asset_by_key.get(flow["target_asset_key"])
            if target is None:
                continue
            target_id = target["asset_id"]
            previous = best_privilege.get(target_id)
            if previous is None or privilege_rank(after_flow) > privilege_rank(previous):
                best_privilege[target_id] = after_flow
                queue.append((target_id, after_flow, False))

    crown_jewels = sorted(
        asset["asset_key"]
        for asset_id, asset in asset_by_id.items()
        if asset_id in exploited_nodes
        and (asset["zone"] == "DATA" or asset["component_type"] in CROWN_JEWEL_TYPES or asset_id == str(target_asset_id))
    )
    return {
        "entry_asset_id": entry["asset_id"],
        "entry_asset_key": entry["asset_key"],
        "target_asset_id": str(target_asset_id) if target_asset_id else None,
        "target_asset_key": asset_by_id[str(target_asset_id)]["asset_key"] if target_asset_id else None,
        "actor_mode": resolved_actor,
        "initial_privilege": resolved_initial,
        "summary": {
            "total_steps": step_count,
            "exploited_nodes": len(exploited_nodes),
            "blocked_nodes": len(blocked_nodes),
            "conditional_nodes": len(conditional_nodes),
            "peak_privilege": peak_privilege,
            "affected_crown_jewels": crown_jewels,
            "target_reached": target_reached if target_asset_id else None,
        },
        "steps": steps,
    }
