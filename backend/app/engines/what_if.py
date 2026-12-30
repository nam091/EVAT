from __future__ import annotations

import copy
from dataclasses import dataclass, field
from typing import Any, Callable

from app.engines.attack_simulator import (
    PIVOT_EXPLOIT_FLAGS,
    cluster_choke_points,
    cluster_level_paths,
    simulate_attack_paths,
)
from app.engines.clustering import compute_clusters
from app.engines.verification import effective_severity

RISK_WEIGHTS = {"CRITICAL": 10.0, "HIGH": 5.0, "MEDIUM": 2.0, "LOW": 1.0, "INFO": 0.5, "NONE": 0.0}
ACTION_TYPES = ("BLOCK_NODE", "BLOCK_EDGE", "PATCH_FINDING", "PATCH_CVE", "PATCH_NODE_EXPLOITS", "APPLY_CONTROL")
CONTROL_TYPES = ("SEGMENTATION", "K8S_NETWORK_POLICY")


class WhatIfValidationError(ValueError):
    def __init__(self, code: str, message: str):
        super().__init__(message)
        self.code = code
        self.message = message


@dataclass
class WhatIfState:
    nodes: list[dict[str, Any]]
    edges: list[dict[str, Any]]
    findings: list[dict[str, Any]]
    verifications: list[dict[str, Any]]
    cluster_by_id: dict[str, dict[str, Any]]
    node_by_key: dict[str, dict[str, Any]]
    boundary_names: set[str]
    zone_boundary: dict[str, str]
    changed_counts: dict[str, int] = field(
        default_factory=lambda: {"blocked_nodes": 0, "blocked_edges": 0, "patched_findings": 0, "controls_applied": 0}
    )
    normalized_actions: list[dict[str, Any]] = field(default_factory=list)

    def replace_verification(self, finding_ref_id: str, verification: dict[str, Any]) -> None:
        for idx, existing in enumerate(self.verifications):
            if str(existing.get("finding_ref_id")) == finding_ref_id:
                self.verifications[idx] = verification
                return
        self.verifications.append(verification)

    def refresh_nodes(self) -> None:
        self.node_by_key = {str(n["node_key"]): n for n in self.nodes}


ACTION_HANDLERS: dict[str, Callable[[WhatIfState, dict[str, Any]], None]] = {}


def register_action(action_type: str):
    def decorator(func: Callable[[WhatIfState, dict[str, Any]], None]):
        ACTION_HANDLERS[action_type.upper()] = func
        return func

    return decorator


def _risk_score(findings: list[dict[str, Any]], verif_by_ref: dict[str, dict[str, Any]]) -> float:
    score = 0.0
    for finding in findings:
        if finding.get("is_active") is False:
            continue
        verification = verif_by_ref.get(str(finding.get("finding_ref_id")))
        residual = effective_severity(str(finding.get("severity")), verification)
        score += RISK_WEIGHTS.get(str(residual).upper(), 0.0)
    return round(score, 1)


def _path_summary(path: dict[str, Any]) -> dict[str, Any]:
    return {
        "hash": path["hash"],
        "cost": path["cost"],
        "node_keys": path["node_keys"],
        "cluster_keys": path.get("cluster_keys", []),
        "cluster_labels": path.get("cluster_labels", []),
        "display_narrative": path.get("display_narrative") or path.get("narrative") or "",
        "crown_jewel_key": path.get("crown_jewel_key"),
        "crown_jewel_label": path.get("crown_jewel_label"),
        "layers": path.get("layers", []),
        "crosses_domains": bool(path.get("crosses_domains")),
        "exploitable_counts": path.get("exploitable_counts", {}),
        "node_exploitable_counts": path.get("node_exploitable_counts", {}),
        "findings": [
            {
                "finding_ref_id": f.get("finding_ref_id"),
                "vuln_id": f.get("vuln_id"),
                "cve": f.get("cve"),
                "title": f.get("title"),
                "asset_name": f.get("asset_name"),
                "severity": f.get("severity"),
                "residual_severity": f.get("residual_severity"),
            }
            for f in path.get("findings", [])
        ],
        "steps": [
            {
                "edge_key": s.get("edge_key"),
                "kind": s.get("kind"),
                "label": s.get("label"),
                "protocol": s.get("protocol"),
                "port": s.get("port"),
                "from_key": s.get("from_key"),
                "to_key": s.get("to_key"),
                "edge_reasons": s.get("edge_reasons", []),
            }
            for s in path.get("steps", [])
        ],
    }


@register_action("BLOCK_NODE")
def _handle_block_node(state: WhatIfState, raw_action: dict[str, Any]) -> None:
    target = str(raw_action.get("node_key") or raw_action.get("cluster_key") or raw_action.get("key") or "").strip()
    if not target:
        raise WhatIfValidationError("INVALID_WHAT_IF_ACTION", "BLOCK_NODE cần node_key hoặc cluster_key.")
    block_keys: set[str] = set()
    if target in state.node_by_key:
        block_keys.add(target)
    cluster = state.cluster_by_id.get(target)
    if cluster is not None:
        block_keys.update(str(k) for k in cluster.get("member_keys", []))
    for _cid, cl in state.cluster_by_id.items():
        if target in (cl.get("member_keys") or []):
            block_keys.add(target)
            break
    block_keys &= set(state.node_by_key)
    if not block_keys:
        raise WhatIfValidationError("WHAT_IF_TARGET_NOT_FOUND", f"Không tìm thấy nút/chokepoint để chặn: {target}.")
    state.nodes = [n for n in state.nodes if str(n["node_key"]) not in block_keys]
    state.edges = [
        e for e in state.edges if str(e.get("source_key")) not in block_keys and str(e.get("target_key")) not in block_keys
    ]
    state.refresh_nodes()
    state.changed_counts["blocked_nodes"] += len(block_keys)
    state.normalized_actions.append({"type": "BLOCK_NODE", "node_key": target, "blocked_keys": sorted(block_keys)})


@register_action("BLOCK_EDGE")
def _handle_block_edge(state: WhatIfState, raw_action: dict[str, Any]) -> None:
    target = str(raw_action.get("edge_key") or raw_action.get("edge_id") or raw_action.get("key") or "").strip()
    if not target:
        raise WhatIfValidationError("INVALID_WHAT_IF_ACTION", "BLOCK_EDGE cần edge_key hoặc edge_id.")
    edge_keys: set[str] = set()
    for edge in state.edges:
        if target in {str(edge.get("edge_key")), str(edge.get("id"))}:
            edge_keys.add(str(edge.get("edge_key")))
    if not edge_keys:
        clusters_edges = compute_clusters(
            nodes=state.nodes,
            edges=state.edges,
            findings=state.findings,
            verifications=state.verifications,
            crown_jewel_roles=[],
        )["edges"]
        cluster_edge = next((e for e in clusters_edges if target in {str(e.get("id")), str(e.get("edge_key"))}), None)
        if cluster_edge is not None:
            edge_keys.update(str(k) for k in cluster_edge.get("raw_edge_keys") or [])
            edge_keys.update(str(k) for k in cluster_edge.get("raw_edge_ids") or [])
    if not edge_keys:
        raise WhatIfValidationError("WHAT_IF_TARGET_NOT_FOUND", f"Không tìm thấy luồng để chặn: {target}.")
    before_count = len(state.edges)
    state.edges = [
        e for e in state.edges if str(e.get("edge_key")) not in edge_keys and str(e.get("id")) not in edge_keys
    ]
    if len(state.edges) == before_count:
        raise WhatIfValidationError("WHAT_IF_TARGET_NOT_FOUND", f"Không tìm thấy luồng để chặn: {target}.")
    state.changed_counts["blocked_edges"] += before_count - len(state.edges)
    state.normalized_actions.append({"type": "BLOCK_EDGE", "edge_key": target, "blocked_edge_keys": sorted(edge_keys)})


@register_action("PATCH_FINDING")
def _handle_patch_finding(state: WhatIfState, raw_action: dict[str, Any]) -> None:
    ref = str(raw_action.get("finding_ref_id") or raw_action.get("ref_id") or "").strip()
    if not ref:
        raise WhatIfValidationError("INVALID_WHAT_IF_ACTION", "PATCH_FINDING cần finding_ref_id.")
    matched = [f for f in state.findings if str(f.get("finding_ref_id")) == ref and f.get("is_active", True) is not False]
    _apply_patch(state, "PATCH_FINDING", matched, raw_action)


@register_action("PATCH_CVE")
def _handle_patch_cve(state: WhatIfState, raw_action: dict[str, Any]) -> None:
    cve = str(raw_action.get("cve") or "").strip().upper()
    vuln_id = str(raw_action.get("vuln_id") or "").strip().upper()
    if not cve and not vuln_id:
        raise WhatIfValidationError("INVALID_WHAT_IF_ACTION", "PATCH_CVE cần cve hoặc vuln_id.")
    matched: list[dict[str, Any]] = []
    for finding in state.findings:
        if finding.get("is_active", True) is False:
            continue
        if cve and cve in {part.strip().upper() for part in str(finding.get("cve") or "").split(",") if part.strip()}:
            matched.append(finding)
        elif vuln_id and str(finding.get("vuln_id") or "").strip().upper() == vuln_id:
            matched.append(finding)
    _apply_patch(state, "PATCH_CVE", matched, raw_action)



@register_action("PATCH_NODE_EXPLOITS")
def _handle_patch_node_exploits(state: WhatIfState, raw_action: dict[str, Any]) -> None:
    target = str(raw_action.get("node_key") or raw_action.get("cluster_key") or raw_action.get("key") or "").strip()
    if not target:
        raise WhatIfValidationError("INVALID_WHAT_IF_ACTION", "PATCH_NODE_EXPLOITS cần node_key.")
    target_keys: set[str] = set()
    if target in state.node_by_key:
        target_keys.add(target)
    cluster = state.cluster_by_id.get(target)
    if cluster is not None:
        target_keys.update(str(k) for k in cluster.get("member_keys", []))
    if not target_keys:
        raise WhatIfValidationError("WHAT_IF_TARGET_NOT_FOUND", f"Không tìm thấy nút để vá toàn bộ lỗ hổng: {target}.")
    matched = [
        f
        for f in state.findings
        if f.get("is_active", True) is not False and str(f.get("asset_key")) in target_keys
    ]
    if not matched:
        raise WhatIfValidationError("WHAT_IF_TARGET_NOT_FOUND", f"Nút không có phát hiện đang hoạt động để vá: {target}.")
    patched_flags: set[str] = set()
    for finding in matched:
        for flag, enabled in (finding.get("structured_flags") or {}).items():
            if enabled is True and str(flag) in PIVOT_EXPLOIT_FLAGS:
                patched_flags.add(str(flag))
    if patched_flags:
        for node in state.nodes:
            if str(node.get("node_key")) not in target_keys:
                continue
            attrs = node.get("attributes")
            if isinstance(attrs, dict):
                for flag in patched_flags:
                    if flag in attrs:
                        attrs[flag] = False
    _apply_patch(state, "PATCH_NODE_EXPLOITS", matched, raw_action)
    state.normalized_actions[-1]["node_key"] = target
    state.normalized_actions[-1]["cleared_flags"] = sorted(patched_flags)

def _apply_patch(state: WhatIfState, action_type: str, matched: list[dict[str, Any]], raw_action: dict[str, Any]) -> None:
    if not matched:
        raise WhatIfValidationError("WHAT_IF_TARGET_NOT_FOUND", "Không tìm thấy phát hiện phù hợp để vá.")
    for finding in matched:
        state.replace_verification(
            str(finding["finding_ref_id"]),
            {
                "finding_ref_id": finding["finding_ref_id"],
                "source_domain": finding.get("source_domain"),
                "status": "PATCHED",
                "evidence_note": "Mô phỏng What-If: giả định đã vá/loại bỏ phát hiện.",
                "compensating_control_type": None,
                "original_severity": finding.get("severity"),
                "residual_severity": "NONE",
                "effective_exposure": "NOT_APPLICABLE",
                "lateral_movement_warning": False,
            },
        )
    state.changed_counts["patched_findings"] += len(matched)
    state.normalized_actions.append(
        {
            "type": action_type,
            "finding_ref_id": str(matched[0]["finding_ref_id"]) if action_type == "PATCH_FINDING" else None,
            "cve": raw_action.get("cve"),
            "vuln_id": raw_action.get("vuln_id"),
            "matched_finding_ref_ids": sorted(str(f["finding_ref_id"]) for f in matched),
            "patched_count": len(matched),
            "node_key": str(raw_action.get("node_key") or raw_action.get("cluster_key") or raw_action.get("key") or "").strip() or None,
        }
    )


@register_action("APPLY_CONTROL")
def _handle_apply_control(state: WhatIfState, raw_action: dict[str, Any]) -> None:
    control = str(raw_action.get("control") or raw_action.get("control_type") or "").strip().upper()
    if control not in CONTROL_TYPES:
        raise WhatIfValidationError(
            "INVALID_WHAT_IF_ACTION", "APPLY_CONTROL chỉ hỗ trợ SEGMENTATION hoặc K8S_NETWORK_POLICY."
        )
    from_boundary = str(raw_action.get("from_boundary") or raw_action.get("from") or "").strip()
    to_boundary = str(raw_action.get("to_boundary") or raw_action.get("to") or "").strip()
    if not from_boundary or not to_boundary or from_boundary == to_boundary:
        raise WhatIfValidationError(
            "INVALID_WHAT_IF_ACTION", "APPLY_CONTROL cần hai Trust Boundary khác nhau (from_boundary, to_boundary)."
        )
    if from_boundary not in state.boundary_names or to_boundary not in state.boundary_names:
        raise WhatIfValidationError("WHAT_IF_TARGET_NOT_FOUND", "Trust Boundary không tồn tại trong đồ thị.")
    pair = {from_boundary, to_boundary}
    before_count = len(state.edges)
    kept: list[dict[str, Any]] = []
    for edge in state.edges:
        attrs = edge.get("attributes") or {}
        zone_from = str(attrs.get("zone_from") or "")
        zone_to = str(attrs.get("zone_to") or "")
        src = state.node_by_key.get(str(edge.get("source_key")), {})
        dst = state.node_by_key.get(str(edge.get("target_key")), {})
        src_b = str(src.get("trust_boundary") or "")
        dst_b = str(dst.get("trust_boundary") or "")
        zone_from_b = state.zone_boundary.get(zone_from.strip().lower(), zone_from)
        zone_to_b = state.zone_boundary.get(zone_to.strip().lower(), zone_to)
        crosses_control = (
            (zone_from_b in pair and zone_to_b in pair and zone_from_b != zone_to_b)
            or (src_b in pair and dst_b in pair and src_b != dst_b)
        )
        if crosses_control:
            continue
        kept.append(edge)
    state.edges = kept
    state.changed_counts["controls_applied"] += 1
    state.normalized_actions.append(
        {
            "type": "APPLY_CONTROL",
            "control": control,
            "from_boundary": from_boundary,
            "to_boundary": to_boundary,
            "removed_edges": before_count - len(state.edges),
        }
    )


def simulate_what_if_in_memory(
    *,
    nodes: list[dict[str, Any]],
    edges: list[dict[str, Any]],
    findings: list[dict[str, Any]],
    verifications: list[dict[str, Any]],
    crown_jewel_roles: list[str] | None,
    actions: list[dict[str, Any]],
) -> dict[str, Any]:
    if not isinstance(actions, list) or not actions:
        raise WhatIfValidationError("WHAT_IF_NO_ACTIONS", "Cần ít nhất một hành động mô phỏng What-If.")
    crown_roles = list(crown_jewel_roles or ["Database"])
    clusters_data = compute_clusters(
        nodes=nodes,
        edges=edges,
        findings=findings,
        verifications=verifications,
        crown_jewel_roles=crown_roles,
    )
    cluster_by_id = {c["id"]: c for c in clusters_data["clusters"]}
    node_to_cluster = clusters_data["node_to_cluster"]
    hidden_zone_keys = clusters_data.get("hidden_zone_keys", set())

    before_sim = simulate_attack_paths(
        nodes=nodes,
        edges=edges,
        findings=findings,
        verifications=verifications,
        crown_jewel_roles=crown_roles,
    )
    before_paths = cluster_level_paths(
        before_sim["paths"], node_to_cluster, cluster_by_id, skip_node_keys=hidden_zone_keys
    )
    before_chokes = cluster_choke_points(before_sim, node_to_cluster, cluster_by_id, skip_node_keys=hidden_zone_keys)
    before_verif_by_ref = {str(v["finding_ref_id"]): v for v in verifications}
    risk_before = _risk_score(findings, before_verif_by_ref)

    nodes_copy = copy.deepcopy(nodes)
    edges_copy = copy.deepcopy(edges)
    findings_copy = copy.deepcopy(findings)
    verifications_copy = copy.deepcopy(verifications)
    node_by_key = {str(n["node_key"]): n for n in nodes_copy}
    boundary_names = {str(n.get("trust_boundary") or "") for n in nodes_copy if n.get("trust_boundary")}
    zone_boundary: dict[str, str] = {}
    for node in nodes_copy:
        tb = str(node.get("trust_boundary") or "")
        if not tb:
            continue
        attrs = node.get("attributes") or {}
        for token in (node.get("zone"), attrs.get("zone_name"), node.get("name")):
            if token:
                zone_boundary[str(token).strip().lower()] = tb

    state = WhatIfState(
        nodes=nodes_copy,
        edges=edges_copy,
        findings=findings_copy,
        verifications=verifications_copy,
        cluster_by_id=cluster_by_id,
        node_by_key=node_by_key,
        boundary_names=boundary_names,
        zone_boundary=zone_boundary,
    )
    for raw_action in actions:
        if not isinstance(raw_action, dict):
            raise WhatIfValidationError("INVALID_WHAT_IF_ACTION", "Hành động What-If phải là đối tượng JSON.")
        action_type = str(raw_action.get("type") or raw_action.get("action") or "").strip().upper()
        handler = ACTION_HANDLERS.get(action_type)
        if handler is None:
            raise WhatIfValidationError(
                "INVALID_WHAT_IF_ACTION", f"Loại hành động What-If không hợp lệ: {action_type or '(trống)'}."
            )
        handler(state, raw_action)

    after_verif_by_ref = {str(v["finding_ref_id"]): v for v in state.verifications}
    after_sim = simulate_attack_paths(
        nodes=state.nodes,
        edges=state.edges,
        findings=state.findings,
        verifications=state.verifications,
        crown_jewel_roles=crown_roles,
    )
    after_paths = cluster_level_paths(
        after_sim["paths"], node_to_cluster, cluster_by_id, skip_node_keys=hidden_zone_keys
    )
    after_chokes = cluster_choke_points(after_sim, node_to_cluster, cluster_by_id, skip_node_keys=hidden_zone_keys)
    risk_after = _risk_score(state.findings, after_verif_by_ref)

    before_hashes = {p["hash"] for p in before_paths}
    after_hashes = {p["hash"] for p in after_paths}
    eliminated = [p for p in before_paths if p["hash"] not in after_hashes]
    remaining = [p for p in after_paths]
    new_paths = [p for p in after_paths if p["hash"] not in before_hashes]
    before_count = len(before_paths)
    after_count = len(after_paths)
    reduction = round((before_count - after_count) / before_count * 100.0, 1) if before_count else 0.0
    before_reachable_crowns = {p.get("crown_jewel_key") for p in before_paths if p.get("crown_jewel_key")}
    after_reachable_crowns = {p.get("crown_jewel_key") for p in after_paths if p.get("crown_jewel_key")}
    protected_keys = sorted(before_reachable_crowns - after_reachable_crowns)
    crown_labels: dict[str, str] = {}
    for p in before_paths + after_paths:
        key = p.get("crown_jewel_key")
        if key:
            crown_labels.setdefault(str(key), str(p.get("crown_jewel_label") or key))
    protected = [crown_labels.get(key, key) for key in protected_keys]
    still_exposed = [crown_labels.get(key, key) for key in sorted(after_reachable_crowns)]
    before_choke_keys = {c["key"] for c in before_chokes}
    new_top_chokes = []
    for choke in after_chokes:
        item = dict(choke)
        item["is_new"] = choke["key"] not in before_choke_keys
        new_top_chokes.append(item)
    bypass_detected = after_count > 0
    bypass_warning = bool(eliminated and after_count > 0)
    if eliminated and after_count == 0:
        message = f"Đã triệt tiêu toàn bộ {len(eliminated)} đường tấn công; không còn đường tới Crown Jewel."
    elif eliminated:
        message = f"Đã triệt tiêu {len(eliminated)}/{before_count} đường tấn công, còn {after_count} đường sống sót — phát hiện đường vòng/bypass."
    elif before_count == 0:
        message = "Không có đường tấn công sống sót trước và sau kịch bản."
    else:
        message = f"Chưa triệt tiêu đường tấn công nào, còn {after_count} đường tấn công sống sót."

    return {
        "actions": state.normalized_actions,
        "changed_counts": state.changed_counts,
        "topology_status": before_sim["summary"].get("topology_status", "OK"),
        "topology_insufficient_reasons": before_sim["summary"].get("topology_insufficient_reasons", []),
        "paths_before": before_count,
        "paths_after": after_count,
        "paths_eliminated": len(eliminated),
        "eliminated_paths": [_path_summary(p) for p in eliminated],
        "remaining_paths": [_path_summary(p) for p in remaining],
        "new_paths": [_path_summary(p) for p in new_paths],
        "exposure_reduction_pct": reduction,
        "crown_jewels_protected": protected,
        "crown_jewels_protected_count": len(protected),
        "crown_jewels_still_exposed": still_exposed,
        "risk_score_before": risk_before,
        "risk_score_after": risk_after,
        "risk_score_reduction_pct": round((risk_before - risk_after) / risk_before * 100.0, 1) if risk_before > 0 else 0.0,
        "new_top_choke_points": new_top_chokes,
        "bypass_detected": bypass_detected,
        "bypass_warning": bypass_warning,
        "message": message,
    }
