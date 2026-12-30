from __future__ import annotations

from typing import Any

from app.engines.attack_simulator import (
    EXTERNAL_BOUNDARIES,
    cluster_level_paths,
    simulate_attack_paths,
)
from app.engines.clustering import compute_clusters, is_crown_jewel, short_name
from app.engines.common import ADMIN_PORTS, TRANSIT_KINDS, severity_rank
from app.engines.verification import effective_severity, is_finding_excluded
from app.engines.what_if import WhatIfValidationError, simulate_what_if_in_memory

EFFORT_WEIGHT = {"LOW": 1, "MEDIUM": 2, "HIGH": 3}
EFFORT_LABELS = {"LOW": "Thấp", "MEDIUM": "Trung bình", "HIGH": "Cao"}
ACTION_ORDER = {"BLOCK_EDGE": 0, "PATCH_NODE_EXPLOITS": 1, "PATCH_CVE": 2, "APPLY_CONTROL": 3}
AD_EDGE_KINDS = frozenset({"ADMIN_TO", "DCSYNC", "GENERIC_ALL"})
K8S_BOUNDARY_HINTS = frozenset({"app", "default", "kube-system"})
MAX_STEPS = 5


def _active_findings_by_node(findings: list[dict[str, Any]], verifications: list[dict[str, Any]]) -> dict[str, list[dict[str, Any]]]:
    verif_by_ref = {str(v.get("finding_ref_id")): v for v in verifications}
    result: dict[str, list[dict[str, Any]]] = {}
    for finding in findings:
        if finding.get("is_active") is False:
            continue
        verification = verif_by_ref.get(str(finding.get("finding_ref_id")))
        if is_finding_excluded(verification):
            continue
        asset_key = str(finding.get("asset_key") or "")
        if not asset_key:
            continue
        item = dict(finding)
        item["_residual_severity"] = effective_severity(str(finding.get("severity")), verification)
        result.setdefault(asset_key, []).append(item)
    return result


def _baseline(
    nodes: list[dict[str, Any]],
    edges: list[dict[str, Any]],
    findings: list[dict[str, Any]],
    verifications: list[dict[str, Any]],
    crown_roles: list[str],
) -> tuple[dict[str, Any], list[dict[str, Any]], dict[str, str]]:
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
    sim = simulate_attack_paths(
        nodes=nodes,
        edges=edges,
        findings=findings,
        verifications=verifications,
        crown_jewel_roles=crown_roles,
    )
    paths = cluster_level_paths(sim["paths"], node_to_cluster, cluster_by_id, skip_node_keys=hidden_zone_keys)
    return sim, paths, node_to_cluster


def _path_summary(path: dict[str, Any]) -> dict[str, Any]:
    return {
        "hash": path.get("hash"),
        "cost": path.get("cost"),
        "node_keys": path.get("node_keys", []),
        "cluster_keys": path.get("cluster_keys", []),
        "cluster_labels": path.get("cluster_labels", []),
        "display_narrative": path.get("display_narrative") or path.get("narrative") or "",
        "crown_jewel_key": path.get("crown_jewel_key"),
        "crown_jewel_label": path.get("crown_jewel_label"),
        "layers": path.get("layers", []),
        "crosses_domains": bool(path.get("crosses_domains")),
        "exploitable_counts": path.get("exploitable_counts", {}),
    }


def _edge_ports(edge: dict[str, Any]) -> set[int]:
    ports: set[int] = set()
    raw_port = edge.get("port")
    if raw_port is not None:
        try:
            ports.add(int(raw_port))
        except (TypeError, ValueError):
            pass
    attrs = edge.get("attributes") or {}
    for service in attrs.get("services") or []:
        token = str(service or "").upper()
        for part in token.replace("TCP/", "").replace("UDP/", "").split("/"):
            if part.isdigit():
                ports.add(int(part))
    label = str(edge.get("label") or "")
    import re

    for match in re.findall(r"\b(\d{2,5})\b", label):
        try:
            ports.add(int(match))
        except ValueError:
            continue
    return ports


def _is_untrusted_node(node: dict[str, Any]) -> bool:
    attrs = node.get("attributes") or {}
    trust_boundary = str(node.get("trust_boundary") or "").strip().lower()
    if trust_boundary in EXTERNAL_BOUNDARIES:
        return True
    if attrs.get("is_external") is True or str(node.get("kind", "")).upper() == "EXTERNAL_ENTITY":
        return True
    name = str(node.get("name") or "").lower()
    return any(token in name for token in ("internet", "wan", "external", "untrust"))


def _boundary_has_k8s(nodes: list[dict[str, Any]], boundary: str) -> bool:
    if boundary.strip().lower() in K8S_BOUNDARY_HINTS:
        return True
    for node in nodes:
        if str(node.get("trust_boundary") or "") != boundary:
            continue
        if str(node.get("layer") or "").upper() == "APP_K8S":
            return True
        if str(node.get("node_key") or "").startswith("k8s:"):
            return True
        if str(node.get("kind") or "").upper() in {"WORKLOAD", "NAMESPACE", "INGRESS", "SERVICE"}:
            return True
    return False


def _candidate(
    key: str,
    action: dict[str, Any],
    effort: str,
    title: str,
    description: str,
    **meta: Any,
) -> dict[str, Any]:
    return {
        "key": key,
        "action": action,
        "effort": effort,
        "effort_weight": EFFORT_WEIGHT[effort],
        "effort_label": EFFORT_LABELS[effort],
        "title": title,
        "description": description,
        **meta,
    }


def _build_candidates(
    *,
    nodes: list[dict[str, Any]],
    edges: list[dict[str, Any]],
    findings: list[dict[str, Any]],
    verifications: list[dict[str, Any]],
    crown_roles: list[str],
    raw_paths: list[dict[str, Any]],
) -> dict[str, dict[str, Any]]:
    node_by_key = {str(n["node_key"]): n for n in nodes}
    edge_by_key = {str(e.get("edge_key") or e.get("id")): e for e in edges}
    active_by_node = _active_findings_by_node(findings, verifications)
    candidates: dict[str, dict[str, Any]] = {}

    def add(candidate: dict[str, Any]) -> None:
        candidates.setdefault(candidate["key"], candidate)

    for path in raw_paths:
        counts = path.get("exploitable_counts") or {}
        path_node_keys = [str(k) for k in path.get("node_keys", [])]
        for key in path_node_keys:
            node = node_by_key.get(key)
            if node is None:
                continue
            kind = str(node.get("kind") or "").upper()
            if kind in TRANSIT_KINDS or is_crown_jewel(node, crown_roles):
                continue
            node_findings = active_by_node.get(key, [])
            if not node_findings or int(counts.get(key) or 0) <= 0:
                continue
            refs = sorted(
                {
                    str(f.get("cve") or f.get("vuln_id") or f.get("finding_ref_id") or "")
                    for f in node_findings
                    if (f.get("cve") or f.get("vuln_id") or f.get("finding_ref_id"))
                }
            )
            label = short_name(str(node.get("name") or key), 30)
            add(
                _candidate(
                    f"PATCH_NODE_EXPLOITS|{key}",
                    {"type": "PATCH_NODE_EXPLOITS", "node_key": key},
                    "MEDIUM",
                    f"Vá toàn bộ lỗ hổng khai thác trên {label}",
                    f"Gom {len(node_findings)} lỗ hổng khai thác trên {label}: {', '.join(refs[:4])}{'…' if len(refs) > 4 else ''}.",
                    node_key=key,
                    node_label=label,
                    finding_count=len(node_findings),
                    finding_refs=refs,
                )
            )
            for finding in node_findings:
                cve = str(finding.get("cve") or "").strip().upper()
                if not cve:
                    continue
                add(
                    _candidate(
                        f"PATCH_CVE|{cve}",
                        {"type": "PATCH_CVE", "cve": cve},
                        "MEDIUM",
                        f"Vá {cve}",
                        f"Vá lỗ hổng {cve} trên các nút có liên quan ({label}).",
                        cve=cve,
                        node_label=label,
                    )
                )

        for step in path.get("steps", []):
            raw_edge = edge_by_key.get(str(step.get("edge_key")))
            if raw_edge is None:
                continue
            edge_key = str(raw_edge.get("edge_key") or raw_edge.get("id"))
            edge_kind = str(raw_edge.get("kind") or step.get("kind") or "FLOW").upper()
            label = str(raw_edge.get("label") or step.get("label") or edge_kind)
            src_key, dst_key = str(raw_edge.get("source_key")), str(raw_edge.get("target_key"))
            src_node, dst_node = node_by_key.get(src_key, {}), node_by_key.get(dst_key, {})
            src_label = short_name(str(src_node.get("name") or src_key), 26)
            dst_label = short_name(str(dst_node.get("name") or dst_key), 26)
            attrs = raw_edge.get("attributes") or {}
            label_lower = label.lower()
            is_ad_edge = (
                edge_kind in AD_EDGE_KINDS
                or "local admin" in label_lower
                or "dcsync" in label_lower
                or "genericall" in label_lower
            )
            ports = _edge_ports(raw_edge)
            zone_from = str(attrs.get("zone_from") or "").strip().lower()
            is_wan_admin_rule = (
                edge_kind == "FLOW"
                and bool(ports & ADMIN_PORTS)
                and (
                    zone_from in EXTERNAL_BOUNDARIES
                    or _is_untrusted_node(src_node)
                    or _is_untrusted_node(dst_node)
                )
            )
            if is_ad_edge:
                add(
                    _candidate(
                        f"BLOCK_EDGE|{edge_key}",
                        {"type": "BLOCK_EDGE", "edge_key": edge_key},
                        "LOW",
                        f"Thu hồi quyền AD: chặn {label} ({src_label} → {dst_label})",
                        f"Chặn quyền/đường leo thang đặc quyền AD ({label}) từ {src_label} tới {dst_label}.",
                        edge_key=edge_key,
                        edge_label=label,
                    )
                )
            elif is_wan_admin_rule:
                add(
                    _candidate(
                        f"BLOCK_EDGE|{edge_key}",
                        {"type": "BLOCK_EDGE", "edge_key": edge_key},
                        "LOW",
                        f"Chặn rule quản trị WAN: {label} ({src_label} → {dst_label})",
                        f"Chặn cổng quản trị {label} mở từ vùng không tin cậy tới {dst_label}.",
                        edge_key=edge_key,
                        edge_label=label,
                    )
                )

            src_boundary = str(src_node.get("trust_boundary") or "").strip()
            dst_boundary = str(dst_node.get("trust_boundary") or "").strip()
            if src_boundary and dst_boundary and src_boundary != dst_boundary:
                ordered = sorted([src_boundary, dst_boundary], key=lambda b: (b.lower(), b))
                from_boundary, to_boundary = ordered[0], ordered[1]
                control = (
                    "K8S_NETWORK_POLICY"
                    if _boundary_has_k8s(nodes, from_boundary) or _boundary_has_k8s(nodes, to_boundary)
                    else "SEGMENTATION"
                )
                control_label = "K8s NetworkPolicy" if control == "K8S_NETWORK_POLICY" else "Phân vùng cách ly"
                add(
                    _candidate(
                        f"APPLY_CONTROL|{control}|{from_boundary}|{to_boundary}",
                        {
                            "type": "APPLY_CONTROL",
                            "control": control,
                            "from_boundary": from_boundary,
                            "to_boundary": to_boundary,
                        },
                        "HIGH",
                        f"Áp dụng {control_label} giữa {from_boundary} và {to_boundary}",
                        f"Tái phân vùng {control_label} giữa Trust Boundary {from_boundary} và {to_boundary} để cắt luồng {label}.",
                        control=control,
                        from_boundary=from_boundary,
                        to_boundary=to_boundary,
                    )
                )
    return candidates


def build_remediation_plan(
    *,
    nodes: list[dict[str, Any]],
    edges: list[dict[str, Any]],
    findings: list[dict[str, Any]],
    verifications: list[dict[str, Any]],
    crown_jewel_roles: list[str] | None = None,
    max_steps: int = MAX_STEPS,
) -> dict[str, Any]:
    crown_roles = list(crown_jewel_roles or ["Database"])
    baseline_sim, baseline_paths, _node_to_cluster = _baseline(nodes, edges, findings, verifications, crown_roles)
    baseline_count = len(baseline_paths)
    summary = baseline_sim.get("summary") or {}
    topology_status = str(summary.get("topology_status") or "OK")
    insufficient_reasons = list(summary.get("topology_insufficient_reasons") or [])

    def empty_result(message: str, remaining: list[dict[str, Any]] | None = None) -> dict[str, Any]:
        return {
            "topology_status": topology_status,
            "topology_insufficient_reasons": insufficient_reasons,
            "paths_before": baseline_count,
            "paths_after": baseline_count,
            "total_paths_eliminated": 0,
            "exposure_reduction_pct": 0.0,
            "steps": [],
            "remaining_paths": remaining if remaining is not None else [_path_summary(p) for p in baseline_paths],
            "message": message,
            "max_steps": max_steps,
        }

    if topology_status == "INSUFFICIENT_TOPOLOGY":
        return empty_result("Chưa đủ dữ liệu topology để mô phỏng đường tấn công.")
    if baseline_count == 0:
        return empty_result("Không có đường tấn công sống sót trước kịch bản; không cần lộ trình.")

    candidates = _build_candidates(
        nodes=nodes,
        edges=edges,
        findings=findings,
        verifications=verifications,
        crown_roles=crown_roles,
        raw_paths=baseline_sim.get("paths", []),
    )
    if not candidates:
        return empty_result("Chưa tìm thấy hành động khả thi nào để triệt tiêu đường tấn công.")

    ordered_candidates = sorted(
        candidates.values(),
        key=lambda c: (
            ACTION_ORDER.get(str(c["action"].get("type")), 9),
            c["key"],
        ),
    )
    steps: list[dict[str, Any]] = []
    applied_keys: set[str] = set()
    current_count = baseline_count
    last_remaining: list[dict[str, Any]] = [_path_summary(p) for p in baseline_paths]

    for step_number in range(1, max_steps + 1):
        if current_count == 0:
            break
        best: dict[str, Any] | None = None
        for candidate in ordered_candidates:
            if candidate["key"] in applied_keys:
                continue
            trial_actions = [step["action"] for step in steps] + [candidate["action"]]
            try:
                trial = simulate_what_if_in_memory(
                    nodes=nodes,
                    edges=edges,
                    findings=findings,
                    verifications=verifications,
                    crown_jewel_roles=crown_roles,
                    actions=trial_actions,
                )
            except WhatIfValidationError:
                continue
            after_count = int(trial.get("paths_after") or 0)
            marginal = current_count - after_count
            if marginal <= 0:
                continue
            effort_weight = int(candidate["effort_weight"])
            score = marginal / effort_weight
            sort_key = (
                -score,
                -marginal,
                effort_weight,
                ACTION_ORDER.get(str(candidate["action"].get("type")), 9),
                candidate["key"],
            )
            if best is None or sort_key < best["sort_key"]:
                best = {
                    "sort_key": sort_key,
                    "candidate": candidate,
                    "trial": trial,
                    "after_count": after_count,
                    "marginal": marginal,
                    "score": score,
                }
        if best is None:
            break
        candidate = best["candidate"]
        trial = best["trial"]
        after_count = best["after_count"]
        marginal = best["marginal"]
        cumulative_eliminated = baseline_count - after_count
        cumulative_pct = round(cumulative_eliminated / baseline_count * 100.0, 1) if baseline_count else 0.0
        steps.append(
            {
                "step": step_number,
                "action": candidate["action"],
                "action_type": candidate["action"].get("type"),
                "title": candidate["title"],
                "description": candidate["description"],
                "effort": candidate["effort"],
                "effort_weight": candidate["effort_weight"],
                "effort_label": candidate["effort_label"],
                "paths_eliminated": marginal,
                "paths_remaining": after_count,
                "cumulative_paths_eliminated": cumulative_eliminated,
                "cumulative_reduction_pct": cumulative_pct,
                "score": round(float(best["score"]), 3),
                "metadata": {
                    key: value
                    for key, value in candidate.items()
                    if key not in {"key", "action", "effort", "effort_weight", "effort_label", "title", "description"}
                },
            }
        )
        applied_keys.add(candidate["key"])
        current_count = after_count
        last_remaining = list(trial.get("remaining_paths") or [])
        if current_count == 0:
            break

    paths_after = current_count
    total_eliminated = baseline_count - paths_after
    reduction_pct = round(total_eliminated / baseline_count * 100.0, 1) if baseline_count else 0.0
    if not steps:
        message = "Chưa tìm thấy hành động ưu tiên nào triệt tiêu thêm đường tấn công."
    elif paths_after == 0:
        message = f"Lộ trình tối ưu gồm {len(steps)} bước, triệt tiêu toàn bộ {baseline_count} đường tấn công (giảm 100%)."
    else:
        message = (
            f"Lộ trình tối ưu gồm {len(steps)} bước, triệt tiêu {total_eliminated}/{baseline_count} đường tấn công, "
            f"còn {paths_after} đường sống sót."
        )
    return {
        "topology_status": topology_status,
        "topology_insufficient_reasons": insufficient_reasons,
        "paths_before": baseline_count,
        "paths_after": paths_after,
        "total_paths_eliminated": total_eliminated,
        "exposure_reduction_pct": reduction_pct,
        "steps": steps,
        "remaining_paths": last_remaining,
        "message": message,
        "max_steps": max_steps,
    }
