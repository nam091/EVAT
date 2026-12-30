from __future__ import annotations

from collections import defaultdict
from typing import Any, Iterable

from app.engines.clustering import is_crown_jewel, short_name
from app.engines.common import TRANSIT_KINDS, canonical_hash, severity_rank
from app.engines.verification import effective_severity, finding_exploit_cost, is_finding_excluded

EXTERNAL_BOUNDARIES = frozenset({"external", "internet", "wan", "untrust", "untrusted", "outside"})
PIVOT_EXPLOIT_FLAGS = frozenset(
    {
        "rce",
        "auth_bypass",
        "priv_esc",
        "critical_cve",
        "dcsync",
        "cleartext_secret",
        "privileged",
        "host_network",
        "exposed_admin_port",
    }
)
MAX_COST = 48


def _edge_weight(edge: dict[str, Any]) -> int:
    weight = 1
    if str(edge.get("provenance", "")).upper() == "INFERRED":
        weight += 2
    if edge.get("is_boundary_crossing"):
        weight += 1
        if not edge.get("has_tls"):
            weight += 1
    return weight


def simulate_attack_paths(
    *,
    nodes: list[dict[str, Any]],
    edges: list[dict[str, Any]],
    findings: list[dict[str, Any]],
    verifications: list[dict[str, Any]],
    crown_jewel_roles: Iterable[str] | None = None,
    max_paths: int = 25,
    max_depth: int = 12,
    max_expansions: int = 60000,
) -> dict[str, Any]:
    """Weighted DFS/Dijkstra-style enumeration of live attack paths to Crown Jewels.

    Deterministic: same graph + verification overlay always produces identical paths, costs and choke points.
    """
    crown_roles = list(crown_jewel_roles or ["Database"])
    node_by_key = {str(n["node_key"]): n for n in nodes}
    verif_by_ref = {str(v.get("finding_ref_id")): v for v in verifications}

    exploit_by_node: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for finding in findings:
        if finding.get("is_active") is False:
            continue
        asset_key = str(finding.get("asset_key"))
        if asset_key not in node_by_key:
            continue
        verification = verif_by_ref.get(str(finding.get("finding_ref_id")))
        if is_finding_excluded(verification):
            continue
        residual = effective_severity(str(finding.get("severity")), verification)
        if severity_rank(residual) < severity_rank("MEDIUM"):
            continue
        cost = finding_exploit_cost(str(finding.get("severity")), verification)
        if cost <= 0:
            continue
        exploit_by_node[asset_key].append(
            {
                "finding_ref_id": finding.get("finding_ref_id"),
                "title": finding.get("title"),
                "vuln_id": finding.get("vuln_id"),
                "cve": finding.get("cve"),
                "source_domain": finding.get("source_domain"),
                "asset_key": asset_key,
                "asset_name": finding.get("asset_name"),
                "severity": str(finding.get("severity")).upper(),
                "residual_severity": residual,
                "cost": cost,
            }
        )
    best_exploit: dict[str, dict[str, Any]] = {}
    for key, items in exploit_by_node.items():
        items.sort(key=lambda item: (item["cost"], str(item["finding_ref_id"])))
        best_exploit[key] = items[0]

    finding_flags_by_node: dict[str, set[str]] = defaultdict(set)
    for finding in findings:
        if finding.get("is_active") is False:
            continue
        asset_key = str(finding.get("asset_key"))
        if asset_key not in node_by_key:
            continue
        verification = verif_by_ref.get(str(finding.get("finding_ref_id")))
        if is_finding_excluded(verification):
            continue
        for flag, enabled in (finding.get("structured_flags") or {}).items():
            if enabled is True:
                finding_flags_by_node[asset_key].add(str(flag))
    node_pivot_flags: dict[str, set[str]] = {}
    for key, node in node_by_key.items():
        attrs = node.get("attributes") or {}
        flags = {flag for flag in PIVOT_EXPLOIT_FLAGS if attrs.get(flag) is True}
        flags |= finding_flags_by_node.get(key, set())
        node_pivot_flags[key] = flags

    entries: list[str] = []
    crown_keys: set[str] = set()
    for key, node in node_by_key.items():
        attrs = node.get("attributes") or {}
        if (
            str(node.get("kind", "")).upper() == "EXTERNAL_ENTITY"
            or attrs.get("is_external") is True
            or str(node.get("trust_boundary", "")).strip().lower() in EXTERNAL_BOUNDARIES
        ):
            entries.append(key)
        if is_crown_jewel(node, crown_roles):
            crown_keys.add(key)
    entries.sort()
    crown_keys -= set(entries)

    adjacency: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for edge in edges:
        if str(edge.get("status", "ACTIVE")).upper() == "DISMISSED":
            continue
        src, dst = str(edge.get("source_key")), str(edge.get("target_key"))
        if src == dst or src not in node_by_key or dst not in node_by_key:
            continue
        weight = _edge_weight(edge)
        edge_attrs = edge.get("attributes") or {}
        step = {
            "edge_id": edge.get("id"),
            "edge_key": str(edge.get("edge_key") or edge.get("key") or edge.get("id")),
            "kind": str(edge.get("kind") or "FLOW"),
            "label": str(edge.get("label") or edge.get("kind") or "FLOW"),
            "protocol": edge.get("protocol"),
            "port": edge.get("port"),
            "provenance": str(edge.get("provenance") or "OBSERVED").upper(),
            "weight": weight,
            "boundary": bool(edge.get("is_boundary_crossing")),
            "flow_pair": edge_attrs.get("flow_pair"),
            "direction": edge_attrs.get("direction"),
        }
        adjacency[src].append({**step, "from_key": src, "to_key": dst})
        kind_upper = str(edge.get("kind", "")).upper()
        if kind_upper == "BRIDGE":
            adjacency[dst].append({**step, "from_key": dst, "to_key": src})
        elif kind_upper == "HAS_SESSION":
            # A compromised computer can harvest credentials of users logged into it.
            adjacency[dst].append({**step, "from_key": dst, "to_key": src, "weight": weight + 1, "kind": "CREDENTIAL_HARVEST"})
        elif kind_upper == "ADMIN_TO":
            # A compromised computer can reuse local-admin credentials to reach the admin principal's other targets.
            adjacency[dst].append({**step, "from_key": dst, "to_key": src, "weight": weight + 1, "kind": "CREDENTIAL_REUSE"})
    collapsed_adjacency: dict[str, list[dict[str, Any]]] = {}
    for key, steps in adjacency.items():
        grouped: dict[tuple[str, str], list[dict[str, Any]]] = defaultdict(list)
        for step in steps:
            grouped[(step["to_key"], str(step.get("flow_pair") or ""))].append(step)
        collapsed: list[dict[str, Any]] = []
        for _group_key, items in grouped.items():
            items.sort(key=lambda s: (int(s["weight"]), s["edge_key"], s["kind"]))
            primary = dict(items[0])
            reasons: list[dict[str, Any]] = []
            for item in items:
                reason = {
                    "edge_id": item.get("edge_id"),
                    "edge_key": item.get("edge_key"),
                    "kind": item.get("kind"),
                    "label": item.get("label"),
                    "protocol": item.get("protocol"),
                    "port": item.get("port"),
                    "provenance": item.get("provenance"),
                    "weight": int(item.get("weight") or 0),
                    "boundary": bool(item.get("boundary")),
                    "direction": item.get("direction"),
                }
                if reason not in reasons:
                    reasons.append(reason)
            primary["edge_reasons"] = reasons
            primary["edge_keys"] = sorted({str(item.get("edge_key")) for item in items})
            collapsed.append(primary)
        collapsed.sort(key=lambda s: (int(s["weight"]), s["to_key"], s["edge_key"]))
        collapsed_adjacency[key] = collapsed
    adjacency = defaultdict(list, collapsed_adjacency)

    def is_transit(key: str) -> bool:
        return str(node_by_key[key].get("kind", "")).upper() in TRANSIT_KINDS

    def node_exploitable(key: str) -> bool:
        """Exploitable Pivot: only non-transit, non-crown nodes with HIGH/CRITICAL residual or exploit flags can pivot."""
        if key in crown_keys or is_transit(key):
            return False
        items = exploit_by_node.get(key, [])
        flags = node_pivot_flags.get(key, set())
        if not items and not flags:
            return False
        if any(severity_rank(item.get("residual_severity")) >= severity_rank("HIGH") for item in items):
            return True
        return bool(flags & PIVOT_EXPLOIT_FLAGS)

    def passable(key: str) -> bool:
        if key in crown_keys:
            return True
        if is_transit(key):
            return True
        return node_exploitable(key)

    def exploitable_count(key: str) -> int:
        if key in crown_keys or is_transit(key):
            return 0
        items = exploit_by_node.get(key, [])
        if items:
            return len(items)
        return 1 if (node_pivot_flags.get(key, set()) & PIVOT_EXPLOIT_FLAGS) else 0

    # A structural exploit flag without an explicit finding still represents an exploitable configuration pivot.
    for key, flags in node_pivot_flags.items():
        if key in crown_keys or is_transit(key):
            continue
        if key not in best_exploit and flags & PIVOT_EXPLOIT_FLAGS:
            best_exploit[key] = {
                "finding_ref_id": None,
                "title": "Cấu hình có cờ khai thác",
                "vuln_id": "PIVOT_FLAG",
                "cve": None,
                "source_domain": None,
                "asset_key": key,
                "asset_name": str(node_by_key[key].get("name") or key),
                "severity": "MEDIUM",
                "residual_severity": "MEDIUM",
                "cost": 4,
                "exploitable_count": 1,
            }

    def node_entry_cost(key: str) -> int:
        if key in crown_keys or is_transit(key):
            return 0
        return int(best_exploit[key]["cost"]) if key in best_exploit else 0

    raw_paths: list[dict[str, Any]] = []
    expansions = 0
    for entry in entries:
        stack: list[tuple[str, list[str], list[dict[str, Any]], int, set[str], str | None]] = [(entry, [entry], [], 0, {entry}, None)]
        while stack and expansions < max_expansions:
            current, path_nodes, path_steps, cost, visited, required_pair = stack.pop()
            if len(path_nodes) >= max_depth:
                continue
            current_kind = str(node_by_key[current].get("kind", "")).upper()
            candidates = adjacency.get(current, [])
            if current_kind == "FIREWALL" and required_pair:
                candidates = [s for s in candidates if s.get("flow_pair") == required_pair]
            for step in candidates:
                nxt = step["to_key"]
                if nxt in visited:
                    continue
                expansions += 1
                if expansions >= max_expansions:
                    break
                new_cost = cost + int(step["weight"])
                if nxt in crown_keys:
                    total_cost = new_cost
                    if total_cost > MAX_COST:
                        continue
                    nodes_seq = path_nodes + [nxt]
                    steps_seq = path_steps + [step]
                    path_hash = canonical_hash(
                        {"entry": entry, "nodes": nodes_seq, "crown": nxt}, 24
                    )
                    layers = sorted({str(node_by_key[k].get("layer", "")) for k in nodes_seq if node_by_key[k].get("layer")})
                    exploited = [
                        best_exploit[k]
                        for k in nodes_seq
                        if k in best_exploit and k not in crown_keys and not is_transit(k)
                    ]
                    counts = {k: exploitable_count(k) for k in nodes_seq}
                    steps_with_counts = [
                        {
                            **s,
                            "from_exploitable_count": counts.get(s.get("from_key"), 0),
                            "to_exploitable_count": counts.get(s.get("to_key"), 0),
                            "exploitable_count": counts.get(s.get("to_key"), 0),
                        }
                        for s in steps_seq
                    ]
                    node_details = [
                        {
                            "node_key": k,
                            "label": short_name(str(node_by_key[k].get("name") or k), 26),
                            "exploitable": node_exploitable(k),
                            "exploitable_count": counts.get(k, 0),
                        }
                        for k in nodes_seq
                    ]
                    raw_paths.append(
                        {
                            "hash": path_hash,
                            "canonical_path_hash": path_hash,
                            "node_keys": nodes_seq,
                            "steps": steps_with_counts,
                            "cost": total_cost,
                            "entry_key": entry,
                            "crown_jewel_key": nxt,
                            "layers": layers,
                            "crosses_domains": len(layers) > 1,
                            "findings": exploited,
                            "exploitable_counts": counts,
                            "node_exploitable_counts": counts,
                            "node_details": node_details,
                            "edge_reasons": [reason for s in steps_with_counts for reason in s.get("edge_reasons", [])],
                        }
                    )
                    continue
                if not passable(nxt):
                    continue
                next_cost = new_cost + node_entry_cost(nxt)
                if next_cost > MAX_COST:
                    continue
                next_required = None
                if str(node_by_key[nxt].get("kind", "")).upper() == "FIREWALL" and step.get("flow_pair") and step.get("direction") == "to_firewall":
                    next_required = str(step["flow_pair"])
                stack.append((nxt, path_nodes + [nxt], path_steps + [step], next_cost, visited | {nxt}, next_required))

    dedup: dict[tuple, dict[str, Any]] = {}
    for path in sorted(raw_paths, key=lambda p: (p["cost"], p["hash"])):
        key = (path["entry_key"], tuple(path["node_keys"]), path["crown_jewel_key"])
        if key not in dedup or path["cost"] < dedup[key]["cost"]:
            dedup[key] = path
    paths = list(dedup.values())[:max_paths]
    paths.sort(key=lambda p: (p["cost"], p["hash"]))

    for path in paths:
        parts: list[str] = []
        counts = path.get("exploitable_counts") or {}
        for key in path["node_keys"]:
            label = short_name(str(node_by_key[key].get("name") or key), 26)
            exploit = best_exploit.get(key)
            if exploit and key not in crown_keys and not is_transit(key):
                ref = exploit.get("cve") or exploit.get("vuln_id") or "EXPLOIT"
                count = int(counts.get(key) or 1)
                suffix = f" +{count - 1}" if count >= 2 else ""
                parts.append(f"{label} [{ref}{suffix}]")
            else:
                parts.append(label)
        path["narrative"] = " → ".join(parts)
        path["node_labels"] = [short_name(str(node_by_key[k].get("name") or k), 26) for k in path["node_keys"]]
        path["crown_jewel_label"] = short_name(str(node_by_key[path["crown_jewel_key"]].get("name") or path["crown_jewel_key"]), 28)

    total = len(paths)
    node_counts: dict[str, int] = defaultdict(int)
    edge_counts: dict[str, int] = defaultdict(int)
    edge_meta: dict[str, dict[str, Any]] = {}
    for path in paths:
        for key in path["node_keys"][1:-1]:
            node_counts[key] += 1
        for step in path["steps"]:
            edge_counts[step["edge_key"]] += 1
            edge_meta.setdefault(
                step["edge_key"],
                {"label": step["label"], "source_key": step["from_key"], "target_key": step["to_key"], "kind": step["kind"]},
            )

    choke_points: list[dict[str, Any]] = []
    for key, count in node_counts.items():
        node = node_by_key[key]
        choke_points.append(
            {
                "type": "NODE",
                "key": key,
                "label": short_name(str(node.get("name") or key), 28),
                "kind": str(node.get("kind", "")),
                "layer": str(node.get("layer", "")),
                "paths_through": count,
                "exposure_reduction_pct": round(count * 100.0 / total, 1) if total else 0.0,
                "is_crown_jewel": key in crown_keys,
            }
        )
    for key, count in edge_counts.items():
        meta = edge_meta[key]
        choke_points.append(
            {
                "type": "EDGE",
                "key": key,
                "label": meta["label"],
                "kind": meta["kind"],
                "source_key": meta["source_key"],
                "target_key": meta["target_key"],
                "paths_through": count,
                "exposure_reduction_pct": round(count * 100.0 / total, 1) if total else 0.0,
                "is_crown_jewel": False,
            }
        )
    choke_points.sort(key=lambda item: (-item["paths_through"], item["type"], item["key"]))

    crown_jewels = [
        {"key": key, "label": short_name(str(node_by_key[key].get("name") or key), 28), "layer": str(node_by_key[key].get("layer", ""))}
        for key in sorted(crown_keys)
    ]
    active_flow_edges = []
    for edge in edges:
        if str(edge.get("status", "ACTIVE")).upper() == "DISMISSED":
            continue
        if str(edge.get("kind", "FLOW")).upper() == "CONTAINS":
            continue
        src, dst = str(edge.get("source_key")), str(edge.get("target_key"))
        if src in node_by_key and dst in node_by_key and src != dst:
            active_flow_edges.append(edge)
    insufficient_reasons: list[str] = []
    if not entries:
        insufficient_reasons.append("NO_EXTERNAL_ENTRY")
    if not crown_keys:
        insufficient_reasons.append("NO_CROWN_JEWEL")
    if not active_flow_edges:
        insufficient_reasons.append("NO_FLOW_EDGES")
    topology_status = "INSUFFICIENT_TOPOLOGY" if insufficient_reasons else "OK"
    exploitable_nodes = sorted(
        key for key in node_by_key if node_exploitable(key) and key not in entries
    )
    return {
        "paths": paths,
        "choke_points": choke_points[:20],
        "summary": {
            "total_paths": total,
            "crown_jewels": crown_jewels,
            "entry_points": [{"key": key, "label": short_name(str(node_by_key[key].get("name") or key), 28)} for key in entries],
            "max_cost": max((p["cost"] for p in paths), default=0),
            "crosses_domains": any(p["crosses_domains"] for p in paths),
            "topology_status": topology_status,
            "topology_insufficient_reasons": insufficient_reasons,
            "exploitable_nodes": [
                {
                    "key": key,
                    "label": short_name(str(node_by_key[key].get("name") or key), 28),
                    "exploitable_count": exploitable_count(key),
                }
                for key in exploitable_nodes
            ],
        },
    }


def cluster_level_paths(
    paths: list[dict[str, Any]],
    node_to_cluster: dict[str, str],
    cluster_by_id: dict[str, dict[str, Any]],
    *,
    skip_node_keys: set[str] | None = None,
) -> list[dict[str, Any]]:
    """Map raw node paths to cluster ids and cluster display labels for the canvas."""
    skip = skip_node_keys or set()
    result = []
    for path in paths:
        cluster_keys = [node_to_cluster.get(k, k) for k in path["node_keys"] if k not in skip]
        collapsed: list[str] = []
        for key in cluster_keys:
            if not collapsed or collapsed[-1] != key:
                collapsed.append(key)
        labels = [str(cluster_by_id.get(k, {}).get("label") or k) for k in collapsed]
        # Attach the best exploit reference (+N when a node has multiple exploitable findings) to each cluster label.
        annotations: dict[str, dict[str, Any]] = {}
        counts_by_node = path.get("exploitable_counts") or {}
        exploit_by_asset: dict[str, dict[str, Any]] = {}
        for finding in path.get("findings", []):
            asset_key = str(finding.get("asset_key") or "")
            if asset_key:
                current = exploit_by_asset.get(asset_key)
                if current is None or int(finding.get("cost") or 99) < int(current.get("cost") or 99):
                    exploit_by_asset[asset_key] = finding
        for raw_key in path["node_keys"]:
            if raw_key in skip:
                continue
            cid = node_to_cluster.get(raw_key, raw_key)
            finding = exploit_by_asset.get(raw_key)
            if not finding:
                continue
            entry = annotations.setdefault(cid, {"best": None, "count": 0})
            if entry["best"] is None or int(finding.get("cost") or 99) < int(entry["best"].get("cost") or 99):
                entry["best"] = finding
            entry["count"] += int(counts_by_node.get(raw_key) or 1)
        display_parts: list[str] = []
        for cid, label in zip(collapsed, labels):
            ann = annotations.get(cid)
            if ann and ann["best"]:
                ref = ann["best"].get("cve") or ann["best"].get("vuln_id") or "EXPLOIT"
                suffix = f" +{ann['count'] - 1}" if ann["count"] >= 2 else ""
                display_parts.append(f"{label} [{ref}{suffix}]")
            else:
                display_parts.append(label)
        result.append(
            {
                **path,
                "cluster_keys": collapsed,
                "cluster_labels": labels,
                "display_narrative": " → ".join(display_parts),
            }
        )
    return result


def cluster_choke_points(
    sim: dict[str, Any],
    node_to_cluster: dict[str, str],
    cluster_by_id: dict[str, dict[str, Any]],
    *,
    skip_node_keys: set[str] | None = None,
) -> list[dict[str, Any]]:
    skip = skip_node_keys or set()
    paths = sim.get("paths", [])
    total = len(paths)
    counts: dict[str, int] = defaultdict(int)
    for path in paths:
        seen: set[str] = set()
        for raw_key in path["node_keys"][1:-1]:
            if raw_key in skip:
                continue
            cid = node_to_cluster.get(raw_key)
            if cid and cid not in seen:
                seen.add(cid)
                counts[cid] += 1
    items = []
    for cid, count in counts.items():
        cluster = cluster_by_id.get(cid, {})
        items.append(
            {
                "type": "CLUSTER",
                "key": cid,
                "label": str(cluster.get("label") or cid),
                "kind": str(cluster.get("kind") or ""),
                "layer": str(cluster.get("layer") or ""),
                "paths_through": count,
                "exposure_reduction_pct": round(count * 100.0 / total, 1) if total else 0.0,
            }
        )
    items.sort(key=lambda item: (-item["paths_through"], item["key"]))
    return items[:10]


def feedback_after_change(
    before: dict[str, Any] | None,
    after: dict[str, Any] | None,
    *,
    lateral_movement_warning: bool = False,
) -> dict[str, Any]:
    before_paths = (before or {}).get("paths", [])
    after_paths = (after or {}).get("paths", [])
    before_hashes = {p["hash"] for p in before_paths}
    after_hashes = {p["hash"] for p in after_paths}
    eliminated = sorted(before_hashes - after_hashes)
    remaining = sorted(after_hashes)
    new = sorted(after_hashes - before_hashes)
    bypass_detected = len(remaining) > 0
    bypass_warning = bool(lateral_movement_warning and bypass_detected)
    if bypass_warning:
        message = f"Đã triệt tiêu {len(eliminated)} đường tấn công nhưng còn {len(remaining)} đường sống sót — cảnh báo di chuyển ngang có thể tạo đường vòng."
    elif eliminated:
        message = f"Đã triệt tiêu {len(eliminated)} đường tấn công, còn {len(remaining)} đường tấn công sống sót."
    elif bypass_detected:
        message = f"Chưa triệt tiêu đường tấn công nào, còn {len(remaining)} đường tấn công sống sót tới Crown Jewel."
    else:
        message = "Không còn đường tấn công sống sót tới Crown Jewel."
    return {
        "paths_before": len(before_paths),
        "paths_after": len(after_paths),
        "eliminated_count": len(eliminated),
        "eliminated_path_hashes": eliminated,
        "remaining_path_hashes": remaining,
        "new_path_hashes": new,
        "bypass_detected": bypass_detected,
        "bypass_warning": bypass_warning,
        "lateral_movement_warning": lateral_movement_warning,
        "message": message,
    }
