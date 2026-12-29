from __future__ import annotations

import hashlib
from collections import Counter, deque
from typing import Any, Iterable, Mapping

NETWORK_CONTROLS = (
    "BLOCK_ANY_ANY_RULES",
    "RESTRICT_WAN_MGMT_PORTS",
    "ENFORCE_INTER_VLAN_SEGMENTATION",
    "ISOLATE_MGMT_OOB_VLAN",
    "DISABLE_LEGACY_MGMT_PROTO",
    "ENFORCE_VPN_IKEV2_MFA",
    "NETFLOW_SIEM",
)

NETWORK_VENDORS = ("CISCO", "FORTINET", "PALOALTO", "JUNIPER", "GENERIC")
NETWORK_NODE_TYPES = (
    "WAN_INTERNET",
    "FIREWALL",
    "ROUTER",
    "CORE_SWITCH",
    "ACCESS_SWITCH",
    "VPN_GATEWAY",
    "VLAN_SEGMENT",
    "SUBNET",
    "MGMT_ZONE",
    "SERVER_ZONE",
    "USER_ZONE",
    "DMZ_ZONE",
)
NETWORK_ZONE_TIERS = ("WAN", "DMZ", "USER_LAN", "SERVER_LAN", "MGMT_OOB", "BRANCH_WAN")
NETWORK_EDGE_TYPES = (
    "EXPOSES_WAN",
    "ROUTES_TO",
    "PERMITS_TRAFFIC",
    "INTER_VLAN",
    "VPN_TUNNEL",
    "TRUNK_LINK",
    "MGMT_ACCESS",
)

_ALL_NODE_TYPES = frozenset(NETWORK_NODE_TYPES)
_NETWORK_DEVICES = frozenset({"FIREWALL", "ROUTER", "CORE_SWITCH", "ACCESS_SWITCH", "VPN_GATEWAY"})
_VLAN_ZONE_TYPES = frozenset({"VLAN_SEGMENT", "SUBNET", "USER_ZONE", "SERVER_ZONE", "DMZ_ZONE", "MGMT_ZONE"})

NET_EDGE_DIRECTION_SCHEMA: dict[str, tuple[frozenset[str] | None, frozenset[str] | None]] = {
    "EXPOSES_WAN": (
        frozenset({"WAN_INTERNET", "FIREWALL", "ROUTER", "CORE_SWITCH", "ACCESS_SWITCH", "VPN_GATEWAY"}),
        _ALL_NODE_TYPES,
    ),
    "ROUTES_TO": (_ALL_NODE_TYPES, _ALL_NODE_TYPES),
    "PERMITS_TRAFFIC": (_ALL_NODE_TYPES, _ALL_NODE_TYPES),
    "INTER_VLAN": (_ALL_NODE_TYPES, _ALL_NODE_TYPES),
    "VPN_TUNNEL": (
        frozenset({"VPN_GATEWAY", "FIREWALL", "ROUTER", "WAN_INTERNET"}),
        frozenset({"VPN_GATEWAY", "FIREWALL", "ROUTER", "VLAN_SEGMENT", "SUBNET", "USER_ZONE", "DMZ_ZONE", "SERVER_ZONE", "MGMT_ZONE"}),
    ),
    "TRUNK_LINK": (
        frozenset({"CORE_SWITCH", "ACCESS_SWITCH", "ROUTER", "FIREWALL"}),
        frozenset({"CORE_SWITCH", "ACCESS_SWITCH", "ROUTER", "FIREWALL"}),
    ),
    "MGMT_ACCESS": (_ALL_NODE_TYPES, _ALL_NODE_TYPES),
}

MGMT_PORTS = frozenset({22, 23, 3389, 5900, 161, 162, 830, 5985, 5986, 512, 513})
LEGACY_MGMT_PORTS = frozenset({21, 23, 69, 80, 161, 162, 514})
WEAK_VPN_TOKENS = ("des", "3des", "md5", "sha1", "dhgrp=1", "dhgrp=2", "dhgrp=5", "group=1", "group=2", "group=5", "rc4", "null")


def _as_str(value: Any, default: str = "") -> str:
    if value is None:
        return default
    if isinstance(value, str):
        return value.strip()
    if isinstance(value, (int, float, bool)):
        return str(value)
    return default


def _as_bool(value: Any, default: bool = False) -> bool:
    if value is None:
        return default
    if isinstance(value, bool):
        return value
    if isinstance(value, (int, float)):
        return value != 0
    if isinstance(value, str):
        return value.strip().lower() in {"true", "1", "yes", "y", "enabled", "enable", "on", "all", "permit", "accept"}
    return default


def _normalize_nodes(nodes: Iterable[Mapping[str, Any]]) -> dict[str, dict[str, Any]]:
    out: dict[str, dict[str, Any]] = {}
    for raw in nodes:
        if not isinstance(raw, Mapping):
            continue
        key = _as_str(raw.get("node_key") or raw.get("key") or raw.get("id"))
        if not key:
            continue
        vendor = _as_str(raw.get("vendor"), "GENERIC").upper()
        if vendor not in NETWORK_VENDORS:
            vendor = "GENERIC"
        node_type = _as_str(raw.get("node_type") or raw.get("type"), "ROUTER").upper()
        if node_type not in NETWORK_NODE_TYPES:
            node_type = "ROUTER"
        zone_tier = _as_str(raw.get("zone_tier") or raw.get("zone"), "USER_LAN").upper()
        if zone_tier not in NETWORK_ZONE_TIERS:
            zone_tier = "USER_LAN"
        props = raw.get("properties") if isinstance(raw.get("properties"), Mapping) else {}
        vlan_raw = raw.get("vlan_id")
        try:
            vlan_id = int(vlan_raw) if vlan_raw is not None and str(vlan_raw).strip() != "" else None
        except (TypeError, ValueError):
            vlan_id = None
        out[key] = {
            "node_key": key,
            "vendor": vendor,
            "node_type": node_type,
            "zone_tier": zone_tier,
            "name": _as_str(raw.get("name"), key) or key,
            "cidr": _as_str(raw.get("cidr")) or None,
            "vlan_id": vlan_id,
            "is_entry": bool(raw.get("is_entry")),
            "is_crown_jewel": bool(raw.get("is_crown_jewel")),
            "properties": dict(props),
            "linked_asset_id": raw.get("linked_asset_id"),
        }
    return out


def _edge_direction_valid(edge: Mapping[str, Any], nodes: Mapping[str, Mapping[str, Any]]) -> bool:
    schema = NET_EDGE_DIRECTION_SCHEMA.get(str(edge.get("edge_type") or ""))
    if schema is None:
        return False
    source = nodes.get(str(edge.get("source_key") or ""))
    target = nodes.get(str(edge.get("target_key") or ""))
    if not source or not target:
        return False
    source_allowed, target_allowed = schema
    if source_allowed is not None and source["node_type"] not in source_allowed:
        return False
    if target_allowed is not None and target["node_type"] not in target_allowed:
        return False
    return True


def _normalize_links(
    links: Iterable[Mapping[str, Any]],
    nodes: Mapping[str, Mapping[str, Any]],
) -> list[dict[str, Any]]:
    seen: set[tuple[str, str, str]] = set()
    out: list[dict[str, Any]] = []
    for raw in links:
        if not isinstance(raw, Mapping):
            continue
        source = _as_str(raw.get("source_key") or raw.get("source"))
        target = _as_str(raw.get("target_key") or raw.get("target"))
        edge_type = _as_str(raw.get("edge_type") or raw.get("type")).upper()
        if not source or not target or not edge_type or source == target:
            continue
        if source not in nodes or target not in nodes:
            continue
        if edge_type not in NETWORK_EDGE_TYPES:
            continue
        key = (source, target, edge_type)
        if key in seen:
            continue
        seen.add(key)
        props = raw.get("properties") if isinstance(raw.get("properties"), Mapping) else {}
        edge = {"source_key": source, "target_key": target, "edge_type": edge_type, "properties": dict(props)}
        if not _edge_direction_valid(edge, nodes):
            continue
        out.append(edge)
    out.sort(key=lambda item: (item["source_key"], item["target_key"], item["edge_type"]))
    return out


def _node_structural_key(node: Mapping[str, Any]) -> tuple[Any, ...]:
    props = node.get("properties") if isinstance(node.get("properties"), Mapping) else {}
    return (
        str(node.get("node_type") or ""),
        str(node.get("zone_tier") or ""),
        str(node.get("vendor") or ""),
        bool(node.get("is_entry")),
        bool(node.get("is_crown_jewel")),
        bool(props.get("_has_inline_secret")),
        bool(props.get("legacy_mgmt")),
        bool(props.get("logging")),
        bool(props.get("netflow")),
        bool(props.get("flat_inter_vlan")),
        bool(props.get("weak_vpn")),
        bool(props.get("mfa")),
        str(props.get("ike_version") or ""),
    )


def _edge_structural_key(edge: Mapping[str, Any]) -> tuple[Any, ...]:
    props = edge.get("properties") if isinstance(edge.get("properties"), Mapping) else {}
    ports = tuple(sorted(int(port) for port in props.get("ports", []) if isinstance(port, (int, float))))
    ranges = tuple(tuple(int(value) for value in item) for item in props.get("port_ranges", []) if isinstance(item, (list, tuple)) and len(item) == 2)
    protocols = tuple(sorted(str(item) for item in props.get("protocols", []) if item))
    return (
        str(edge.get("edge_type") or ""),
        ports,
        ranges,
        protocols,
        str(props.get("action") or ""),
        bool(props.get("logging")),
        bool(props.get("any_source")),
        bool(props.get("any_destination")),
        bool(props.get("any_port")),
        str(props.get("crypto_suite") or ""),
        str(props.get("ike_version") or ""),
        bool(props.get("mfa")),
        bool(props.get("weak_vpn")),
        bool(props.get("flat")),
        bool(props.get("legacy")),
    )


def _adjacency(
    links: Iterable[Mapping[str, Any]],
    nodes: Mapping[str, Mapping[str, Any]],
) -> dict[str, list[dict[str, Any]]]:
    adjacency: dict[str, list[dict[str, Any]]] = {}
    for edge in links:
        adjacency.setdefault(edge["source_key"], []).append(dict(edge))
    for source in adjacency:
        adjacency[source].sort(
            key=lambda item: (
                _node_structural_key(nodes.get(item["target_key"], {})),
                _edge_structural_key(item),
                item["target_key"],
            )
        )
    return adjacency


def _auto_entry_points(nodes: Mapping[str, Mapping[str, Any]]) -> list[str]:
    entries = [
        key
        for key, node in nodes.items()
        if node["node_type"] == "WAN_INTERNET" or bool(node["is_entry"])
    ]
    return sorted(entries, key=lambda key: (_node_structural_key(nodes[key]), key))


def _resolve_entries(
    nodes: Mapping[str, Mapping[str, Any]],
    entry_keys: Iterable[str] | None,
) -> tuple[list[str], list[str]]:
    if entry_keys is None:
        return _auto_entry_points(nodes), []
    requested = [str(item).strip() for item in entry_keys if str(item).strip()]
    if not requested:
        return _auto_entry_points(nodes), []
    unknown = sorted({key for key in requested if key not in nodes})
    if unknown:
        raise ValueError(f"Unknown network entry key(s): {', '.join(unknown)}")
    entries = sorted(set(requested), key=lambda key: (_node_structural_key(nodes[key]), key))
    return entries, []


def _shortest_paths(
    nodes: Mapping[str, Mapping[str, Any]],
    links: list[dict[str, Any]],
    entries: list[str],
    *,
    max_paths: int = 1000,
) -> list[dict[str, Any]]:
    targets = sorted(
        (key for key, node in nodes.items() if node["is_crown_jewel"]),
        key=lambda key: (_node_structural_key(nodes[key]), key),
    )
    if not targets:
        return []
    target_set = set(targets)
    adjacency = _adjacency(links, nodes)
    paths: list[dict[str, Any]] = []
    for entry in entries:
        if entry in target_set:
            continue
        queue = deque([entry])
        parent: dict[str, tuple[str, dict[str, Any]]] = {}
        seen = {entry}
        found_targets: list[str] = []
        while queue and len(found_targets) < len(targets):
            current = queue.popleft()
            if nodes.get(current, {}).get("is_crown_jewel"):
                continue
            for edge in adjacency.get(current, []):
                nxt = edge["target_key"]
                if nxt in seen:
                    continue
                seen.add(nxt)
                parent[nxt] = (current, edge)
                if nxt in target_set:
                    found_targets.append(nxt)
                    continue
                queue.append(nxt)
        for target in sorted(found_targets, key=lambda key: (_node_structural_key(nodes[key]), key)):
            steps_rev: list[dict[str, Any]] = []
            node = target
            while node != entry:
                prev, edge = parent[node]
                steps_rev.append(
                    {
                        "source_key": prev,
                        "target_key": node,
                        "edge_type": edge["edge_type"],
                        "properties": edge["properties"],
                    }
                )
                node = prev
            steps_rev.reverse()
            steps: list[dict[str, Any]] = []
            path_nodes = [entry]
            for index, step in enumerate(steps_rev, start=1):
                steps.append(
                    {
                        "index": index,
                        "source_key": step["source_key"],
                        "target_key": step["target_key"],
                        "edge_type": step["edge_type"],
                        "status": "EXPLOITED",
                        "blocked_by": [],
                        "detected_by": [],
                    }
                )
                path_nodes.append(step["target_key"])
            paths.append(
                {
                    "id": f"net-path-{len(paths) + 1}",
                    "entry_key": entry,
                    "entry_name": nodes[entry]["name"],
                    "target_key": target,
                    "target_name": nodes[target]["name"],
                    "length": len(steps),
                    "nodes": path_nodes,
                    "steps": steps,
                    "status": "EXPLOITED",
                    "blocked": False,
                    "blocked_at_step": None,
                    "blocked_by": [],
                    "detection_status": "NONE",
                    "detected_by": [],
                    "alerted": False,
                }
            )
            if len(paths) >= max_paths:
                return paths
    return paths


def _choke_points(
    nodes: Mapping[str, Mapping[str, Any]],
    paths: list[dict[str, Any]],
    *,
    limit: int = 10,
) -> list[dict[str, Any]]:
    node_counts: Counter[str] = Counter()
    node_paths: dict[str, list[str]] = {}
    edge_counts: Counter[tuple[str, str, str]] = Counter()
    edge_paths: dict[tuple[str, str, str], list[str]] = {}
    for path in paths:
        entry = path["entry_key"]
        target = path["target_key"]
        for node in path["nodes"]:
            if node in (entry, target):
                continue
            node_counts[node] += 1
            node_paths.setdefault(node, []).append(path["id"])
        for step in path["steps"]:
            key = (step["source_key"], step["target_key"], step["edge_type"])
            edge_counts[key] += 1
            edge_paths.setdefault(key, []).append(path["id"])
    items: list[dict[str, Any]] = []
    for node_key, count in node_counts.items():
        node = nodes[node_key]
        items.append(
            {
                "kind": "NODE",
                "node_key": node_key,
                "name": node["name"],
                "node_type": node["node_type"],
                "zone_tier": node["zone_tier"],
                "vendor": node["vendor"],
                "is_crown_jewel": node["is_crown_jewel"],
                "is_entry": node["is_entry"],
                "path_count": count,
                "path_ids": sorted(node_paths[node_key]),
            }
        )
    for (source, target, edge_type), count in edge_counts.items():
        items.append(
            {
                "kind": "EDGE",
                "source_key": source,
                "target_key": target,
                "edge_type": edge_type,
                "source_name": nodes[source]["name"],
                "target_name": nodes[target]["name"],
                "path_count": count,
                "path_ids": sorted(edge_paths[(source, target, edge_type)]),
            }
        )
    items.sort(
        key=lambda item: (
            -item["path_count"],
            item["kind"],
            _node_structural_key(nodes.get(item.get("node_key") or item.get("source_key"), {})),
            _node_structural_key(nodes.get(item.get("node_key") or item.get("target_key"), {})),
            str(item.get("edge_type") or ""),
        )
    )
    return items[:limit]


def _edge_rules(edge: Mapping[str, Any]) -> list[dict[str, Any]]:
    props = edge.get("properties") if isinstance(edge.get("properties"), Mapping) else {}
    if edge.get("edge_type") == "PERMITS_TRAFFIC":
        rules = props.get("rules")
        if isinstance(rules, list) and rules:
            return [dict(item) for item in rules if isinstance(item, Mapping)]
        return [dict(props)]
    if edge.get("edge_type") == "VPN_TUNNEL":
        tunnels = props.get("tunnels")
        if isinstance(tunnels, list) and tunnels:
            return [dict(item) for item in tunnels if isinstance(item, Mapping)]
        return [dict(props)]
    return [dict(props)]


def _rule_is_permit(rule: Mapping[str, Any]) -> bool:
    action = _as_str(rule.get("action"), "permit").lower()
    return action in {"permit", "allow", "accept", "accepted", "pass", ""}


def _rule_ports(rule: Mapping[str, Any]) -> tuple[set[int], list[tuple[int, int]], bool]:
    ports = {int(port) for port in rule.get("ports", []) if isinstance(port, (int, float))}
    ranges: list[tuple[int, int]] = []
    for item in rule.get("port_ranges", []) if isinstance(rule.get("port_ranges"), list) else []:
        if isinstance(item, (list, tuple)) and len(item) == 2:
            try:
                ranges.append((int(item[0]), int(item[1])))
            except (TypeError, ValueError):
                continue
    any_port = bool(rule.get("any_port"))
    if not ports and not ranges and "any_port" not in rule:
        any_port = True
    return ports, ranges, any_port


def _ports_intersect(rule: Mapping[str, Any], target_ports: Iterable[int]) -> bool:
    ports, ranges, any_port = _rule_ports(rule)
    if any_port:
        return True
    target = set(int(port) for port in target_ports)
    if ports & target:
        return True
    for start, end in ranges:
        if any(start <= port <= end for port in target):
            return True
    return False


def _is_weak_vpn_props(props: Mapping[str, Any]) -> bool:
    if _as_bool(props.get("weak_vpn")):
        return True
    ike_version = _as_str(props.get("ike_version"), "1").lower()
    if ike_version not in {"2", "ikev2", "v2"}:
        return True
    suite = _as_str(props.get("crypto_suite") or props.get("proposal") or props.get("encryption")).lower()
    return any(token in suite for token in WEAK_VPN_TOKENS)


def _vpn_requires_mfa(props: Mapping[str, Any]) -> bool:
    return _as_bool(props.get("mfa") or props.get("two_factor") or props.get("otp"))


def _node_has_legacy(node: Mapping[str, Any]) -> bool:
    props = node.get("properties") if isinstance(node.get("properties"), Mapping) else {}
    legacy = props.get("legacy_mgmt")
    if isinstance(legacy, list) and legacy:
        return True
    if isinstance(legacy, str) and legacy.strip():
        return True
    if _as_bool(props.get("legacy_mgmt")) or _as_bool(props.get("telnet_enabled")) or _as_bool(props.get("snmp_v1_v2c")) or _as_bool(props.get("http_mgmt")):
        return True
    protocols = props.get("management_protocols")
    if isinstance(protocols, list) and any(str(item).lower() in {"telnet", "http", "snmp"} for item in protocols):
        return True
    return False


def _node_has_secret(node: Mapping[str, Any]) -> bool:
    props = node.get("properties") if isinstance(node.get("properties"), Mapping) else {}
    if _as_bool(props.get("_has_inline_secret")):
        return True
    for key in ("_secret_fields", "secret_fields", "cleartext_secrets"):
        value = props.get(key)
        if isinstance(value, list) and value:
            return True
        if isinstance(value, str) and value.strip():
            return True
    return False


def _node_logging(node: Mapping[str, Any]) -> bool:
    props = node.get("properties") if isinstance(node.get("properties"), Mapping) else {}
    return _as_bool(props.get("logging")) or _as_bool(props.get("netflow"))


def _edge_logging(edge: Mapping[str, Any]) -> bool:
    props = edge.get("properties") if isinstance(edge.get("properties"), Mapping) else {}
    if _as_bool(props.get("logging")):
        return True
    return any(_as_bool(rule.get("logging")) for rule in _edge_rules(edge))


def _edge_any_any(edge: Mapping[str, Any]) -> bool:
    if edge.get("edge_type") != "PERMITS_TRAFFIC":
        return False
    for rule in _edge_rules(edge):
        if _rule_is_permit(rule) and _as_bool(rule.get("any_source")) and _as_bool(rule.get("any_destination")):
            return True
    return False


def _edge_flat_inter_vlan(edge: Mapping[str, Any], source: Mapping[str, Any], target: Mapping[str, Any]) -> bool:
    props = edge.get("properties") if isinstance(edge.get("properties"), Mapping) else {}
    if edge.get("edge_type") == "INTER_VLAN":
        if _as_bool(props.get("flat")):
            return True
        if _as_bool(source.get("properties", {}).get("flat_inter_vlan")) or _as_bool(target.get("properties", {}).get("flat_inter_vlan")):
            return True
        return False
    if edge.get("edge_type") == "PERMITS_TRAFFIC":
        if source.get("node_type") in _VLAN_ZONE_TYPES and target.get("node_type") in _VLAN_ZONE_TYPES:
            return _edge_any_any(edge)
    return False


def _edge_legacy(edge: Mapping[str, Any]) -> bool:
    props = edge.get("properties") if isinstance(edge.get("properties"), Mapping) else {}
    if _as_bool(props.get("legacy")):
        return True
    if edge.get("edge_type") in {"PERMITS_TRAFFIC", "MGMT_ACCESS"}:
        for rule in _edge_rules(edge):
            if edge.get("edge_type") == "PERMITS_TRAFFIC" and not _rule_is_permit(rule):
                continue
            ports, ranges, _ = _rule_ports(rule)
            if ports & LEGACY_MGMT_PORTS:
                return True
            if any(start <= port <= end for start, end in ranges for port in LEGACY_MGMT_PORTS):
                return True
    return False


def _finding(
    rule_id: str,
    category: str,
    severity: str,
    title: str,
    description: str,
    *,
    node: Mapping[str, Any] | None = None,
    edge: Mapping[str, Any] | None = None,
    evidence: Mapping[str, Any] | None = None,
    recommendation: str = "",
    dedupe_key: str = "",
) -> dict[str, Any]:
    node_key = node["node_key"] if node else None
    source_key = edge["source_key"] if edge else None
    target_key = edge["target_key"] if edge else None
    edge_type = edge["edge_type"] if edge else None
    digest = hashlib.sha256(
        f"{rule_id}|{node_key or ''}|{source_key or ''}|{target_key or ''}|{edge_type or ''}|{dedupe_key}".encode("utf-8")
    ).hexdigest()[:16]
    return {
        "finding_id": f"net-{digest}",
        "rule_id": rule_id,
        "category": category,
        "severity": severity,
        "title": title,
        "description": description,
        "node_key": node_key,
        "node_name": node["name"] if node else None,
        "node_type": node["node_type"] if node else None,
        "zone_tier": node["zone_tier"] if node else None,
        "vendor": node["vendor"] if node else None,
        "source_key": source_key,
        "target_key": target_key,
        "edge_type": edge_type,
        "evidence": dict(evidence or {}),
        "recommendation": recommendation,
        "source": "NETWORK_AUDIT",
    }


def _wan_reachable(nodes: Mapping[str, Mapping[str, Any]], links: list[dict[str, Any]]) -> set[str]:
    adjacency = _adjacency(links, nodes)
    reachable: set[str] = set()
    queue: deque[str] = deque()
    for key, node in nodes.items():
        if node["node_type"] == "WAN_INTERNET":
            reachable.add(key)
            queue.append(key)
    while queue:
        current = queue.popleft()
        for edge in adjacency.get(current, []):
            nxt = edge["target_key"]
            if nxt not in reachable:
                reachable.add(nxt)
                queue.append(nxt)
    return reachable


def _detect_audit_findings(
    nodes: Mapping[str, Mapping[str, Any]],
    links: list[dict[str, Any]],
) -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []
    wan_reachable = _wan_reachable(nodes, links)
    for edge in links:
        source = nodes[edge["source_key"]]
        target = nodes[edge["target_key"]]
        if edge["edge_type"] == "PERMITS_TRAFFIC":
            for rule in _edge_rules(edge):
                if not _rule_is_permit(rule):
                    continue
                rule_id = _as_str(rule.get("rule_id"), "rule")
                ports, ranges, any_port = _rule_ports(rule)
                if _as_bool(rule.get("any_source")) and _as_bool(rule.get("any_destination")):
                    findings.append(
                        _finding(
                            "NET-ANY-ANY-RULE",
                            "Permissive Firewall Rule",
                            "Critical",
                            "Any-any permit rule allows unrestricted traffic",
                            f"Rule {rule_id} permits traffic from any source to any destination.",
                            edge=edge,
                            evidence={
                                "rule_id": rule_id,
                                "ports": sorted(ports),
                                "port_ranges": [list(item) for item in ranges],
                                "any_port": any_port,
                                "protocols": list(rule.get("protocols", [])),
                            },
                            recommendation="Replace any-any rules with explicit source, destination and service allowlists.",
                            dedupe_key=rule_id,
                        )
                    )
                if (edge["source_key"] in wan_reachable or source["node_type"] == "WAN_INTERNET") and _ports_intersect(rule, MGMT_PORTS):
                    findings.append(
                        _finding(
                            "NET-EXPOSED-MGMT-PORT",
                            "Exposed Management Port",
                            "High",
                            "WAN-reachable rule permits management ports",
                            f"Rule {rule_id} permits management traffic from a WAN-reachable segment.",
                            edge=edge,
                            evidence={
                                "rule_id": rule_id,
                                "ports": sorted(ports),
                                "port_ranges": [list(item) for item in ranges],
                                "any_port": any_port,
                                "mgmt_ports": sorted(MGMT_PORTS),
                            },
                            recommendation="Restrict management ports to an isolated out-of-band management zone.",
                            dedupe_key=rule_id,
                        )
                    )
                if not _as_bool(rule.get("logging")):
                    findings.append(
                        _finding(
                            "NET-NO-RULE-LOGGING",
                            "Missing Rule Logging",
                            "Medium",
                            "Permit rule has no logging enabled",
                            f"Rule {rule_id} permits traffic without session logging.",
                            edge=edge,
                            evidence={"rule_id": rule_id, "ports": sorted(ports), "protocols": list(rule.get("protocols", []))},
                            recommendation="Enable session logging and forward network telemetry to the SIEM.",
                            dedupe_key=rule_id,
                        )
                    )
        if _edge_flat_inter_vlan(edge, source, target):
            findings.append(
                _finding(
                    "NET-FLAT-INTER-VLAN",
                    "Flat Inter-VLAN Routing",
                    "High",
                    "Inter-VLAN traffic is permitted without segmentation",
                    f"Link {edge['source_key']} -> {edge['target_key']} allows flat inter-VLAN traffic.",
                    edge=edge,
                    evidence={"edge_type": edge["edge_type"], "flat": True, "source_type": source["node_type"], "target_type": target["node_type"]},
                    recommendation="Enforce inter-VLAN segmentation with deny-by-default ACLs between VLANs.",
                    dedupe_key=edge["edge_type"],
                )
            )
        if _edge_legacy(edge):
            findings.append(
                _finding(
                    "NET-LEGACY-MGMT-PROTO",
                    "Legacy Management Protocol",
                    "High",
                    "Legacy management protocol is permitted",
                    f"Link {edge['source_key']} -> {edge['target_key']} permits a legacy management protocol.",
                    edge=edge,
                    evidence={"edge_type": edge["edge_type"], "legacy_ports": sorted(LEGACY_MGMT_PORTS)},
                    recommendation="Disable Telnet, HTTP, TFTP, FTP and SNMPv1/v2c; use SSH/HTTPS/SNMPv3 only.",
                    dedupe_key=edge["edge_type"],
                )
            )
        if edge["edge_type"] == "VPN_TUNNEL":
            for tunnel in _edge_rules(edge):
                if _is_weak_vpn_props(tunnel):
                    findings.append(
                        _finding(
                            "NET-WEAK-VPN-CRYPTO",
                            "Weak VPN Cryptography",
                            "High",
                            "VPN tunnel uses weak cryptography",
                            f"VPN tunnel {edge['source_key']} -> {edge['target_key']} uses weak IKE/IPsec parameters.",
                            edge=edge,
                            evidence={
                                "rule_id": _as_str(tunnel.get("rule_id"), "vpn"),
                                "ike_version": _as_str(tunnel.get("ike_version"), "1"),
                                "crypto_suite": _as_str(tunnel.get("crypto_suite"), "default"),
                                "mfa": _vpn_requires_mfa(tunnel),
                            },
                            recommendation="Require IKEv2, AES-256, SHA-256+, DH group 14+ and MFA for VPN access.",
                            dedupe_key=_as_str(tunnel.get("rule_id"), "vpn"),
                        )
                    )
        if edge["edge_type"] == "MGMT_ACCESS" and source["zone_tier"] != "MGMT_OOB":
            findings.append(
                _finding(
                    "NET-NO-OOB-MGMT",
                    "No Out-of-Band Management",
                    "Medium",
                    "Management access originates outside an OOB zone",
                    f"Management access {edge['source_key']} -> {edge['target_key']} is not isolated in an OOB management zone.",
                    edge=edge,
                    evidence={"source_zone_tier": source["zone_tier"], "target_zone_tier": target["zone_tier"]},
                    recommendation="Isolate management access in a dedicated MGMT_OOB VLAN/zone with jump hosts.",
                    dedupe_key=edge["edge_type"],
                )
            )
    for node in nodes.values():
        if _node_has_legacy(node):
            findings.append(
                _finding(
                    "NET-LEGACY-MGMT-PROTO",
                    "Legacy Management Protocol",
                    "High",
                    "Device exposes legacy management protocols",
                    f"Device {node['name']} has legacy management protocols enabled.",
                    node=node,
                    evidence={"legacy_mgmt": node.get("properties", {}).get("legacy_mgmt", []), "management_protocols": node.get("properties", {}).get("management_protocols", [])},
                    recommendation="Disable Telnet, HTTP, TFTP, FTP and SNMPv1/v2c; use SSH/HTTPS/SNMPv3 only.",
                    dedupe_key="node",
                )
            )
        if _node_has_secret(node):
            findings.append(
                _finding(
                    "NET-CLEARTEXT-SECRET",
                    "Cleartext Secret",
                    "Critical",
                    "Device configuration contains cleartext secrets",
                    f"Device {node['name']} configuration contains secrets that must be rotated and encrypted.",
                    node=node,
                    evidence={"secret_fields": node.get("properties", {}).get("_secret_fields", [])},
                    recommendation="Rotate exposed secrets, remove cleartext credentials and use encrypted secret stores.",
                    dedupe_key="node",
                )
            )
        if _as_bool(node.get("properties", {}).get("flat_inter_vlan")):
            findings.append(
                _finding(
                    "NET-FLAT-INTER-VLAN",
                    "Flat Inter-VLAN Routing",
                    "High",
                    "Device allows flat inter-VLAN routing",
                    f"Device {node['name']} permits flat inter-VLAN traffic.",
                    node=node,
                    evidence={"flat_inter_vlan": True},
                    recommendation="Enforce inter-VLAN segmentation with deny-by-default ACLs between VLANs.",
                    dedupe_key="node",
                )
            )
    oob_nodes = [
        node for node in nodes.values() if node["node_type"] == "MGMT_ZONE" and node["zone_tier"] == "MGMT_OOB"
    ]
    if not oob_nodes:
        findings.append(
            _finding(
                "NET-NO-OOB-MGMT",
                "No Out-of-Band Management",
                "Medium",
                "Network has no out-of-band management zone",
                "No MGMT_OOB zone was found in the network model.",
                evidence={"oob_mgmt_nodes": 0},
                recommendation="Create a dedicated MGMT_OOB VLAN/zone isolated from production and WAN traffic.",
                dedupe_key="project",
            )
        )
    findings.sort(
        key=lambda item: (
            item["rule_id"],
            str(item.get("node_key") or ""),
            str(item.get("source_key") or ""),
            str(item.get("target_key") or ""),
            str(item.get("edge_type") or ""),
            item["finding_id"],
        )
    )
    return findings


def _normalize_controls(overrides: Mapping[str, Any] | None) -> dict[str, bool]:
    controls = {name: False for name in NETWORK_CONTROLS}
    if not overrides:
        return controls
    for key, value in overrides.items():
        name = str(key).strip().upper()
        if name not in controls:
            raise ValueError(f"Unknown Network control: {key}")
        controls[name] = bool(value)
    return controls


def _evaluate_control_rules(
    edge: Mapping[str, Any],
    source: Mapping[str, Any],
    target: Mapping[str, Any],
    controls: Mapping[str, bool],
    wan_reachable: set[str],
) -> tuple[list[str], list[str]]:
    blocking: list[str] = []
    detecting: list[str] = []
    edge_type = edge["edge_type"]
    props = edge.get("properties") if isinstance(edge.get("properties"), Mapping) else {}
    rules = _edge_rules(edge)
    if controls.get("BLOCK_ANY_ANY_RULES") and edge_type == "PERMITS_TRAFFIC" and _edge_any_any(edge):
        blocking.append("BLOCK_ANY_ANY_RULES")
    if controls.get("RESTRICT_WAN_MGMT_PORTS"):
        wan_source = edge["source_key"] in wan_reachable or source["node_type"] == "WAN_INTERNET"
        if wan_source and edge_type == "PERMITS_TRAFFIC":
            if any(_rule_is_permit(rule) and _ports_intersect(rule, MGMT_PORTS) for rule in rules):
                blocking.append("RESTRICT_WAN_MGMT_PORTS")
        elif wan_source and edge_type == "MGMT_ACCESS":
            if _ports_intersect(props, MGMT_PORTS):
                blocking.append("RESTRICT_WAN_MGMT_PORTS")
    if controls.get("ENFORCE_INTER_VLAN_SEGMENTATION"):
        if _edge_flat_inter_vlan(edge, source, target):
            blocking.append("ENFORCE_INTER_VLAN_SEGMENTATION")
    if controls.get("ISOLATE_MGMT_OOB_VLAN"):
        if edge_type == "MGMT_ACCESS" and source["zone_tier"] != "MGMT_OOB":
            blocking.append("ISOLATE_MGMT_OOB_VLAN")
        elif edge_type == "PERMITS_TRAFFIC" and target["node_type"] == "MGMT_ZONE" and source["zone_tier"] != "MGMT_OOB":
            blocking.append("ISOLATE_MGMT_OOB_VLAN")
    if controls.get("DISABLE_LEGACY_MGMT_PROTO"):
        if edge_type == "PERMITS_TRAFFIC":
            if any(_rule_is_permit(rule) and _ports_intersect(rule, LEGACY_MGMT_PORTS) for rule in rules):
                blocking.append("DISABLE_LEGACY_MGMT_PROTO")
        elif edge_type == "MGMT_ACCESS":
            if _ports_intersect(props, LEGACY_MGMT_PORTS) or _as_bool(props.get("legacy")) or _node_has_legacy(target):
                blocking.append("DISABLE_LEGACY_MGMT_PROTO")
    if controls.get("ENFORCE_VPN_IKEV2_MFA") and edge_type == "VPN_TUNNEL":
        if any(_is_weak_vpn_props(tunnel) or not _vpn_requires_mfa(tunnel) for tunnel in rules):
            blocking.append("ENFORCE_VPN_IKEV2_MFA")
    if controls.get("NETFLOW_SIEM"):
        detecting.append("NETFLOW_SIEM")
    return sorted(set(blocking)), sorted(set(detecting))


def summarize_network(
    nodes: Iterable[Mapping[str, Any]],
    links: Iterable[Mapping[str, Any]],
) -> dict[str, Any]:
    node_map = _normalize_nodes(nodes)
    link_list = _normalize_links(links, node_map)
    findings = _detect_audit_findings(node_map, link_list)
    entries = _auto_entry_points(node_map)
    paths = _shortest_paths(node_map, link_list, entries)
    choke_points = _choke_points(node_map, paths)
    by_vendor = Counter(node["vendor"] for node in node_map.values())
    by_type = Counter(node["node_type"] for node in node_map.values())
    by_zone = Counter(node["zone_tier"] for node in node_map.values())
    by_edge = Counter(link["edge_type"] for link in link_list)
    by_severity = Counter(item["severity"] for item in findings)
    by_rule = Counter(item["rule_id"] for item in findings)
    crown_targets = sorted(key for key, node in node_map.items() if node["is_crown_jewel"])
    return {
        "nodes": {
            "total": len(node_map),
            "by_vendor": dict(sorted(by_vendor.items())),
            "by_type": dict(sorted(by_type.items())),
            "by_zone_tier": dict(sorted(by_zone.items())),
            "entry_points": len(entries),
            "crown_jewels": len(crown_targets),
            "linked_assets": sum(1 for node in node_map.values() if node.get("linked_asset_id")),
        },
        "links": {
            "total": len(link_list),
            "by_type": dict(sorted(by_edge.items())),
        },
        "audit_findings": {
            "total": len(findings),
            "by_severity": dict(sorted(by_severity.items())),
            "by_rule": dict(sorted(by_rule.items())),
            "items": findings,
        },
        "attack_paths": {
            "total": len(paths),
            "entry_points": len(entries),
            "crown_jewel_targets": len(crown_targets),
            "shortest_length": min((path["length"] for path in paths), default=None),
        },
        "choke_points": choke_points,
    }


def simulate_network(
    nodes: Iterable[Mapping[str, Any]],
    links: Iterable[Mapping[str, Any]],
    *,
    entry_keys: Iterable[str] | None = None,
    what_if_overrides: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    node_map = _normalize_nodes(nodes)
    link_list = _normalize_links(links, node_map)
    controls = _normalize_controls(what_if_overrides)
    entries, ignored = _resolve_entries(node_map, entry_keys)
    findings = _detect_audit_findings(node_map, link_list)
    paths = _shortest_paths(node_map, link_list, entries)
    choke_points = _choke_points(node_map, paths)
    edge_lookup = {
        (edge["source_key"], edge["target_key"], edge["edge_type"]): edge for edge in link_list
    }
    wan_reachable = _wan_reachable(node_map, link_list)
    blocked_by_control: Counter[str] = Counter()
    for path in paths:
        blocked_at: int | None = None
        blocked_by: list[str] = []
        for step in path["steps"]:
            edge = edge_lookup[(step["source_key"], step["target_key"], step["edge_type"])]
            source = node_map[step["source_key"]]
            target = node_map[step["target_key"]]
            blocking, detecting = _evaluate_control_rules(edge, source, target, controls, wan_reachable)
            if blocked_at is None and blocking:
                blocked_at = step["index"]
                blocked_by = blocking
                step["status"] = "BLOCKED"
                step["blocked_by"] = blocking
                for control in blocking:
                    blocked_by_control[control] += 1
            elif blocked_at is not None:
                step["status"] = "NOT_REACHED"
            else:
                step["status"] = "EXPLOITED"
            if detecting and step["status"] != "NOT_REACHED":
                step["detected_by"] = sorted(set(step.get("detected_by", [])) | set(detecting))
        detected_steps = [step for step in path["steps"] if step.get("detected_by")]
        path["blocked"] = blocked_at is not None
        path["blocked_at_step"] = blocked_at
        path["blocked_by"] = blocked_by
        path["status"] = "BLOCKED" if blocked_at is not None else "EXPLOITED"
        path["detection_status"] = "DETECTED" if detected_steps else "NONE"
        path["detected_by"] = sorted({name for step in detected_steps for name in step.get("detected_by", [])})
        path["alerted"] = bool(detected_steps)
    exploited = sum(1 for path in paths if path["status"] == "EXPLOITED")
    blocked = sum(1 for path in paths if path["status"] == "BLOCKED")
    detected = sum(1 for path in paths if path["detection_status"] == "DETECTED")
    crown_targets = sorted(key for key, node in node_map.items() if node["is_crown_jewel"])
    return {
        "entry_keys": entries,
        "ignored_entry_keys": ignored,
        "controls": controls,
        "paths": paths,
        "attack_paths": paths,
        "choke_points": choke_points,
        "audit_findings": findings,
        "summary": {
            "paths_total": len(paths),
            "exploited": exploited,
            "blocked": blocked,
            "detected": detected,
            "blocked_by_control": dict(sorted(blocked_by_control.items())),
            "audit_findings_total": len(findings),
            "crown_jewel_targets": len(crown_targets),
            "entry_points": len(entries),
            "shortest_length": min((path["length"] for path in paths), default=None),
        },
    }


__all__ = [
    "LEGACY_MGMT_PORTS",
    "MGMT_PORTS",
    "NETWORK_CONTROLS",
    "NETWORK_EDGE_TYPES",
    "NETWORK_NODE_TYPES",
    "NETWORK_VENDORS",
    "NETWORK_ZONE_TIERS",
    "NET_EDGE_DIRECTION_SCHEMA",
    "simulate_network",
    "summarize_network",
]
