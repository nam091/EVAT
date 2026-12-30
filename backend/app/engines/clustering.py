from __future__ import annotations

from collections import Counter, defaultdict
from typing import Any, Iterable

from app.engines.common import (
    LATERAL_STRUCTURED_FLAGS,
    canonical_hash,
    max_severity,
    severity_rank,
)
from app.engines.verification import effective_severity, is_finding_excluded

NON_OUTLIER_FLAGS = ("privileged", "host_network", "host_pid", "host_ipc", "host_path", "exposed_admin_port", "any_any", "dcsync", "cleartext_secret")
PROCESS_KINDS = frozenset({"PROCESS", "WORKLOAD", "DATA_STORE", "HOST", "COMPUTER", "SERVICE"})
CONTAINER_KINDS = frozenset({"ZONE", "NETWORK"})
HIGH_VISIBILITY_SEVERITIES = frozenset({"HIGH", "CRITICAL"})


def short_name(value: str, limit: int = 32) -> str:
    text = str(value or "").strip()
    if len(text) <= limit:
        return text
    return text[: limit - 1].rstrip() + "…"


def is_crown_jewel(node: dict[str, Any], crown_jewel_roles: Iterable[str]) -> bool:
    attrs = node.get("attributes") or {}
    if attrs.get("is_crown_jewel") is True:
        return True
    if attrs.get("is_crown_jewel") is False:
        return False
    if str(node.get("kind", "")).upper() == "DOMAIN":
        return True
    role = str(node.get("role_tech", "")).strip().lower()
    roles = {str(r).strip().lower() for r in crown_jewel_roles or []}
    return bool(role) and role in roles


def finding_overlay_maps(findings: Iterable[dict[str, Any]], verifications: Iterable[dict[str, Any]]):
    active_by_asset: dict[str, list[dict[str, Any]]] = defaultdict(list)
    active_findings: list[dict[str, Any]] = []
    for finding in findings:
        if finding.get("is_active") is False:
            continue
        active_findings.append(finding)
        active_by_asset[str(finding.get("asset_key"))].append(finding)
    verif_by_ref = {str(v.get("finding_ref_id")): v for v in verifications}
    return active_by_asset, verif_by_ref, active_findings


def node_risk_profile(
    node: dict[str, Any],
    node_findings: list[dict[str, Any]],
    verif_by_ref: dict[str, dict[str, Any]],
    on_attack_path: bool,
    crown_jewel_roles: Iterable[str],
    exploited_on_path: bool = False,
) -> dict[str, Any]:
    attrs = node.get("attributes") or {}
    flags: set[str] = set()
    for flag in NON_OUTLIER_FLAGS:
        if attrs.get(flag) is True:
            flags.add(flag)

    residual_values: list[str] = []
    original_values: list[str] = []
    critical_cve_active = False
    for finding in node_findings:
        verification = verif_by_ref.get(str(finding.get("finding_ref_id")))
        residual = effective_severity(str(finding.get("severity")), verification)
        residual_values.append(residual)
        original_values.append(str(finding.get("severity") or "INFO").upper())
        f_flags = finding.get("structured_flags") or {}
        for flag in NON_OUTLIER_FLAGS:
            if f_flags.get(flag) is True:
                flags.add(flag)
        if f_flags.get("critical_cve") is True and not is_finding_excluded(verification) and severity_rank(residual) >= severity_rank("HIGH"):
            critical_cve_active = True

    crown = is_crown_jewel(node, crown_jewel_roles)
    reasons: list[str] = []
    if critical_cve_active:
        reasons.append("CRITICAL_CVE")
    if "exposed_admin_port" in flags:
        reasons.append("EXPOSED_ADMIN_PORT")
    if "privileged" in flags:
        reasons.append("PRIVILEGED")
    if "host_network" in flags:
        reasons.append("HOST_NETWORK")
    if "host_path" in flags:
        reasons.append("HOST_PATH")
    if crown:
        reasons.append("CROWN_JEWEL")
    if exploited_on_path:
        reasons.append("EXPLOIT_ON_ATTACK_PATH")

    residual_max = max_severity(residual_values)
    original_max = max_severity(original_values)
    profile_payload = {
        "severity": residual_max,
        "original": original_max,
        "flags": sorted(flags),
        "reasons": sorted(reasons),
    }
    return {
        "severity": residual_max,
        "original_severity": original_max,
        "residual_severity": residual_max,
        "finding_count": len(node_findings),
        "flags": sorted(flags),
        "flag_set": flags,
        "critical_cve": critical_cve_active,
        "crown_jewel": crown,
        "on_attack_path": on_attack_path,
        "exploited_on_path": exploited_on_path,
        "outlier": bool(reasons),
        "outlier_reasons": reasons,
        "risk_profile_hash": canonical_hash(profile_payload, 16),
    }


def _majority(values: list[str], fallback: str = "") -> str:
    values = [v for v in values if v]
    if not values:
        return fallback
    counts = Counter(values)
    return sorted(counts.items(), key=lambda item: (-item[1], item[0]))[0][0]


def _node_layers(node: dict[str, Any]) -> set[str]:
    layers = {str(x).upper() for x in (node.get("layers") or []) if x}
    primary = str(node.get("layer") or "").upper()
    if primary:
        layers.add(primary)
    return layers


def _node_matches_layers(node: dict[str, Any], wanted: set[str]) -> bool:
    return bool(_node_layers(node) & wanted)


def _ip_in_network(value: str, network: Any) -> bool:
    import ipaddress

    try:
        return ipaddress.ip_address(str(value).strip()) in network
    except ValueError:
        return False


def _ip_equals(value: str, address: Any) -> bool:
    import ipaddress

    try:
        return ipaddress.ip_address(str(value).strip()) == address
    except ValueError:
        return False


def compute_clusters(
    *,
    nodes: list[dict[str, Any]],
    edges: list[dict[str, Any]],
    findings: list[dict[str, Any]],
    verifications: list[dict[str, Any]],
    on_attack_path_keys: set[str] | None = None,
    exploited_keys: set[str] | None = None,
    crown_jewel_roles: Iterable[str] | None = None,
    layers: set[str] | None = None,
) -> dict[str, Any]:
    """Security-Equivalence Clustering + Outlier Breakout (deterministic, Shostack).

    Pure container nodes (ZONE/NETWORK) stay in raw data for ACL/routing and attack simulation but are hidden
    from the DFD/STRIDE: their incoming/outgoing edges are re-attached to the component clusters of the zone.
    """
    on_attack_path_keys = on_attack_path_keys or set()
    exploited_keys = exploited_keys or set()
    crown_roles = list(crown_jewel_roles or ["Database"])
    wanted_layers = {str(layer).upper() for layer in layers} if layers else None
    all_node_by_key = {str(n["node_key"]): n for n in nodes}
    container_nodes = [n for n in nodes if str(n.get("kind", "")).upper() in CONTAINER_KINDS]
    non_container_nodes = [n for n in nodes if str(n.get("kind", "")).upper() not in CONTAINER_KINDS]
    candidate_zone_members: dict[str, set[str]] = defaultdict(set)
    container_keys = {str(n["node_key"]) for n in container_nodes}
    for edge in edges:
        if str(edge.get("status", "ACTIVE")).upper() == "DISMISSED":
            continue
        src, dst = str(edge.get("source_key")), str(edge.get("target_key"))
        if src in container_keys and dst not in container_keys and str(edge.get("kind", "")).upper() == "CONTAINS":
            candidate_zone_members[src].add(dst)
    for zone_node in container_nodes:
        zone_key = str(zone_node["node_key"])
        zone_names = {str(zone_node.get("zone") or "").strip().lower(), str(zone_node.get("name") or "").strip().lower()}
        zone_names.discard("")
        zone_boundary = str(zone_node.get("trust_boundary") or "").strip().lower()
        for node in non_container_nodes:
            node_zone = str(node.get("zone") or "").strip().lower()
            node_boundary = str(node.get("trust_boundary") or "").strip().lower()
            if (node_zone and node_zone in zone_names) or (zone_boundary and node_boundary == zone_boundary):
                candidate_zone_members[zone_key].add(str(node["node_key"]))
    # Only hide a pure container when it has concrete member components to re-attach its flows to.
    # An empty zone (e.g. an ACL-only network model with no discovered hosts) stays visible so topology is not lost.
    hidden_zone_keys = {key for key in container_keys if candidate_zone_members.get(key)}
    visible_nodes = non_container_nodes + [n for n in container_nodes if str(n["node_key"]) not in hidden_zone_keys]
    filtered_nodes = [n for n in visible_nodes if not wanted_layers or _node_matches_layers(n, wanted_layers)]
    node_by_key = {str(n["node_key"]): n for n in filtered_nodes}
    active_by_asset, verif_by_ref, active_findings = finding_overlay_maps(findings, verifications)

    zone_members: dict[str, set[str]] = defaultdict(set)
    for edge in edges:
        if str(edge.get("status", "ACTIVE")).upper() == "DISMISSED":
            continue
        src, dst = str(edge.get("source_key")), str(edge.get("target_key"))
        if src in hidden_zone_keys and dst not in hidden_zone_keys and str(edge.get("kind", "")).upper() == "CONTAINS":
            zone_members[src].add(dst)
    for zone_key in hidden_zone_keys:
        zone_node = all_node_by_key.get(zone_key, {})
        zone_names = {str(zone_node.get("zone") or "").strip().lower(), str(zone_node.get("name") or "").strip().lower()}
        zone_names.discard("")
        zone_boundary = str(zone_node.get("trust_boundary") or "").strip().lower()
        for node in non_container_nodes:
            key = str(node["node_key"])
            node_zone = str(node.get("zone") or "").strip().lower()
            node_boundary = str(node.get("trust_boundary") or "").strip().lower()
            if (node_zone and node_zone in zone_names) or (zone_boundary and node_boundary == zone_boundary):
                zone_members[zone_key].add(key)

    risks: dict[str, dict[str, Any]] = {}
    for node in filtered_nodes:
        key = str(node["node_key"])
        risks[key] = node_risk_profile(
            node,
            active_by_asset.get(key, []),
            verif_by_ref,
            key in on_attack_path_keys,
            crown_roles,
            exploited_on_path=key in exploited_keys,
        )

    groups: dict[tuple, list[str]] = defaultdict(list)
    for node in sorted(filtered_nodes, key=lambda n: str(n["node_key"])):
        key = str(node["node_key"])
        risk = risks[key]
        if risk["outlier"]:
            groups[("__single__", key)].append(key)
        else:
            group_key = (
                str(node.get("trust_boundary", "")),
                str(node.get("machine_segregation", "")),
                str(node.get("role_tech", "")),
                tuple(risk["flags"]),
            )
            groups[group_key].append(key)

    clusters: list[dict[str, Any]] = []
    node_to_cluster: dict[str, str] = {}
    for group_key, member_keys in groups.items():
        member_nodes = [node_by_key[k] for k in member_keys]
        if len(member_nodes) == 1 or group_key[0] == "__single__":
            node = member_nodes[0]
            key = str(node["node_key"])
            cluster_id = f"nd:{key}"
            is_cluster = False
            label = short_name(str(node.get("name") or node.get("role_tech") or key))
            display_name = label
            role_tech = str(node.get("role_tech") or node.get("kind") or "")
        else:
            cluster_id = "cl:" + canonical_hash(list(group_key), 12)
            is_cluster = True
            role_tech = str(member_nodes[0].get("role_tech") or "Thành phần")
            label = f"{role_tech} ×{len(member_nodes)}"
            display_name = label
        for k in member_keys:
            node_to_cluster[k] = cluster_id

        member_risks = [risks[k] for k in member_keys]
        all_flags = sorted({flag for r in member_risks for flag in r["flags"]})
        all_reasons = sorted({reason for r in member_risks for reason in r["outlier_reasons"]})
        severity = max_severity([r["severity"] for r in member_risks])
        original_max = max_severity([r["original_severity"] for r in member_risks])
        cluster_layers = sorted({layer for k in member_keys for layer in _node_layers(node_by_key[k])})
        cluster = {
            "id": cluster_id,
            "key": cluster_id,
            "cluster_id": cluster_id,
            "label": label,
            "name": label,
            "display_name": display_name,
            "kind": _majority([str(n.get("kind", "")) for n in member_nodes], "PROCESS"),
            "layer": _majority([str(n.get("layer", "")) for n in member_nodes], "NETWORK"),
            "layers": cluster_layers,
            "role_tech": role_tech,
            "trust_boundary": _majority([str(n.get("trust_boundary", "")) for n in member_nodes], "External"),
            "zone": _majority([str(n.get("zone", "")) for n in member_nodes], ""),
            "machine_segregation": _majority([str(n.get("machine_segregation", "")) for n in member_nodes], "NONE"),
            "member_count": len(member_keys),
            "member_keys": sorted(member_keys),
            "members": [
                {
                    "node_key": k,
                    "name": str(node_by_key[k].get("name", "")),
                    "kind": str(node_by_key[k].get("kind", "")),
                    "layers": sorted(_node_layers(node_by_key[k])),
                    "severity": risks[k]["severity"],
                    "outlier": risks[k]["outlier"],
                }
                for k in sorted(member_keys)
            ],
            "severity": severity,
            "residual_max_severity": severity,
            "original_max_severity": original_max,
            "finding_count": sum(r["finding_count"] for r in member_risks),
            "flags": all_flags,
            "outlier": any(r["outlier"] for r in member_risks),
            "outlier_reasons": all_reasons,
            "is_crown_jewel": any(r["crown_jewel"] for r in member_risks),
            "on_attack_path": any(r["on_attack_path"] for r in member_risks),
            "is_cluster": is_cluster,
            "manual_overrides": sorted({str(x) for k in member_keys for x in (node_by_key[k].get("manual_overrides") or []) if x}),
            "merged_from_keys": sorted({str(x) for k in member_keys for x in (node_by_key[k].get("merged_from_keys") or []) if x}),
            "is_external": any((node_by_key[k].get("attributes") or {}).get("is_external") is True or str(node_by_key[k].get("kind")) == "EXTERNAL_ENTITY" for k in member_keys),
            "risk_profile_hash": risks[member_keys[0]]["risk_profile_hash"],
            "attributes": {
                "namespace": _majority([str((node_by_key[k].get("attributes") or {}).get("namespace", "")) for k in member_keys], ""),
                "ips": sorted({ip for k in member_keys for ip in ((node_by_key[k].get("attributes") or {}).get("ips") or [])}),
                "exposed_ports": sorted({int(p) for k in member_keys for p in ((node_by_key[k].get("attributes") or {}).get("exposed_ports") or [])}),
            },
        }
        clusters.append(cluster)

    clusters.sort(key=lambda c: (str(c["trust_boundary"]), str(c["label"]), c["id"]))
    cluster_by_id = {c["id"]: c for c in clusters}

    zone_member_clusters: dict[str, set[str]] = {}
    zone_representative: dict[str, str] = {}
    for zone_key, members in zone_members.items():
        cluster_ids = {node_to_cluster[m] for m in members if m in node_to_cluster}
        if cluster_ids:
            zone_member_clusters[zone_key] = cluster_ids
            representative = sorted(
                cluster_ids,
                key=lambda cid: (-int(cluster_by_id[cid]["member_count"]), cid),
            )[0]
            zone_representative[zone_key] = representative
            node_to_cluster[zone_key] = representative

    def _node_ips_for_zone(zone_key: str) -> dict[str, set[str]]:
        result: dict[str, set[str]] = defaultdict(set)
        for node_key in zone_members.get(zone_key, set()):
            node = all_node_by_key.get(node_key) or {}
            attrs = node.get("attributes") or {}
            values: set[str] = set()
            for field in ("ip", "ips", "pod_ips"):
                raw = attrs.get(field)
                if isinstance(raw, list):
                    values.update(str(v).strip() for v in raw if v)
                elif raw:
                    values.add(str(raw).strip())
            cluster_id = node_to_cluster.get(node_key)
            if cluster_id:
                result[cluster_id].update(v for v in values if v)
        return result

    def _resolve_zone_clusters(zone_key: str, edge: dict[str, Any], *, source: bool) -> set[str]:
        cluster_ids = zone_member_clusters.get(zone_key) or set()
        if not cluster_ids:
            return set()
        attrs = edge.get("attributes") or {}
        keys = (
            ("source_cidr", "src_cidr", "source_network", "src_network", "source_ip", "src_ip", "src")
            if source
            else ("target_cidr", "dst_cidr", "target_network", "dst_network", "target_ip", "dst_ip", "dst", "cidr")
        )
        raw_targets = [attrs.get(k) for k in keys if attrs.get(k)]
        if not raw_targets:
            return {zone_representative[zone_key]}
        import ipaddress

        ip_map = _node_ips_for_zone(zone_key)
        matched: set[str] = set()
        for raw in raw_targets:
            for token in str(raw).split(","):
                token = token.strip()
                if not token:
                    continue
                try:
                    if "/" in token:
                        net = ipaddress.ip_network(token, strict=False)
                        for cluster_id, ips in ip_map.items():
                            if any(_ip_in_network(ip, net) for ip in ips):
                                matched.add(cluster_id)
                    else:
                        addr = ipaddress.ip_address(token)
                        for cluster_id, ips in ip_map.items():
                            if any(_ip_equals(ip, addr) for ip in ips):
                                matched.add(cluster_id)
                except ValueError:
                    continue
        return matched or {zone_representative[zone_key]}

    edge_groups: dict[tuple, list[dict[str, Any]]] = defaultdict(list)
    for edge in edges:
        if str(edge.get("status", "ACTIVE")).upper() == "DISMISSED":
            continue
        src_key, dst_key = str(edge.get("source_key")), str(edge.get("target_key"))
        kind = str(edge.get("kind") or "FLOW")
        if kind.upper() == "CONTAINS" and (src_key in hidden_zone_keys or dst_key in hidden_zone_keys):
            continue
        if src_key in hidden_zone_keys and src_key in zone_member_clusters:
            src_clusters = _resolve_zone_clusters(src_key, edge, source=True)
        elif src_key in node_to_cluster:
            src_clusters = {node_to_cluster[src_key]}
        else:
            continue
        if dst_key in hidden_zone_keys and dst_key in zone_member_clusters:
            dst_clusters = _resolve_zone_clusters(dst_key, edge, source=False)
        elif dst_key in node_to_cluster:
            dst_clusters = {node_to_cluster[dst_key]}
        else:
            continue
        label = str(edge.get("label") or kind or "FLOW")
        provenance = str(edge.get("provenance") or "OBSERVED").upper()
        for src_cluster in sorted(src_clusters):
            for dst_cluster in sorted(dst_clusters):
                if src_cluster == dst_cluster:
                    continue
                group_key = (src_cluster, dst_cluster, kind, label, provenance)
                edge_groups[group_key].append(edge)

    cluster_edges: list[dict[str, Any]] = []
    for group_key, items in sorted(edge_groups.items(), key=lambda kv: tuple(str(x) for x in kv[0])):
        src_cluster, dst_cluster, kind, label, provenance = group_key
        any_manual = any(str(e.get("provenance", "")).upper() == "MANUAL_VERIFIED" for e in items)
        any_observed = any(str(e.get("provenance", "")).upper() == "OBSERVED" for e in items)
        effective_provenance = "MANUAL_VERIFIED" if any_manual else ("OBSERVED" if any_observed else "INFERRED")
        status = "CONFIRMED" if any(str(e.get("status", "")).upper() == "CONFIRMED" for e in items) else "ACTIVE"
        edge_id = "ce:" + canonical_hash([src_cluster, dst_cluster, kind, label, effective_provenance], 12)
        cluster_edges.append(
            {
                "id": edge_id,
                "key": edge_id,
                "edge_key": edge_id,
                "source": src_cluster,
                "target": dst_cluster,
                "source_key": src_cluster,
                "target_key": dst_cluster,
                "kind": kind,
                "layer": _majority([str(e.get("layer", "")) for e in items], "NETWORK"),
                "label": label,
                "protocol": _majority([str(e.get("protocol") or "") for e in items], "") or None,
                "port": items[0].get("port"),
                "provenance": effective_provenance,
                "status": status,
                "is_boundary_crossing": any(bool(e.get("is_boundary_crossing")) for e in items),
                "has_tls": all(bool(e.get("has_tls")) for e in items),
                "has_auth": all(bool(e.get("has_auth")) for e in items),
                "count": len(items),
                "raw_edge_ids": sorted(str(e.get("id")) for e in items if e.get("id")),
                "raw_edge_keys": sorted(str(e.get("edge_key") or e.get("key") or "") for e in items),
                "raw_source_keys": sorted({str(e.get("source_key")) for e in items}),
                "raw_target_keys": sorted({str(e.get("target_key")) for e in items}),
                "can_confirm": effective_provenance == "INFERRED" and status != "CONFIRMED",
                "can_dismiss": status != "DISMISSED" and any(str(e.get("status", "ACTIVE")).upper() != "DISMISSED" for e in items),
                "attributes": {"raw_count": len(items)},
            }
        )

    boundaries_map: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for cluster in clusters:
        boundaries_map[str(cluster["trust_boundary"])].append(cluster)
    boundaries = [
        {
            "name": name,
            "trust_boundary": name,
            "cluster_ids": [c["id"] for c in members],
            "layers": sorted({layer for c in members for layer in (c.get("layers") or [c["layer"]])}),
            "cluster_count": len(members),
            "member_count": sum(int(c["member_count"]) for c in members),
        }
        for name, members in sorted(boundaries_map.items(), key=lambda item: (item[0].lower() != "external", item[0]))
    ]

    return {
        "clusters": clusters,
        "edges": cluster_edges,
        "boundaries": boundaries,
        "node_to_cluster": node_to_cluster,
        "hidden_zone_keys": hidden_zone_keys,
        "risks": risks,
        "active_findings": active_findings,
        "verif_by_ref": verif_by_ref,
    }


def lint_diagram(clusters: list[dict[str, Any]], edges: list[dict[str, Any]]) -> list[dict[str, Any]]:
    issues: list[dict[str, Any]] = []
    degree: Counter[str] = Counter()
    for edge in edges:
        degree[edge["source"]] += 1
        degree[edge["target"]] += 1
    for cluster in clusters:
        if str(cluster.get("kind", "")).upper() in PROCESS_KINDS and degree[cluster["id"]] == 0:
            issues.append(
                {
                    "code": "ISOLATED_PROCESS",
                    "severity": "WARNING",
                    "message": f"“{cluster['label']}” không có luồng dữ liệu vào/ra nào.",
                    "target_key": cluster["id"],
                    "target_label": cluster["label"],
                }
            )
    for edge in edges:
        if edge.get("provenance") == "INFERRED" and edge.get("status") != "CONFIRMED":
            issues.append(
                {
                    "code": "INFERRED_FLOW_PENDING",
                    "severity": "INFO",
                    "message": f"Luồng suy luận “{edge['label']}” chưa được xác nhận hoặc bỏ.",
                    "target_key": edge["id"],
                    "target_label": edge["label"],
                }
            )
        if edge.get("is_boundary_crossing"):
            if not edge.get("has_tls"):
                issues.append(
                    {
                        "code": "BOUNDARY_FLOW_NO_TLS",
                        "severity": "WARNING",
                        "message": f"Luồng cắt biên “{edge['label']}” chưa có TLS/mã hóa.",
                        "target_key": edge["id"],
                        "target_label": edge["label"],
                    }
                )
            if not edge.get("has_auth"):
                issues.append(
                    {
                        "code": "BOUNDARY_FLOW_NO_AUTH",
                        "severity": "WARNING",
                        "message": f"Luồng cắt biên “{edge['label']}” chưa được xác nhận có xác thực.",
                        "target_key": edge["id"],
                        "target_label": edge["label"],
                    }
                )
    order = {"WARNING": 0, "INFO": 1}
    issues.sort(key=lambda item: (order.get(item["severity"], 2), item["code"], item["target_label"]))
    return issues


def filter_report_view(clusters: list[dict[str, Any]], edges: list[dict[str, Any]]) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Compact view for reports: keep crown jewels, outliers, attack-path and high-risk components + boundary flows."""
    kept_ids = {
        c["id"]
        for c in clusters
        if c.get("is_crown_jewel")
        or c.get("outlier")
        or c.get("on_attack_path")
        or c.get("is_external")
        or severity_rank(c.get("severity")) >= severity_rank("HIGH")
    }
    if len(kept_ids) < 2:
        kept_ids = {c["id"] for c in clusters}
    kept_clusters = [c for c in clusters if c["id"] in kept_ids]
    kept_edges = []
    for edge in edges:
        if edge["source"] not in kept_ids or edge["target"] not in kept_ids:
            continue
        if edge.get("is_boundary_crossing") or edge.get("provenance") == "INFERRED" or edge["source"] in kept_ids:
            kept_edges.append(edge)
    # Drop edges between two low-signal non-boundary nodes when too many remain.
    return kept_clusters, kept_edges


def build_subdiagram(
    cluster_id: str,
    clusters: list[dict[str, Any]],
    *,
    nodes: list[dict[str, Any]],
    edges: list[dict[str, Any]],
    findings: list[dict[str, Any]],
    verifications: list[dict[str, Any]],
    on_attack_path_keys: set[str] | None = None,
    exploited_keys: set[str] | None = None,
    crown_jewel_roles: Iterable[str] | None = None,
) -> dict[str, Any] | None:
    cluster = next((c for c in clusters if c["id"] == cluster_id or c["key"] == cluster_id), None)
    if cluster is None:
        return None
    on_attack_path_keys = on_attack_path_keys or set()
    exploited_keys = exploited_keys or set()
    crown_roles = list(crown_jewel_roles or ["Database"])
    member_keys = set(cluster["member_keys"])
    node_by_key = {str(n["node_key"]): n for n in nodes if str(n["node_key"]) in member_keys}
    active_by_asset, verif_by_ref, _ = finding_overlay_maps(findings, verifications)

    member_nodes: list[dict[str, Any]] = []
    for key in sorted(member_keys):
        node = node_by_key.get(key)
        if not node:
            continue
        risk = node_risk_profile(
            node,
            active_by_asset.get(key, []),
            verif_by_ref,
            key in on_attack_path_keys,
            crown_roles,
            exploited_on_path=key in exploited_keys,
        )
        member_nodes.append(
            {
                "id": key,
                "key": key,
                "node_key": key,
                "label": short_name(str(node.get("name") or key)),
                "name": str(node.get("name") or key),
                "kind": str(node.get("kind", "")),
                "layer": str(node.get("layer", "")),
                "layers": sorted(_node_layers(node)),
                "role_tech": str(node.get("role_tech", "")),
                "trust_boundary": str(node.get("trust_boundary", "")),
                "machine_segregation": str(node.get("machine_segregation", "")),
                "severity": risk["severity"],
                "residual_max_severity": risk["residual_severity"],
                "original_max_severity": risk["original_severity"],
                "finding_count": risk["finding_count"],
                "flags": risk["flags"],
                "outlier": risk["outlier"],
                "outlier_reasons": risk["outlier_reasons"],
                "is_crown_jewel": risk["crown_jewel"],
                "on_attack_path": risk["on_attack_path"],
                "is_cluster": False,
                "member_count": 1,
                "member_keys": [key],
                "attributes": node.get("attributes") or {},
            }
        )
    internal_edges: list[dict[str, Any]] = []
    for edge in edges:
        if str(edge.get("status", "ACTIVE")).upper() == "DISMISSED":
            continue
        if str(edge.get("source_key")) in member_keys and str(edge.get("target_key")) in member_keys:
            raw_id = str(edge.get("id") or edge.get("edge_key"))
            internal_edges.append(
                {
                    "id": raw_id,
                    "key": raw_id,
                    "edge_key": raw_id,
                    "source": str(edge.get("source_key")),
                    "target": str(edge.get("target_key")),
                    "source_key": str(edge.get("source_key")),
                    "target_key": str(edge.get("target_key")),
                    "kind": str(edge.get("kind") or "FLOW"),
                    "layer": str(edge.get("layer") or ""),
                    "label": str(edge.get("label") or edge.get("kind") or "FLOW"),
                    "provenance": str(edge.get("provenance") or "OBSERVED").upper(),
                    "status": str(edge.get("status") or "ACTIVE").upper(),
                    "is_boundary_crossing": bool(edge.get("is_boundary_crossing")),
                    "has_tls": bool(edge.get("has_tls")),
                    "has_auth": bool(edge.get("has_auth")),
                    "count": 1,
                    "raw_edge_ids": [raw_id] if edge.get("id") else [],
                    "raw_edge_keys": [str(edge.get("edge_key") or raw_id)],
                    "can_confirm": str(edge.get("provenance") or "").upper() == "INFERRED" and str(edge.get("status") or "").upper() != "CONFIRMED",
                    "can_dismiss": True,
                    "attributes": edge.get("attributes") or {},
                }
            )
    boundary_stub_map: dict[tuple[str], dict[str, Any]] = {}
    all_node_by_key = {str(n["node_key"]): n for n in nodes}
    for edge in edges:
        if str(edge.get("status", "ACTIVE")).upper() == "DISMISSED":
            continue
        src_key, dst_key = str(edge.get("source_key")), str(edge.get("target_key"))
        src_in, dst_in = src_key in member_keys, dst_key in member_keys
        if src_in == dst_in:
            continue
        outside_key = dst_key if src_in else src_key
        outside = all_node_by_key.get(outside_key) or {}
        direction = "outbound" if src_in else "inbound"
        label = str(edge.get("label") or edge.get("kind") or "FLOW")
        stub_key = (outside_key,)
        item = boundary_stub_map.get(stub_key)
        if item is None:
            boundary_stub_map[stub_key] = {
                "node_key": outside_key,
                "label": short_name(str(outside.get("name") or outside_key), 30),
                "trust_boundary": str(outside.get("trust_boundary") or ""),
                "direction": direction,
                "directions": [direction],
                "edge_label": label,
                "edge_kind": str(edge.get("kind") or "FLOW"),
                "edge_labels": [label],
                "count": 1,
            }
        else:
            item["count"] += 1
            if direction not in item["directions"]:
                item["directions"].append(direction)
            if len(item["directions"]) > 1:
                item["direction"] = "both"
            if label not in item["edge_labels"]:
                item["edge_labels"].append(label)
    boundary_stubs = sorted(boundary_stub_map.values(), key=lambda item: (item["direction"], item["trust_boundary"], item["label"]))
    return {"cluster": cluster, "nodes": member_nodes, "edges": internal_edges, "boundary_stubs": boundary_stubs}
