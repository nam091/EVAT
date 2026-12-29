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
    if on_attack_path:
        reasons.append("ON_ATTACK_PATH")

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


def compute_clusters(
    *,
    nodes: list[dict[str, Any]],
    edges: list[dict[str, Any]],
    findings: list[dict[str, Any]],
    verifications: list[dict[str, Any]],
    on_attack_path_keys: set[str] | None = None,
    crown_jewel_roles: Iterable[str] | None = None,
    layers: set[str] | None = None,
) -> dict[str, Any]:
    """Security-Equivalence Clustering + Outlier Breakout (deterministic, Shostack)."""
    on_attack_path_keys = on_attack_path_keys or set()
    crown_roles = list(crown_jewel_roles or ["Database"])
    filtered_nodes = [n for n in nodes if not layers or str(n.get("layer", "")).upper() in layers]
    node_by_key = {str(n["node_key"]): n for n in filtered_nodes}
    active_by_asset, verif_by_ref, active_findings = finding_overlay_maps(findings, verifications)

    risks: dict[str, dict[str, Any]] = {}
    for node in filtered_nodes:
        key = str(node["node_key"])
        risks[key] = node_risk_profile(
            node,
            active_by_asset.get(key, []),
            verif_by_ref,
            key in on_attack_path_keys,
            crown_roles,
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
                risk["risk_profile_hash"],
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
        cluster = {
            "id": cluster_id,
            "key": cluster_id,
            "cluster_id": cluster_id,
            "label": label,
            "name": label,
            "display_name": display_name,
            "kind": _majority([str(n.get("kind", "")) for n in member_nodes], "PROCESS"),
            "layer": _majority([str(n.get("layer", "")) for n in member_nodes], "NETWORK"),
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

    edge_groups: dict[tuple, list[dict[str, Any]]] = defaultdict(list)
    for edge in edges:
        if str(edge.get("status", "ACTIVE")).upper() == "DISMISSED":
            continue
        src_key, dst_key = str(edge.get("source_key")), str(edge.get("target_key"))
        if src_key not in node_to_cluster or dst_key not in node_to_cluster:
            continue
        src_cluster, dst_cluster = node_to_cluster[src_key], node_to_cluster[dst_key]
        if src_cluster == dst_cluster:
            continue
        label = str(edge.get("label") or edge.get("kind") or "FLOW")
        provenance = str(edge.get("provenance") or "OBSERVED").upper()
        group_key = (src_cluster, dst_cluster, str(edge.get("kind") or "FLOW"), label, provenance)
        edge_groups[group_key].append(edge)

    cluster_edges: list[dict[str, Any]] = []
    for group_key, items in sorted(edge_groups.items(), key=lambda kv: tuple(str(x) for x in kv[0])):
        src_cluster, dst_cluster, kind, label, provenance = group_key
        any_observed = any(str(e.get("provenance", "")).upper() == "OBSERVED" for e in items)
        effective_provenance = "OBSERVED" if any_observed else "INFERRED"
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
            "layers": sorted({str(c["layer"]) for c in members}),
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
    crown_jewel_roles: Iterable[str] | None = None,
) -> dict[str, Any] | None:
    cluster = next((c for c in clusters if c["id"] == cluster_id or c["key"] == cluster_id), None)
    if cluster is None:
        return None
    on_attack_path_keys = on_attack_path_keys or set()
    crown_roles = list(crown_jewel_roles or ["Database"])
    member_keys = set(cluster["member_keys"])
    node_by_key = {str(n["node_key"]): n for n in nodes if str(n["node_key"]) in member_keys}
    active_by_asset, verif_by_ref, _ = finding_overlay_maps(findings, verifications)

    member_nodes: list[dict[str, Any]] = []
    for key in sorted(member_keys):
        node = node_by_key.get(key)
        if not node:
            continue
        risk = node_risk_profile(node, active_by_asset.get(key, []), verif_by_ref, key in on_attack_path_keys, crown_roles)
        member_nodes.append(
            {
                "id": key,
                "key": key,
                "node_key": key,
                "label": short_name(str(node.get("name") or key)),
                "name": str(node.get("name") or key),
                "kind": str(node.get("kind", "")),
                "layer": str(node.get("layer", "")),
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
    return {"cluster": cluster, "nodes": member_nodes, "edges": internal_edges}
