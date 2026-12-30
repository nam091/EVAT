from __future__ import annotations

from collections import defaultdict
from typing import Any

from app.engines.common import canonical_hash, max_severity

FLOW_EXCLUDED_KINDS = frozenset({"CONTAINS"})


def _internal_flow_groups(clusters: list[dict[str, Any]], edges: list[dict[str, Any]]) -> set[str]:
    by_boundary: dict[str, set[str]] = defaultdict(set)
    for cluster in clusters:
        by_boundary[str(cluster.get("trust_boundary") or "")].add(str(cluster["id"]))
    internal: set[str] = set()
    for edge in edges:
        if str(edge.get("kind") or "FLOW").upper() in FLOW_EXCLUDED_KINDS:
            continue
        src, dst = str(edge.get("source")), str(edge.get("target"))
        if src == dst:
            continue
        for boundary, members in by_boundary.items():
            if src in members and dst in members:
                internal.add(boundary)
                break
    return internal


def build_level0_overview(
    *,
    clusters: list[dict[str, Any]],
    edges: list[dict[str, Any]],
    paths: list[dict[str, Any]],
) -> dict[str, Any]:
    """Collapse equivalent clusters and complex trust boundaries into Level-0 blocks.

    Deterministic: groups complex Trust Boundaries with >=4 child clusters or internal flows into a single
    Complex Process block; other clusters stay as blocks. Only cross-block flows are kept at Level 0.
    """
    by_boundary: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for cluster in sorted(clusters, key=lambda c: str(c["id"])):
        by_boundary[str(cluster.get("trust_boundary") or "Internal")].append(cluster)
    internal_boundaries = _internal_flow_groups(clusters, edges)

    complex_boundaries = {
        boundary
        for boundary, members in by_boundary.items()
        if len(members) >= 4 or (len(members) >= 2 and boundary in internal_boundaries)
    }

    cluster_by_id = {str(c["id"]): c for c in clusters}
    block_id_by_cluster: dict[str, str] = {}
    block_by_id: dict[str, dict[str, Any]] = {}
    path_cluster_sequences: list[list[str]] = [
        [str(k) for k in path.get("cluster_keys", []) if str(k)] for path in paths
    ]

    def path_count_for_cluster(cluster_id: str) -> int:
        count = 0
        for seq in path_cluster_sequences:
            if cluster_id in seq:
                count += 1
        return count

    for boundary, members in sorted(by_boundary.items(), key=lambda item: (item[0].lower() != "external", item[0])):
        member_ids = [str(c["id"]) for c in members]
        if boundary in complex_boundaries:
            block_id = "cx:" + canonical_hash(["level0", boundary], 12)
            for cid in member_ids:
                block_id_by_cluster[cid] = block_id
            severities = [str(c.get("severity") or "NONE") for c in members]
            original = [str(c.get("original_max_severity") or c.get("original_severity") or "NONE") for c in members]
            member_count = sum(int(c.get("member_count") or 1) for c in members)
            flags = sorted({flag for c in members for flag in (c.get("flags") or [])})
            reasons = sorted({reason for c in members for reason in (c.get("outlier_reasons") or [])})
            layers = sorted({str(layer) for c in members for layer in (c.get("layers") or [c.get("layer")]) if layer})
            member_keys = sorted({str(k) for c in members for k in (c.get("member_keys") or []) if k})
            attack_path_count = sum(1 for seq in path_cluster_sequences if any(cid in seq for cid in member_ids))
            members_flat = [
                member
                for c in members
                for member in (c.get("members") or [])
            ]
            block = {
                "id": block_id,
                "key": block_id,
                "cluster_id": block_id,
                "label": boundary,
                "name": boundary,
                "display_name": boundary,
                "kind": "PROCESS",
                "layer": members[0].get("layer") if len({str(c.get("layer")) for c in members}) == 1 else "NETWORK",
                "layers": layers,
                "role_tech": "Phân hệ",
                "trust_boundary": boundary,
                "zone": boundary,
                "machine_segregation": members[0].get("machine_segregation") or "INTERNAL",
                "member_count": member_count,
                "member_keys": member_keys,
                "members": members_flat,
                "child_cluster_count": len(members),
                "cluster_ids": member_ids,
                "severity": max_severity(severities),
                "residual_max_severity": max_severity(severities),
                "original_max_severity": max_severity(original),
                "finding_count": sum(int(c.get("finding_count") or 0) for c in members),
                "flags": flags,
                "outlier": any(bool(c.get("outlier")) for c in members),
                "outlier_reasons": reasons,
                "is_crown_jewel": any(bool(c.get("is_crown_jewel")) for c in members),
                "on_attack_path": any(bool(c.get("on_attack_path")) for c in members),
                "attack_path_count": attack_path_count,
                "is_cluster": True,
                "is_complex": True,
                "has_subdiagram": True,
                "subdiagram_kind": "complex",
                "is_external": any(bool(c.get("is_external")) for c in members),
                "manual_overrides": sorted({str(x) for c in members for x in (c.get("manual_overrides") or []) if x}),
                "merged_from_keys": sorted({str(x) for c in members for x in (c.get("merged_from_keys") or []) if x}),
                "risk_profile_hash": canonical_hash(["complex", boundary, [c.get("risk_profile_hash") for c in members]], 16),
                "attributes": {
                    "namespace": boundary,
                    "ips": sorted({ip for c in members for ip in ((c.get("attributes") or {}).get("ips") or [])}),
                    "exposed_ports": sorted({int(p) for c in members for p in ((c.get("attributes") or {}).get("exposed_ports") or [])}),
                    "complex_process": True,
                    "child_cluster_ids": member_ids,
                },
            }
            block_by_id[block_id] = block
        else:
            for c in members:
                cid = str(c["id"])
                block_id_by_cluster[cid] = cid
                attack_count = path_count_for_cluster(cid)
                has_sub = bool(c.get("is_cluster")) or int(c.get("member_count") or 1) > 1
                block = {
                    **c,
                    "attack_path_count": attack_count,
                    "is_complex": False,
                    "has_subdiagram": has_sub,
                    "subdiagram_kind": "cluster" if has_sub else None,
                    "cluster_ids": [cid],
                }
                block_by_id[cid] = block

    # Aggregate cross-block edges deterministically.
    edge_groups: dict[tuple[str, str, str, str, str], list[dict[str, Any]]] = defaultdict(list)
    for edge in edges:
        src_cluster = str(edge.get("source"))
        dst_cluster = str(edge.get("target"))
        src_block = block_id_by_cluster.get(src_cluster)
        dst_block = block_id_by_cluster.get(dst_cluster)
        if not src_block or not dst_block or src_block == dst_block:
            continue
        kind = str(edge.get("kind") or "FLOW")
        if kind.upper() in FLOW_EXCLUDED_KINDS:
            continue
        label = str(edge.get("label") or kind)
        provenance = str(edge.get("provenance") or "OBSERVED").upper()
        edge_groups[(src_block, dst_block, kind, label, provenance)].append(edge)

    block_sequences: list[list[str]] = []
    for seq in path_cluster_sequences:
        collapsed: list[str] = []
        for cid in seq:
            bid = block_id_by_cluster.get(cid)
            if bid and (not collapsed or collapsed[-1] != bid):
                collapsed.append(bid)
        block_sequences.append(collapsed)

    level0_edges: list[dict[str, Any]] = []
    for (src_block, dst_block, kind, label, provenance), items in sorted(edge_groups.items()):
        edge_id = "l0e:" + canonical_hash([src_block, dst_block, kind, label, provenance], 12)
        path_count = sum(1 for seq in block_sequences if any(seq[i] == src_block and seq[i + 1] == dst_block for i in range(len(seq) - 1)))
        level0_edges.append(
            {
                "id": edge_id,
                "key": edge_id,
                "edge_key": edge_id,
                "source": src_block,
                "target": dst_block,
                "source_key": src_block,
                "target_key": dst_block,
                "kind": kind,
                "layer": items[0].get("layer") if len({str(e.get("layer")) for e in items}) == 1 else "NETWORK",
                "label": label,
                "protocol": items[0].get("protocol"),
                "port": items[0].get("port"),
                "provenance": provenance,
                "status": "CONFIRMED" if any(str(e.get("status", "")).upper() == "CONFIRMED" for e in items) else "ACTIVE",
                "is_boundary_crossing": True,
                "has_tls": all(bool(e.get("has_tls")) for e in items),
                "has_auth": all(bool(e.get("has_auth")) for e in items),
                "count": len(items),
                "attack_path_count": path_count,
                "on_attack_path": path_count > 0,
                "cluster_edge_ids": sorted({str(e.get("id")) for e in items if e.get("id")}),
                "raw_edge_keys": sorted({str(k) for e in items for k in (e.get("raw_edge_keys") or []) if k}),
                "attributes": {"raw_count": len(items)},
            }
        )

    nodes = [block_by_id[bid] for bid in sorted(block_by_id, key=lambda bid: (str(block_by_id[bid].get("trust_boundary") or "").lower() != "external", str(block_by_id[bid].get("trust_boundary") or ""), str(block_by_id[bid].get("label") or ""), bid))]
    complex_blocks = [
        {
            "id": block["id"],
            "label": block["label"],
            "trust_boundary": block["trust_boundary"],
            "cluster_ids": block["cluster_ids"],
            "member_count": block["member_count"],
            "child_cluster_count": block["child_cluster_count"],
            "attack_path_count": block["attack_path_count"],
            "severity": block["severity"],
        }
        for block in nodes
        if block.get("is_complex")
    ]
    boundaries_by_name: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for block in nodes:
        boundaries_by_name[str(block.get("trust_boundary") or "Khác")].append(block)
    boundaries = []
    for name, members in sorted(
        boundaries_by_name.items(),
        key=lambda item: (item[0].strip().lower() != "external", item[0].lower()),
    ):
        boundaries.append(
            {
                "name": name,
                "trust_boundary": name,
                "cluster_ids": [str(block["id"]) for block in members],
                "layers": sorted({str(layer) for block in members for layer in (block.get("layers") or [block.get("layer")]) if layer}),
                "cluster_count": len(members),
                "member_count": sum(int(block.get("member_count") or 1) for block in members),
            }
        )
    return {
        "nodes": nodes,
        "edges": level0_edges,
        "boundaries": boundaries,
        "frameless": False,
        "complex_blocks": complex_blocks,
        "stats": {
            "blocks": len(nodes),
            "complex_blocks": len(complex_blocks),
            "clusters_collapsed": len(clusters),
            "edges": len(level0_edges),
            "attack_paths": len(paths),
        },
    }
