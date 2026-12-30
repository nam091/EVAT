from __future__ import annotations

from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.engines.attack_simulator import cluster_choke_points, cluster_level_paths, simulate_attack_paths
from app.engines.clustering import (
    build_subdiagram,
    compute_clusters,
    filter_report_view,
    lint_diagram,
    short_name,
)
from app.engines.dfd_overview import build_level0_overview
from app.models import Finding, FindingVerification, GraphEdge, GraphNode, Project

ALL_LAYERS = ("NETWORK", "APP_K8S", "AD")


def node_to_dict(node: GraphNode) -> dict[str, Any]:
    return {
        "id": str(node.id),
        "node_key": node.node_key,
        "layer": node.layer,
        "layers": sorted({str(x).upper() for x in (node.layers or []) if x} | {str(node.layer).upper()}),
        "manual_overrides": sorted(str(x) for x in (node.manual_overrides or []) if x),
        "merged_from_keys": sorted(str(x) for x in (node.merged_from_keys or []) if x),
        "kind": node.kind,
        "name": node.name,
        "role_tech": node.role_tech,
        "zone": node.zone,
        "trust_boundary": node.trust_boundary,
        "machine_segregation": node.machine_segregation,
        "source_domain": node.source_domain,
        "attributes": node.attributes or {},
    }


def edge_to_dict(edge: GraphEdge) -> dict[str, Any]:
    return {
        "id": str(edge.id),
        "edge_key": edge.edge_key,
        "layer": edge.layer,
        "source_key": edge.source_key,
        "target_key": edge.target_key,
        "kind": edge.kind,
        "protocol": edge.protocol,
        "port": edge.port,
        "label": edge.label,
        "provenance": edge.provenance,
        "status": edge.status,
        "is_boundary_crossing": edge.is_boundary_crossing,
        "has_tls": edge.has_tls,
        "has_auth": edge.has_auth,
        "attributes": edge.attributes or {},
    }


def finding_to_dict(finding: Finding) -> dict[str, Any]:
    return {
        "id": str(finding.id),
        "finding_ref_id": finding.finding_ref_id,
        "source_domain": finding.source_domain,
        "asset_key": finding.asset_key,
        "asset_name": finding.asset_name,
        "vuln_id": finding.vuln_id,
        "cve": finding.cve,
        "cwe": finding.cwe or [],
        "title": finding.title,
        "description": finding.description,
        "recommendation": finding.recommendation,
        "severity": finding.severity,
        "cvss_score": float(finding.cvss_score) if finding.cvss_score is not None else None,
        "cvss_vector": finding.cvss_vector,
        "port": finding.port,
        "protocol": finding.protocol,
        "stride_labels": finding.stride_labels or [],
        "stride_unmapped": finding.stride_unmapped,
        "structured_flags": finding.structured_flags or {},
        "evidence": finding.evidence or {},
        "required_evidence_hint": finding.required_evidence_hint,
        "is_active": finding.is_active,
        "created_at": finding.created_at.isoformat() if finding.created_at else None,
        "updated_at": finding.updated_at.isoformat() if finding.updated_at else None,
    }


def verification_to_dict(verification: FindingVerification) -> dict[str, Any]:
    return {
        "id": str(verification.id),
        "finding_ref_id": verification.finding_ref_id,
        "source_domain": verification.source_domain,
        "status": verification.status,
        "evidence_note": verification.evidence_note,
        "compensating_control_type": verification.compensating_control_type,
        "original_severity": verification.original_severity,
        "residual_severity": verification.residual_severity,
        "effective_exposure": verification.effective_exposure,
        "lateral_movement_warning": verification.lateral_movement_warning,
        "verified_by": str(verification.verified_by) if verification.verified_by else None,
        "created_at": verification.created_at.isoformat() if verification.created_at else None,
        "updated_at": verification.updated_at.isoformat() if verification.updated_at else None,
    }


def load_raw(session: Session, project: Project, *, include_inactive: bool = False) -> dict[str, Any]:
    nodes = [node_to_dict(n) for n in session.scalars(select(GraphNode).where(GraphNode.project_id == project.id).order_by(GraphNode.node_key))]
    edges = [edge_to_dict(e) for e in session.scalars(select(GraphEdge).where(GraphEdge.project_id == project.id).order_by(GraphEdge.edge_key))]
    finding_query = select(Finding).where(Finding.project_id == project.id)
    if not include_inactive:
        finding_query = finding_query.where(Finding.is_active.is_(True))
    findings = [finding_to_dict(f) for f in session.scalars(finding_query.order_by(Finding.finding_ref_id))]
    verifications = [verification_to_dict(v) for v in session.scalars(select(FindingVerification).where(FindingVerification.project_id == project.id))]
    return {"nodes": nodes, "edges": edges, "findings": findings, "verifications": verifications}


def analyze_project(
    session: Session,
    project: Project,
    *,
    layers: set[str] | None = None,
    view: str = "standard",
    raw: dict[str, Any] | None = None,
) -> dict[str, Any]:
    data = raw or load_raw(session, project)
    nodes, edges, findings, verifications = data["nodes"], data["edges"], data["findings"], data["verifications"]
    crown_roles = project.crown_jewel_roles or ["Database"]

    raw_sim = simulate_attack_paths(
        nodes=nodes,
        edges=edges,
        findings=findings,
        verifications=verifications,
        crown_jewel_roles=crown_roles,
    )
    raw_on_path = {key for path in raw_sim["paths"] for key in path["node_keys"]}
    exploited_keys = {str(f["asset_key"]) for path in raw_sim["paths"] for f in path.get("findings", []) if f.get("asset_key")}

    clusters_data = compute_clusters(
        nodes=nodes,
        edges=edges,
        findings=findings,
        verifications=verifications,
        on_attack_path_keys=raw_on_path,
        exploited_keys=exploited_keys,
        crown_jewel_roles=crown_roles,
        layers=None,
    )
    all_clusters = clusters_data["clusters"]
    all_edges = clusters_data["edges"]
    node_to_cluster = clusters_data["node_to_cluster"]
    cluster_by_id = {c["id"]: c for c in all_clusters}

    display_clusters = all_clusters
    display_edges = all_edges
    if layers:
        wanted = {layer.upper() for layer in layers}
        display_clusters = [
            c
            for c in display_clusters
            if {str(x).upper() for x in (c.get("layers") or [c["layer"]])} & wanted
        ]
        kept_ids = {c["id"] for c in display_clusters}
        display_edges = [e for e in display_edges if e["source"] in kept_ids and e["target"] in kept_ids]
    if view == "report":
        display_clusters, display_edges = filter_report_view(display_clusters, display_edges)

    hidden_zone_keys = clusters_data.get("hidden_zone_keys", set())
    paths = cluster_level_paths(raw_sim["paths"], node_to_cluster, cluster_by_id, skip_node_keys=hidden_zone_keys)
    choke_clusters = cluster_choke_points(raw_sim, node_to_cluster, cluster_by_id, skip_node_keys=hidden_zone_keys)
    lint = lint_diagram(display_clusters, display_edges)
    level0 = build_level0_overview(clusters=display_clusters, edges=display_edges, paths=paths)

    layer_counts = {"network": 0, "app_k8s": 0, "ad": 0}
    for node in nodes:
        key = str(node["layer"]).lower()
        if key in layer_counts:
            layer_counts[key] += 1

    boundaries = []
    boundary_map: dict[str, list[dict[str, Any]]] = {}
    for cluster in display_clusters:
        boundary_map.setdefault(str(cluster["trust_boundary"]), []).append(cluster)
    for name, members in sorted(boundary_map.items(), key=lambda item: (item[0].lower() != "external", item[0])):
        boundaries.append(
            {
                "name": name,
                "trust_boundary": name,
                "cluster_ids": [c["id"] for c in members],
                "layers": sorted({str(c["layer"]) for c in members}),
                "cluster_count": len(members),
                "member_count": sum(int(c["member_count"]) for c in members),
            }
        )

    return {
        "raw": data,
        "raw_sim": raw_sim,
        "raw_on_path": raw_on_path,
        "exploited_keys": exploited_keys,
        "hidden_zone_keys": hidden_zone_keys,
        "all_clusters": all_clusters,
        "all_edges": all_edges,
        "node_to_cluster": node_to_cluster,
        "cluster_by_id": cluster_by_id,
        "clusters": display_clusters,
        "edges": display_edges,
        "boundaries": boundaries,
        "paths": paths,
        "choke_points": choke_clusters,
        "lint": lint,
        "level0": level0,
        "layer_counts": layer_counts,
        "crown_roles": crown_roles,
    }


def build_graph_payload(session: Session, project: Project, *, layers: set[str] | None = None, view: str = "standard") -> dict[str, Any]:
    analysis = analyze_project(session, project, layers=layers, view=view)
    raw_sim = analysis["raw_sim"]
    return {
        "project": {
            "id": str(project.id),
            "name": project.name,
            "code": project.code,
            "status": project.status,
            "crown_jewel_roles": analysis["crown_roles"],
        },
        "view": view,
        "nodes": analysis["clusters"],
        "edges": analysis["edges"],
        "boundaries": analysis["boundaries"],
        "lint": analysis["lint"],
        "layers": analysis["layer_counts"],
        "level0": analysis["level0"],
        "topology_status": raw_sim["summary"].get("topology_status", "OK"),
        "attack_paths": {
            "paths": analysis["paths"],
            "choke_points": analysis["choke_points"],
            "summary": raw_sim["summary"],
        },
        "stats": {
            "raw_nodes": len(analysis["raw"]["nodes"]),
            "raw_edges": len(analysis["raw"]["edges"]),
            "clusters": len(analysis["clusters"]),
            "edges": len(analysis["edges"]),
            "active_findings": len(analysis["raw"]["findings"]),
            "outliers": sum(1 for c in analysis["clusters"] if c.get("outlier")),
            "crown_jewels": sum(1 for c in analysis["clusters"] if c.get("is_crown_jewel")),
            "attack_paths": len(analysis["paths"]),
            "level0_blocks": analysis["level0"]["stats"]["blocks"],
            "complex_blocks": analysis["level0"]["stats"]["complex_blocks"],
            "topology_status": raw_sim["summary"].get("topology_status", "OK"),
        },
    }


def build_subdiagram_payload(session: Session, project: Project, cluster_id: str) -> dict[str, Any] | None:
    analysis = analyze_project(session, project)
    raw = analysis["raw"]
    sub = build_subdiagram(
        cluster_id,
        analysis["all_clusters"],
        nodes=raw["nodes"],
        edges=raw["edges"],
        findings=raw["findings"],
        verifications=raw["verifications"],
        on_attack_path_keys=analysis["raw_on_path"],
        exploited_keys=analysis["exploited_keys"],
        crown_jewel_roles=analysis["crown_roles"],
    )
    if sub is None:
        return None
    return {
        "cluster": sub["cluster"],
        "nodes": sub["nodes"],
        "edges": sub["edges"],
        "boundary_stubs": sub.get("boundary_stubs", []),
        "attack_paths": {
            "paths": analysis["paths"],
            "choke_points": analysis["choke_points"],
            "summary": analysis["raw_sim"]["summary"],
        },
    }


def build_node_detail(session: Session, project: Project, node_key: str) -> dict[str, Any] | None:
    data = load_raw(session, project)
    node = next((n for n in data["nodes"] if n["node_key"] == node_key), None)
    if node is None:
        return None
    findings = [f for f in data["findings"] if f["asset_key"] == node_key]
    verif_by_ref = {v["finding_ref_id"]: v for v in data["verifications"]}
    for finding in findings:
        finding["verification"] = verif_by_ref.get(finding["finding_ref_id"])
    return {"node": node, "label": short_name(node["name"]), "findings": findings, "verification_by_ref": verif_by_ref}
