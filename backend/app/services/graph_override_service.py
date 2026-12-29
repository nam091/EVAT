from __future__ import annotations

from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.errors import ApiError
from app.engines.common import canonical_hash
from app.engines.entity_resolution import merge_attributes
from app.models import Finding, GraphEdge, GraphNode, Project, User
from app.services.analysis_service import edge_to_dict, node_to_dict
from app.services.audit_service import write_audit
from app.services.ingest_service import ensure_project_writable

STRUCTURAL_EDGE_KINDS = frozenset({"CONTAINS", "BRIDGE", "MEMBER_OF", "JOINED_DOMAIN"})
OVERRIDE_FIELDS = ("is_crown_jewel", "trust_boundary", "zone")


def _node(session: Session, project: Project, node_key: str) -> GraphNode:
    node = session.scalar(select(GraphNode).where(GraphNode.project_id == project.id, GraphNode.node_key == node_key))
    if node is None:
        raise ApiError(404, "NODE_NOT_FOUND", "Không tìm thấy thành phần trong đồ thị.")
    return node


def _recompute_incident_boundaries(session: Session, project: Project, node_key: str) -> int:
    nodes = {
        n.node_key: n
        for n in session.scalars(select(GraphNode).where(GraphNode.project_id == project.id))
    }
    edges = session.scalars(
        select(GraphEdge).where(
            GraphEdge.project_id == project.id,
            (GraphEdge.source_key == node_key) | (GraphEdge.target_key == node_key),
        )
    ).all()
    changed = 0
    for edge in edges:
        if str(edge.kind).upper() in STRUCTURAL_EDGE_KINDS:
            edge.is_boundary_crossing = False
            continue
        src = nodes.get(edge.source_key)
        dst = nodes.get(edge.target_key)
        if src is None or dst is None:
            continue
        boundary = src.trust_boundary != dst.trust_boundary
        if edge.is_boundary_crossing != boundary:
            edge.is_boundary_crossing = boundary
            changed += 1
    return changed


def override_node(session: Session, project: Project, user: User, node_key: str, payload: dict[str, Any]) -> dict[str, Any]:
    """Manual override thực chiến: Crown Jewel và Trust Boundary/Zone (không tạo/xóa node)."""
    ensure_project_writable(project, user)
    node = _node(session, project, node_key)
    allowed = {"is_crown_jewel", "crown_jewel_reason", "trust_boundary", "zone"}
    unknown = sorted(set(payload.keys()) - allowed)
    if unknown:
        raise ApiError(422, "INVALID_OVERRIDE_FIELDS", "Chỉ hỗ trợ override Crown Jewel và Trust Boundary/Zone; trường không hợp lệ: " + ", ".join(unknown))
    changes: list[str] = []
    overrides = list(node.manual_overrides or [])
    attrs = dict(node.attributes or {})
    if "is_crown_jewel" in payload and payload.get("is_crown_jewel") is not None:
        crown = bool(payload["is_crown_jewel"])
        attrs["is_crown_jewel"] = crown
        if crown:
            reason = str(payload.get("crown_jewel_reason") or attrs.get("crown_jewel_reason") or "Gắn thủ công (Manual Override)").strip()
            attrs["crown_jewel_reason"] = reason[:500]
        else:
            attrs.pop("crown_jewel_reason", None)
        if "is_crown_jewel" not in overrides:
            overrides.append("is_crown_jewel")
        changes.append("is_crown_jewel")
    if "trust_boundary" in payload and payload.get("trust_boundary") is not None:
        boundary = str(payload["trust_boundary"]).strip()
        if not boundary or len(boundary) > 120:
            raise ApiError(422, "INVALID_TRUST_BOUNDARY", "Trust Boundary cần từ 1 đến 120 ký tự.")
        node.trust_boundary = boundary
        if "trust_boundary" not in overrides:
            overrides.append("trust_boundary")
        changes.append("trust_boundary")
    if "zone" in payload and payload.get("zone") is not None:
        zone = str(payload["zone"]).strip()
        if not zone or len(zone) > 120:
            raise ApiError(422, "INVALID_ZONE", "Zone cần từ 1 đến 120 ký tự.")
        node.zone = zone
        attrs["zone_name"] = zone
        if "zone" not in overrides:
            overrides.append("zone")
        changes.append("zone")
    if not changes:
        raise ApiError(422, "NO_OVERRIDE_FIELDS", "Cần ít nhất một trường override: is_crown_jewel, trust_boundary hoặc zone.")
    node.attributes = attrs
    node.manual_overrides = sorted(set(overrides))
    session.flush()
    boundary_edges_updated = _recompute_incident_boundaries(session, project, node_key) if "trust_boundary" in changes else 0
    session.flush()
    write_audit(
        session,
        tenant_id=project.tenant_id,
        project_id=project.id,
        actor=user,
        action="graph.node_overridden",
        target_type="graph_node",
        target_id=node.node_key,
        detail={
            "changes": changes,
            "is_crown_jewel": attrs.get("is_crown_jewel"),
            "trust_boundary": node.trust_boundary,
            "zone": node.zone,
            "boundary_edges_updated": boundary_edges_updated,
        },
    )
    return node_to_dict(node)


def merge_nodes(session: Session, project: Project, user: User, payload: dict[str, Any]) -> dict[str, Any]:
    """Gộp 2 node bị tách nhầm; lưu merged_from_keys để re-ingest map về node đích."""
    ensure_project_writable(project, user)
    source_key = str(payload.get("source_key") or payload.get("from_key") or "").strip()
    target_key = str(payload.get("target_key") or payload.get("into_key") or "").strip()
    if not source_key or not target_key:
        raise ApiError(422, "INVALID_MERGE", "Cần source_key và target_key để gộp node.")
    if source_key == target_key:
        raise ApiError(422, "INVALID_MERGE", "Không thể gộp node vào chính nó.")
    source = _node(session, project, source_key)
    target = _node(session, project, target_key)

    moved_edges = 0
    merged_edges = 0
    removed_self_loops = 0
    incident = session.scalars(
        select(GraphEdge).where(
            GraphEdge.project_id == project.id,
            (GraphEdge.source_key == source_key) | (GraphEdge.target_key == source_key),
        )
    ).all()
    all_edges = {e.edge_key: e for e in session.scalars(select(GraphEdge).where(GraphEdge.project_id == project.id))}
    nodes_by_key = {
        n.node_key: n for n in session.scalars(select(GraphNode).where(GraphNode.project_id == project.id))
    }
    nodes_by_key[source_key] = target
    for edge in incident:
        new_src = target_key if edge.source_key == source_key else edge.source_key
        new_dst = target_key if edge.target_key == source_key else edge.target_key
        if new_src == new_dst:
            all_edges.pop(edge.edge_key, None)
            session.delete(edge)
            removed_self_loops += 1
            continue
        new_key = "e:" + canonical_hash([new_src, new_dst, edge.kind, edge.label], 20)
        existing = all_edges.get(new_key)
        if existing is not None and existing.id != edge.id:
            existing.provenance = "OBSERVED" if "OBSERVED" in {existing.provenance, edge.provenance} else "INFERRED"
            existing.is_boundary_crossing = bool(existing.is_boundary_crossing) or bool(edge.is_boundary_crossing)
            existing.has_tls = bool(existing.has_tls) or bool(edge.has_tls)
            existing.has_auth = bool(existing.has_auth) or bool(edge.has_auth)
            existing.attributes = {**(existing.attributes or {}), **(edge.attributes or {})}
            all_edges.pop(edge.edge_key, None)
            session.delete(edge)
            merged_edges += 1
            continue
        old_key = edge.edge_key
        all_edges.pop(old_key, None)
        edge.source_key = new_src
        edge.target_key = new_dst
        edge.edge_key = new_key
        if str(edge.kind).upper() not in STRUCTURAL_EDGE_KINDS:
            src_node = nodes_by_key.get(new_src)
            dst_node = nodes_by_key.get(new_dst)
            if src_node is not None and dst_node is not None:
                edge.is_boundary_crossing = src_node.trust_boundary != dst_node.trust_boundary
        else:
            edge.is_boundary_crossing = False
        all_edges[new_key] = edge
        moved_edges += 1
    session.flush()

    findings = session.scalars(
        select(Finding).where(Finding.project_id == project.id, Finding.asset_key == source_key)
    ).all()
    for finding in findings:
        finding.asset_key = target_key
        finding.asset_name = target.name
    moved_findings = len(findings)

    target_overrides = set(target.manual_overrides or [])
    source_overrides = set(source.manual_overrides or [])
    target_attrs = dict(target.attributes or {})
    source_attrs = dict(source.attributes or {})
    merged_attrs = merge_attributes(target_attrs, source_attrs)
    # If only the source had a locked override, carry its value; target's explicit override always wins.
    if "is_crown_jewel" in source_overrides and "is_crown_jewel" not in target_overrides:
        merged_attrs["is_crown_jewel"] = source_attrs.get("is_crown_jewel")
        if source_attrs.get("crown_jewel_reason") is not None:
            merged_attrs["crown_jewel_reason"] = source_attrs.get("crown_jewel_reason")
    if "trust_boundary" in source_overrides and "trust_boundary" not in target_overrides:
        target.trust_boundary = source.trust_boundary
    if "zone" in source_overrides and "zone" not in target_overrides:
        target.zone = source.zone
        if source_attrs.get("zone_name") is not None:
            merged_attrs["zone_name"] = source_attrs.get("zone_name")
    target.attributes = merged_attrs
    target_layers = {str(x).upper() for x in (target.layers or []) if x} | {str(x).upper() for x in (source.layers or []) if x}
    target_layers.add(str(target.layer).upper())
    target_layers.add(str(source.layer).upper())
    target.layers = sorted(target_layers)
    target.manual_overrides = sorted(target_overrides | source_overrides)
    target.merged_from_keys = sorted(
        set(target.merged_from_keys or [])
        | set(source.merged_from_keys or [])
        | {source_key}
    )
    if not target.role_tech and source.role_tech:
        target.role_tech = source.role_tech
    source_name = source.name
    session.delete(source)
    session.flush()
    # Recompute boundaries on edges touching target after possible trust_boundary carry-over.
    if "trust_boundary" in target.manual_overrides:
        _recompute_incident_boundaries(session, project, target_key)
        session.flush()
    write_audit(
        session,
        tenant_id=project.tenant_id,
        project_id=project.id,
        actor=user,
        action="graph.nodes_merged",
        target_type="graph_node",
        target_id=target_key,
        detail={
            "source_key": source_key,
            "source_name": source_name,
            "target_key": target_key,
            "target_name": target.name,
            "moved_edges": moved_edges,
            "merged_edges": merged_edges,
            "removed_self_loops": removed_self_loops,
            "moved_findings": moved_findings,
            "merged_from_keys": target.merged_from_keys,
        },
    )
    return {
        "merged": True,
        "source_key": source_key,
        "target_key": target_key,
        "moved_edges": moved_edges,
        "merged_edges": merged_edges,
        "removed_self_loops": removed_self_loops,
        "moved_findings": moved_findings,
        "merged_from_keys": target.merged_from_keys,
        "target": node_to_dict(target),
    }
