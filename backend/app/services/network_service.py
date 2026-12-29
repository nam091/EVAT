from __future__ import annotations

import ipaddress
from typing import Any
from uuid import UUID, uuid4

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.engines.network_simulator import simulate_network, summarize_network
from app.ingestors.network_config import NetworkIngestError, parse_network_files
from app.models import Asset, NetLink, NetNode
from app.schemas.network import NetworkSimulateRequest

_MATCH_KEYS = (
    "hostname",
    "hostnames",
    "fqdn",
    "fqdns",
    "dns_name",
    "dns_names",
    "ip",
    "ip_address",
    "ip_addresses",
    "management_ip",
    "mgmt_ip",
    "public_ip",
    "private_ip",
    "computer_name",
    "computer_names",
    "asset_name",
    "name",
    "k8s_workload",
)


def _normalize_match_name(value: Any) -> str:
    text = str(value or "").strip().lower().rstrip(".")
    if text.endswith("$"):
        text = text[:-1]
    if "://" in text:
        text = text.split("://", 1)[1]
    if "/" in text and not text.startswith("/"):
        text = text.split("/", 1)[0]
    return text


def _asset_match_names(asset: Asset) -> set[str]:
    names: set[str] = set()
    candidates: list[Any] = [asset.asset_key]
    selectors = asset.selectors if isinstance(asset.selectors, dict) else {}
    for key in _MATCH_KEYS:
        value = selectors.get(key)
        if isinstance(value, str):
            candidates.append(value)
        elif isinstance(value, list):
            candidates.extend(value)
    for candidate in candidates:
        normalized = _normalize_match_name(candidate)
        if not normalized:
            continue
        names.add(normalized)
        if "." in normalized:
            names.add(normalized.split(".", 1)[0])
    return names


def _node_match_names(node: NetNode) -> set[str]:
    names: set[str] = set()
    props = node.properties if isinstance(node.properties, dict) else {}
    candidates: list[Any] = [node.name, node.node_key]
    for key in _MATCH_KEYS:
        value = props.get(key)
        if isinstance(value, str):
            candidates.append(value)
        elif isinstance(value, list):
            candidates.extend(value)
    selectors = props.get("selectors")
    if isinstance(selectors, dict):
        for value in selectors.values():
            if isinstance(value, str):
                candidates.append(value)
            elif isinstance(value, list):
                candidates.extend(value)
    elif isinstance(selectors, list):
        candidates.extend(selectors)
    for candidate in candidates:
        normalized = _normalize_match_name(candidate)
        if not normalized:
            continue
        names.add(normalized)
        if "." in normalized:
            names.add(normalized.split(".", 1)[0])
    return names


def _bridge_assets(session: Session, project_id: UUID, nodes: list[NetNode]) -> int:
    assets = list(session.scalars(select(Asset).where(Asset.project_id == project_id).order_by(Asset.asset_key)).all())
    asset_by_id = {asset.asset_id: asset for asset in assets}
    asset_by_name: dict[str, Asset] = {}
    asset_ips: list[tuple[ipaddress.IPv4Address | ipaddress.IPv6Address, Asset]] = []
    for asset in assets:
        for name in sorted(_asset_match_names(asset)):
            asset_by_name.setdefault(name, asset)
            try:
                asset_ips.append((ipaddress.ip_address(name), asset))
            except ValueError:
                pass
    linked = 0
    for node in nodes:
        if node.node_type == "WAN_INTERNET" or node.node_key.startswith("wan:"):
            node.linked_asset_id = None
            continue
        match: Asset | None = None
        for name in sorted(_node_match_names(node)):
            candidate = asset_by_name.get(name)
            if candidate is not None:
                match = candidate
                break
        if match is None and node.cidr:
            try:
                network = ipaddress.ip_network(node.cidr, strict=False)
                for ip, asset in asset_ips:
                    if ip in network:
                        match = asset
                        break
            except ValueError:
                pass
        if match is not None:
            node.linked_asset_id = match.asset_id
        elif node.linked_asset_id not in asset_by_id:
            node.linked_asset_id = None
        if node.linked_asset_id is not None:
            linked += 1
    return linked


def _node_dict(node: NetNode) -> dict[str, Any]:
    return {
        "node_key": node.node_key,
        "vendor": node.vendor,
        "node_type": node.node_type,
        "zone_tier": node.zone_tier,
        "name": node.name,
        "cidr": node.cidr,
        "vlan_id": node.vlan_id,
        "is_entry": node.is_entry,
        "is_crown_jewel": node.is_crown_jewel,
        "properties": node.properties or {},
        "linked_asset_id": str(node.linked_asset_id) if node.linked_asset_id else None,
    }


def _link_dict(link: NetLink) -> dict[str, Any]:
    return {
        "source_key": link.source_key,
        "target_key": link.target_key,
        "edge_type": link.edge_type,
        "properties": link.properties or {},
    }


def load_network_graph(session: Session, project_id: UUID) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    nodes = list(
        session.scalars(select(NetNode).where(NetNode.project_id == project_id).order_by(NetNode.node_key)).all()
    )
    links = list(
        session.scalars(
            select(NetLink)
            .where(NetLink.project_id == project_id)
            .order_by(NetLink.source_key, NetLink.target_key, NetLink.edge_type)
        ).all()
    )
    return [_node_dict(item) for item in nodes], [_link_dict(item) for item in links]


def ingest_network_files(
    session: Session,
    *,
    tenant_id: str,
    project_id: UUID,
    files: list[tuple[str, bytes]],
) -> dict[str, Any]:
    graph = parse_network_files(files)
    parsed_nodes = {item.node_key: item for item in graph.nodes}
    existing_nodes = {
        item.node_key: item
        for item in session.scalars(select(NetNode).where(NetNode.project_id == project_id)).all()
    }
    created_nodes = 0
    updated_nodes = 0
    unchanged_nodes = 0
    for node_key in sorted(parsed_nodes):
        parsed = parsed_nodes[node_key]
        current = existing_nodes.get(node_key)
        if current is None:
            current = NetNode(
                id=uuid4(),
                tenant_id=tenant_id,
                project_id=project_id,
                node_key=parsed.node_key,
                vendor=parsed.vendor,
                node_type=parsed.node_type,
                zone_tier=parsed.zone_tier,
                name=parsed.name,
                cidr=parsed.cidr,
                vlan_id=parsed.vlan_id,
                is_entry=parsed.is_entry,
                is_crown_jewel=parsed.is_crown_jewel,
                properties=parsed.properties,
            )
            session.add(current)
            existing_nodes[node_key] = current
            created_nodes += 1
            continue
        changed = (
            current.vendor != parsed.vendor
            or current.node_type != parsed.node_type
            or current.zone_tier != parsed.zone_tier
            or current.name != parsed.name
            or current.cidr != parsed.cidr
            or current.vlan_id != parsed.vlan_id
            or current.is_entry != parsed.is_entry
            or current.is_crown_jewel != parsed.is_crown_jewel
            or (current.properties or {}) != parsed.properties
        )
        if changed:
            current.vendor = parsed.vendor
            current.node_type = parsed.node_type
            current.zone_tier = parsed.zone_tier
            current.name = parsed.name
            current.cidr = parsed.cidr
            current.vlan_id = parsed.vlan_id
            current.is_entry = parsed.is_entry
            current.is_crown_jewel = parsed.is_crown_jewel
            current.properties = parsed.properties
            updated_nodes += 1
        else:
            unchanged_nodes += 1
    session.flush()

    all_nodes = list(session.scalars(select(NetNode).where(NetNode.project_id == project_id)).all())
    linked_assets = _bridge_assets(session, project_id, all_nodes)
    session.flush()
    node_keys = {item.node_key for item in all_nodes}

    existing_links = {
        (item.source_key, item.target_key, item.edge_type): item
        for item in session.scalars(select(NetLink).where(NetLink.project_id == project_id)).all()
    }
    created_links = 0
    updated_links = 0
    unchanged_links = 0
    skipped_missing = 0
    for parsed in graph.links:
        if parsed.source_key not in node_keys or parsed.target_key not in node_keys:
            skipped_missing += 1
            continue
        key = (parsed.source_key, parsed.target_key, parsed.edge_type)
        current = existing_links.get(key)
        if current is None:
            current = NetLink(
                id=uuid4(),
                tenant_id=tenant_id,
                project_id=project_id,
                source_key=parsed.source_key,
                target_key=parsed.target_key,
                edge_type=parsed.edge_type,
                properties=parsed.properties,
            )
            session.add(current)
            existing_links[key] = current
            created_links += 1
            continue
        if (current.properties or {}) != parsed.properties:
            current.properties = parsed.properties
            updated_links += 1
        else:
            unchanged_links += 1
    session.flush()

    all_links = list(session.scalars(select(NetLink).where(NetLink.project_id == project_id)).all())
    by_vendor: dict[str, int] = {}
    by_type: dict[str, int] = {}
    by_zone: dict[str, int] = {}
    for node in all_nodes:
        by_vendor[node.vendor] = by_vendor.get(node.vendor, 0) + 1
        by_type[node.node_type] = by_type.get(node.node_type, 0) + 1
        by_zone[node.zone_tier] = by_zone.get(node.zone_tier, 0) + 1
    return {
        "files": len(graph.files),
        "file_names": graph.files,
        "records": graph.records,
        "formats": graph.formats,
        "nodes": {
            "created": created_nodes,
            "updated": updated_nodes,
            "unchanged": unchanged_nodes,
            "total": len(all_nodes),
        },
        "links": {
            "created": created_links,
            "updated": updated_links,
            "unchanged": unchanged_links,
            "total": len(all_links),
        },
        "skipped_links": graph.skipped_links + skipped_missing,
        "secret_fields": graph.secret_fields,
        "linked_assets": linked_assets,
        "by_vendor": dict(sorted(by_vendor.items())),
        "by_type": dict(sorted(by_type.items())),
        "by_zone_tier": dict(sorted(by_zone.items())),
        "entry_points": sum(1 for node in all_nodes if node.is_entry),
        "crown_jewels": sum(1 for node in all_nodes if node.is_crown_jewel),
    }


def get_network_summary(session: Session, project_id: UUID, *, include_graph: bool = False) -> dict[str, Any]:
    nodes, links = load_network_graph(session, project_id)
    result = summarize_network(nodes, links)
    result["project_id"] = str(project_id)
    if include_graph:
        result["graph"] = {"nodes": nodes, "links": links}
    return result


def simulate_network_for_project(
    session: Session,
    project_id: UUID,
    payload: NetworkSimulateRequest,
) -> dict[str, Any]:
    nodes, links = load_network_graph(session, project_id)
    entry_keys = list(payload.entry_keys or []) + list(payload.entry_nodes or [])
    result = simulate_network(
        nodes,
        links,
        entry_keys=entry_keys or None,
        what_if_overrides=payload.what_if_overrides,
    )
    result["project_id"] = str(project_id)
    return result


__all__ = [
    "NetworkIngestError",
    "get_network_summary",
    "ingest_network_files",
    "load_network_graph",
    "simulate_network_for_project",
]
