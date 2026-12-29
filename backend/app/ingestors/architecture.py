from __future__ import annotations

import json
from typing import Any

import yaml

from app.core.errors import ApiError
from app.engines.common import slug_token
from app.services.graph_store import IngestWriter

VALID_LAYERS = {"NETWORK", "APP_K8S", "AD"}
VALID_KINDS = {
    "EXTERNAL_ENTITY",
    "PROCESS",
    "DATA_STORE",
    "FIREWALL",
    "ROUTER",
    "SWITCH",
    "ZONE",
    "NETWORK",
    "HOST",
    "SERVICE",
    "INGRESS",
    "WORKLOAD",
    "NAMESPACE",
    "NODE",
    "DOMAIN",
    "USER",
    "GROUP",
    "COMPUTER",
    "OU",
}


def ingest_architecture(writer: IngestWriter, data: bytes, filename: str) -> dict[str, Any]:
    if not data or not data.strip():
        raise ApiError(422, "EMPTY_FILE", "Tệp kiến trúc rỗng.")
    text = data.decode("utf-8", errors="replace")
    if "{{" in text and "}}" in text:
        raise ApiError(422, "HELM_TEMPLATE_UNRENDERED", "Tệp chứa template chưa render ({{ ... }}).")
    stripped = text.lstrip()
    try:
        parsed = json.loads(text) if stripped.startswith(("{", "[")) else yaml.safe_load(text)
    except (json.JSONDecodeError, yaml.YAMLError) as exc:
        raise ApiError(422, "INVALID_YAML", "Không thể phân tích template kiến trúc (YAML/JSON).") from exc
    if not isinstance(parsed, dict):
        raise ApiError(422, "INVALID_ARCHITECTURE", "Template kiến trúc phải là đối tượng YAML/JSON.")
    raw_nodes = parsed.get("nodes") or parsed.get("components") or []
    raw_edges = parsed.get("edges") or parsed.get("flows") or []
    if not isinstance(raw_nodes, list) or not raw_nodes:
        raise ApiError(422, "INVALID_ARCHITECTURE", "Template kiến trúc cần danh sách `nodes` (hoặc `components`).")
    writer.batch.source_mode = "ARCHITECTURE"
    key_by_ref: dict[str, str] = {}
    created = 0
    for index, node in enumerate(raw_nodes):
        if not isinstance(node, dict):
            continue
        name = str(node.get("name") or node.get("key") or node.get("id") or f"node-{index + 1}")
        ref = str(node.get("key") or node.get("id") or name)
        layer = str(node.get("layer") or "NETWORK").upper()
        if layer not in VALID_LAYERS:
            layer = "NETWORK"
        kind = str(node.get("kind") or "PROCESS").upper()
        if kind not in VALID_KINDS:
            kind = "PROCESS"
        external = bool(node.get("external")) or kind == "EXTERNAL_ENTITY"
        boundary = str(node.get("trust_boundary") or node.get("zone") or ("External" if external else "Internal"))
        attrs: dict[str, Any] = dict(node.get("attributes") or {})
        identifiers = list(attrs.get("identifiers") or [])
        if node.get("ip"):
            identifiers.append({"type": "ip", "value": str(node["ip"])})
            attrs.setdefault("ips", [str(node["ip"])])
        if node.get("fqdn"):
            identifiers.append({"type": "fqdn", "value": str(node["fqdn"]).lower()})
        if node.get("hostname"):
            identifiers.append({"type": "hostname", "value": str(node["hostname"]).lower()})
        if node.get("namespace") and node.get("service_name"):
            identifiers.append({"type": "namespace_service", "value": f"{node['namespace']}/{node['service_name']}".lower()})
        attrs["identifiers"] = identifiers
        if external:
            attrs["is_external"] = True
        if node.get("crown_jewel"):
            attrs["is_crown_jewel"] = True
            attrs["crown_jewel_reason"] = str(node.get("crown_jewel_reason") or "Khai báo trong template kiến trúc")
        for flag in ("privileged", "host_network", "host_path", "exposed_admin_port", "any_any", "dcsync", "cleartext_secret", "critical_cve"):
            if node.get(flag) is True:
                attrs[flag] = True
        node_key = writer.upsert_node(
            {
                "node_key": f"arch:{slug_token(ref)}",
                "layer": layer,
                "kind": kind,
                "name": name,
                "role_tech": str(node.get("role_tech") or node.get("role") or kind.title()),
                "zone": str(node.get("zone") or boundary),
                "trust_boundary": boundary,
                "machine_segregation": str(node.get("machine_segregation") or ("EXTERNAL" if external else "INTERNAL")).upper(),
                "source_domain": "ARCH",
                "attributes": attrs,
            }
        )
        key_by_ref[ref] = node_key
        key_by_ref[name] = node_key
        created += 1

    edge_count = 0
    for edge in raw_edges:
        if not isinstance(edge, dict):
            continue
        src_ref = str(edge.get("source") or edge.get("from") or "")
        dst_ref = str(edge.get("target") or edge.get("to") or "")
        src_key = key_by_ref.get(src_ref) or (src_ref if src_ref in writer.nodes else None)
        dst_key = key_by_ref.get(dst_ref) or (dst_ref if dst_ref in writer.nodes else None)
        if not src_key or not dst_key:
            raise ApiError(422, "INVALID_ARCHITECTURE", f"Luồng tham chiếu node không tồn tại: {src_ref} → {dst_ref}.")
        protocol = str(edge.get("protocol") or "tcp").lower()
        port = edge.get("port")
        try:
            port_int = int(port) if port is not None else None
        except (TypeError, ValueError):
            port_int = None
        label = str(edge.get("label") or (f"{protocol.upper()}/{port_int}" if port_int else protocol.upper()))
        provenance = str(edge.get("provenance") or "OBSERVED").upper()
        result = writer.upsert_edge(
            {
                "source_key": src_key,
                "target_key": dst_key,
                "layer": str(edge.get("layer") or "").upper() or None,
                "kind": str(edge.get("kind") or "FLOW").upper(),
                "protocol": protocol,
                "port": port_int,
                "label": label,
                "provenance": provenance if provenance in {"OBSERVED", "INFERRED"} else "OBSERVED",
                "has_tls": bool(edge.get("has_tls")),
                "has_auth": bool(edge.get("has_auth")),
                "attributes": dict(edge.get("attributes") or {}),
            }
        )
        if result:
            edge_count += 1
    return {"source_mode": "ARCHITECTURE", "nodes": created, "edges": edge_count}


def detect(data: bytes, filename: str) -> bool:
    import re

    text = (data or b"")[:4000].decode("utf-8", errors="ignore")
    return bool(re.search(r"(?m)^(nodes|components):", text)) or ('"nodes"' in text and '"apiVersion"' not in text)


def ingest(data: bytes, filename: str, writer) -> dict[str, Any]:
    return ingest_architecture(writer, data, filename)
