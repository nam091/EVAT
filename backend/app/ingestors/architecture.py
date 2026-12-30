from __future__ import annotations

import ipaddress
import json
import re
from functools import lru_cache
from pathlib import Path
from typing import Any

import yaml
from jsonschema import Draft202012Validator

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
KIND_ALIASES = {
    "DATABASE": "DATA_STORE",
    "API": "PROCESS",
    "CACHE": "DATA_STORE",
    "QUEUE": "PROCESS",
    "LOAD_BALANCER": "PROCESS",
}
K8S_KINDS = {"WORKLOAD", "NAMESPACE", "INGRESS", "SERVICE"}
AD_KINDS = {"DOMAIN", "USER", "GROUP", "COMPUTER", "OU"}
K8S_BOUNDARY_NAMES = {"app", "default", "kube-system"}
EXTERNAL_BOUNDARY_TOKENS = {"external", "internet", "wan", "untrusted", "outside"}
ARCH_SCHEMA_VERSION = "evat.arch.v1"
ARCH_ORIGINS = {"AI_EXTRACTED", "DIAGRAM_IMPORTED", "MANUAL_VERIFIED"}
EXTRACTED_ORIGINS = {"AI_EXTRACTED", "DIAGRAM_IMPORTED"}
EXTRACTED_WARNING = "Dữ liệu trích xuất từ sơ đồ — cần xác nhận thực tế"
_KNOWLEDGE_DIR = Path(__file__).resolve().parents[1] / "knowledge"


@lru_cache
def arch_schema() -> dict[str, Any]:
    return json.loads((_KNOWLEDGE_DIR / "evat-arch-v1.schema.json").read_text(encoding="utf-8"))


def _looks_like_v1(parsed: dict[str, Any]) -> bool:
    return any(key in parsed for key in ("schema_version", "origin", "trust_boundaries", "dataflows"))


def _field_path(parts: list[Any]) -> str:
    return "/" + "/".join(str(p) for p in parts) if parts else "/"


def _schema_errors(parsed: dict[str, Any]) -> list[dict[str, str]]:
    validator = Draft202012Validator(arch_schema())
    details: list[dict[str, str]] = []
    for error in validator.iter_errors(parsed):
        base_parts = [str(p) for p in error.absolute_path]
        if error.validator == "required":
            missing = re.findall(r"'([^']+)' is a required property", error.message)
            base = _field_path(base_parts)
            for prop in missing:
                path = f"{base.rstrip('/')}/{prop}" if base != "/" else f"/{prop}"
                details.append({"path": path, "message": f"Thiếu trường bắt buộc '{prop}'."})
        elif error.validator == "additionalProperties":
            unexpected = re.findall(r"'([^']+)' was unexpected", error.message)
            base = _field_path(base_parts)
            if unexpected:
                for prop in unexpected:
                    path = f"{base.rstrip('/')}/{prop}" if base != "/" else f"/{prop}"
                    details.append({"path": path, "message": f"Trường không được phép trong schema: '{prop}'."})
            else:
                details.append({"path": _field_path(base_parts), "message": error.message})
        else:
            details.append({"path": _field_path(base_parts), "message": error.message})
    return details


def _semantic_errors(parsed: dict[str, Any]) -> list[dict[str, str]]:
    details: list[dict[str, str]] = []
    boundaries = parsed.get("trust_boundaries") or []
    components = parsed.get("components") or []
    dataflows = parsed.get("dataflows") or []
    boundary_ids: dict[str, int] = {}
    for index, boundary in enumerate(boundaries):
        if not isinstance(boundary, dict):
            continue
        bid = str(boundary.get("id") or "")
        if bid in boundary_ids:
            details.append(
                {
                    "path": f"/trust_boundaries/{index}/id",
                    "message": f"Mã Trust Boundary bị trùng: '{bid}' (đã xuất hiện tại /trust_boundaries/{boundary_ids[bid]}).",
                }
            )
        else:
            boundary_ids[bid] = index
    component_ids: dict[str, int] = {}
    for index, component in enumerate(components):
        if not isinstance(component, dict):
            continue
        cid = str(component.get("id") or "")
        if cid in component_ids:
            details.append(
                {
                    "path": f"/components/{index}/id",
                    "message": f"Mã thành phần bị trùng: '{cid}' (đã xuất hiện tại /components/{component_ids[cid]}).",
                }
            )
        else:
            component_ids[cid] = index
        tb = str(component.get("trust_boundary") or "")
        if boundary_ids and tb not in boundary_ids:
            details.append(
                {
                    "path": f"/components/{index}/trust_boundary",
                    "message": f"Trust Boundary '{tb}' không tồn tại trong trust_boundaries.",
                }
            )
        for ip_index, raw_ip in enumerate(component.get("ips") or []):
            try:
                ipaddress.ip_address(str(raw_ip))
            except ValueError:
                details.append(
                    {
                        "path": f"/components/{index}/ips/{ip_index}",
                        "message": f"Địa chỉ IP không hợp lệ: '{raw_ip}'.",
                    }
                )
        for cidr_index, raw_cidr in enumerate(component.get("cidrs") or []):
            token = str(raw_cidr)
            valid = "/" in token
            if valid:
                try:
                    ipaddress.ip_network(token, strict=False)
                except ValueError:
                    valid = False
            if not valid:
                details.append(
                    {
                        "path": f"/components/{index}/cidrs/{cidr_index}",
                        "message": f"CIDR không hợp lệ: '{raw_cidr}'.",
                    }
                )
    origin = str(parsed.get("origin") or "").upper()
    for index, flow in enumerate(dataflows):
        if not isinstance(flow, dict):
            continue
        src = str(flow.get("source") or "")
        dst = str(flow.get("target") or "")
        if src and src not in component_ids:
            details.append(
                {
                    "path": f"/dataflows/{index}/source",
                    "message": f"source '{src}' không tồn tại trong components.",
                }
            )
        if dst and dst not in component_ids:
            details.append(
                {
                    "path": f"/dataflows/{index}/target",
                    "message": f"target '{dst}' không tồn tại trong components.",
                }
            )
        if src and dst and src == dst:
            details.append(
                {
                    "path": f"/dataflows/{index}/target",
                    "message": "source và target không được trùng nhau.",
                }
            )
        provenance = str(flow.get("provenance") or "").upper()
        if origin in EXTRACTED_ORIGINS and provenance not in {"INFERRED", "MANUAL_VERIFIED"}:
            details.append(
                {
                    "path": f"/dataflows/{index}/provenance",
                    "message": "Dữ liệu AI_EXTRACTED/DIAGRAM_IMPORTED bắt buộc provenance=INFERRED (trừ flow MANUAL_VERIFIED).",
                }
            )
    return details


def _validate_v1(parsed: dict[str, Any]) -> None:
    details = _schema_errors(parsed)
    # Only run semantic checks that are safe on structurally valid documents; still report all if fields exist.
    semantic = _semantic_errors(parsed)
    seen_paths = {(d["path"], d["message"]) for d in details}
    for item in semantic:
        if (item["path"], item["message"]) not in seen_paths:
            details.append(item)
            seen_paths.add((item["path"], item["message"]))
    details.sort(key=lambda item: (item["path"], item["message"]))
    if details:
        summary = "; ".join(f"{item['path']}: {item['message']}" for item in details[:8])
        if len(details) > 8:
            summary += f"; … (+{len(details) - 8} lỗi)"
        raise ApiError(
            422,
            "ARCHITECTURE_SCHEMA_INVALID",
            f"Dữ liệu kiến trúc không hợp lệ theo schema {ARCH_SCHEMA_VERSION}: {summary}",
            details=details,
        )


def _infer_layer(component: dict[str, Any], boundary: dict[str, Any]) -> str:
    explicit = str(component.get("layer") or "").upper()
    if explicit in VALID_LAYERS:
        return explicit
    kind = str(component.get("kind") or "").upper()
    if component.get("ad_domain") or kind in AD_KINDS:
        return "AD"
    boundary_kind = str(boundary.get("kind") or "").upper()
    boundary_name = str(boundary.get("name") or "").strip().lower()
    if kind in K8S_KINDS or boundary_kind == "NAMESPACE" or boundary_name in K8S_BOUNDARY_NAMES:
        return "APP_K8S"
    return "NETWORK"


def _ingest_v1(writer: IngestWriter, parsed: dict[str, Any]) -> dict[str, Any]:
    _validate_v1(parsed)
    origin = str(parsed["origin"]).upper()
    writer.batch.source_mode = origin
    if origin in EXTRACTED_ORIGINS:
        writer.add_warning("EXTRACTED_DATA_NEEDS_CONFIRMATION", EXTRACTED_WARNING)

    boundary_by_id = {str(item["id"]): item for item in parsed["trust_boundaries"]}
    key_by_id: dict[str, str] = {}
    created = 0
    for component in parsed["components"]:
        cid = str(component["id"])
        kind = str(component["kind"]).upper()
        kind = KIND_ALIASES.get(kind, kind)
        if kind not in VALID_KINDS:
            kind = "PROCESS"
        boundary = boundary_by_id[str(component["trust_boundary"])]
        boundary_name = str(boundary.get("name") or component["trust_boundary"])
        layer = _infer_layer(component, boundary)
        external = (
            kind == "EXTERNAL_ENTITY"
            or boundary_name.strip().lower() in EXTERNAL_BOUNDARY_TOKENS
            or str(component["trust_boundary"]).strip().lower() in EXTERNAL_BOUNDARY_TOKENS
        )
        attrs: dict[str, Any] = dict(component.get("attributes") or {})
        if component.get("description"):
            attrs.setdefault("description", str(component["description"]))
        ips = [str(v).strip() for v in (component.get("ips") or []) if str(v).strip()]
        cidrs = [str(v).strip() for v in (component.get("cidrs") or []) if str(v).strip()]
        hostname = str(component.get("hostname") or "").strip()
        ad_domain = str(component.get("ad_domain") or "").strip()
        identifiers = list(attrs.get("identifiers") or [])
        if ips:
            attrs["ips"] = sorted(set(ips))
            attrs.setdefault("ip", ips[0])
            for ip in ips:
                identifiers.append({"type": "ip", "value": ip.lower()})
        if cidrs:
            attrs["cidrs"] = sorted(set(cidrs))
            for cidr in cidrs:
                identifiers.append({"type": "cidr", "value": cidr.lower()})
        if hostname:
            attrs["hostname"] = hostname
            attrs["fqdn"] = hostname.lower()
            identifiers.append({"type": "hostname", "value": hostname.lower()})
            identifiers.append({"type": "fqdn", "value": hostname.lower()})
        if ad_domain:
            attrs["ad_domain"] = ad_domain
            identifiers.append({"type": "domain", "value": ad_domain.lower()})
        attrs["identifiers"] = identifiers
        attrs["arch_origin"] = origin
        attrs["arch_schema_version"] = ARCH_SCHEMA_VERSION
        attrs["trust_boundary_id"] = str(component["trust_boundary"])
        if component.get("is_crown_jewel") is True:
            attrs["is_crown_jewel"] = True
            attrs["crown_jewel_reason"] = "Khai báo trong evat.arch.v1"
        if external:
            attrs["is_external"] = True
        node_key = writer.upsert_node(
            {
                "node_key": f"arch:{slug_token(cid)}",
                "layer": layer,
                "kind": kind,
                "name": str(component["name"]),
                "role_tech": str(component["role_tech"]),
                "zone": str(component.get("zone") or boundary_name),
                "trust_boundary": boundary_name,
                "machine_segregation": "EXTERNAL" if external else "INTERNAL",
                "source_domain": "ARCH",
                "attributes": attrs,
            }
        )
        key_by_id[cid] = node_key
        created += 1

    edge_count = 0
    for flow in parsed["dataflows"]:
        protocol = str(flow["protocol"]).strip().lower()
        port = int(flow["port"])
        provenance = str(flow["provenance"]).strip().upper()
        if origin in EXTRACTED_ORIGINS and provenance != "MANUAL_VERIFIED":
            provenance = "INFERRED"
        label = str(flow.get("label") or f"{protocol.upper()}/{port}")
        kind = str(flow.get("kind") or "FLOW").strip().upper()
        attrs: dict[str, Any] = {"arch_origin": origin}
        if flow.get("description"):
            attrs["description"] = str(flow["description"])
        if provenance == "MANUAL_VERIFIED":
            attrs["manual_verified"] = True
        result = writer.upsert_edge(
            {
                "source_key": key_by_id[str(flow["source"])],
                "target_key": key_by_id[str(flow["target"])],
                "kind": kind,
                "protocol": protocol,
                "port": port,
                "label": label,
                "provenance": provenance,
                "has_tls": bool(flow["has_tls"]),
                "has_auth": bool(flow["has_auth"]),
                "attributes": attrs,
            }
        )
        if result:
            edge_count += 1
    return {
        "schema_version": ARCH_SCHEMA_VERSION,
        "origin": origin,
        "nodes": created,
        "edges": edge_count,
    }


def _ingest_legacy(writer: IngestWriter, parsed: dict[str, Any]) -> dict[str, Any]:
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
    if _looks_like_v1(parsed):
        return _ingest_v1(writer, parsed)
    return _ingest_legacy(writer, parsed)


def detect(data: bytes, filename: str) -> bool:
    text = (data or b"")[:6000].decode("utf-8", errors="ignore")
    if re.search(r"(?m)^\s*(schema_version|trust_boundaries|dataflows):", text):
        return True
    return bool(re.search(r"(?m)^(nodes|components):", text)) or ('"nodes"' in text and '"apiVersion"' not in text)


def ingest(data: bytes, filename: str, writer) -> dict[str, Any]:
    return ingest_architecture(writer, data, filename)
