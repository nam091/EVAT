from __future__ import annotations

from typing import Any, Iterable

from app.engines.common import normalize_identifier

KEY_PRIORITY = ("sid", "ip", "fqdn", "hostname", "namespace_service", "pod", "service", "name")


def collect_identifiers(source: dict[str, Any]) -> list[tuple[str, str]]:
    """Collect normalized multi-key identifiers from a node candidate or attributes dict."""
    found: list[tuple[str, str]] = []

    def add(kind: str, value: Any) -> None:
        norm = normalize_identifier(kind, value)
        if norm and (kind, norm) not in found:
            found.append((kind, norm))

    attrs = source.get("attributes") if isinstance(source.get("attributes"), dict) else source
    explicit = attrs.get("identifiers") if isinstance(attrs, dict) else None
    if isinstance(explicit, list):
        for item in explicit:
            if isinstance(item, dict):
                add(str(item.get("type", "")), item.get("value"))
            elif isinstance(item, (list, tuple)) and len(item) == 2:
                add(str(item[0]), item[1])

    if isinstance(attrs, dict):
        for kind in ("ip", "fqdn", "hostname", "sid", "namespace_service", "pod", "service", "name"):
            value = attrs.get(kind)
            if isinstance(value, list):
                for entry in value:
                    add(kind, entry)
            elif value:
                add(kind, value)
        for key, kind in (("ips", "ip"), ("fqdns", "fqdn"), ("hostnames", "hostname")):
            values = attrs.get(key)
            if isinstance(values, list):
                for entry in values:
                    add(kind, entry)
        for extra_ip in attrs.get("pod_ips", []) or []:
            add("ip", extra_ip)
        for extra_svc in attrs.get("services", []) or []:
            add("service", extra_svc)
        ns = attrs.get("namespace")
        if ns and attrs.get("service_name"):
            add("namespace_service", f"{ns}/{attrs['service_name']}")
        if ns and attrs.get("name") and attrs.get("kind") in {"WORKLOAD", "POD", "SERVICE"}:
            add("namespace_service", f"{ns}/{attrs['name']}")

    return found


def identifier_set(node: dict[str, Any] | Any) -> set[tuple[str, str]]:
    if isinstance(node, dict):
        return set(collect_identifiers(node))
    attrs = getattr(node, "attributes", {}) or {}
    return set(collect_identifiers({"attributes": attrs, "name": getattr(node, "name", "")}))


def merge_attributes(existing: dict[str, Any], incoming: dict[str, Any]) -> dict[str, Any]:
    merged = dict(existing or {})
    existing_ids = {(i.get("type"), i.get("value")) for i in merged.get("identifiers", []) if isinstance(i, dict)}
    for item in incoming.get("identifiers", []) or []:
        if isinstance(item, dict) and (item.get("type"), item.get("value")) not in existing_ids:
            merged.setdefault("identifiers", []).append(item)
            existing_ids.add((item.get("type"), item.get("value")))
    for key, value in incoming.items():
        if key == "identifiers":
            continue
        if isinstance(value, bool):
            merged[key] = bool(merged.get(key)) or value
        elif isinstance(value, list):
            base = list(merged.get(key) or []) if isinstance(merged.get(key), list) else []
            for entry in value:
                if entry not in base:
                    base.append(entry)
            merged[key] = base
        elif isinstance(value, dict) and isinstance(merged.get(key), dict):
            merged[key] = {**merged[key], **value}
        elif key not in merged or merged.get(key) in (None, "", [], {}):
            merged[key] = value
    return merged


class EntityResolver:
    """Multi-key entity resolution over existing graph nodes.

    Keys: IP, FQDN, hostname, SID, namespace/service. When any identifier matches, the incoming
    entity merges into the existing canonical node (existing node_key is kept so references stay stable).
    """

    def __init__(self, existing_nodes: Iterable[Any]):
        self._index: dict[tuple[str, str], str] = {}
        for node in existing_nodes:
            key = node.node_key if hasattr(node, "node_key") else str(node["node_key"])
            attrs = node.attributes if hasattr(node, "attributes") else node.get("attributes", {})
            name = getattr(node, "name", None) if not isinstance(node, dict) else node.get("name", "")
            for ident in collect_identifiers({"attributes": attrs or {}, "name": name or ""}):
                self._index.setdefault(ident, key)

    def resolve(self, identifiers: list[tuple[str, str]], default_key: str) -> tuple[str, bool]:
        for kind in KEY_PRIORITY:
            for ident_kind, value in identifiers:
                if ident_kind != kind:
                    continue
                matched = self._index.get((ident_kind, value))
                if matched:
                    return matched, True
        for ident in identifiers:
            matched = self._index.get(ident)
            if matched:
                return matched, True
        return default_key, False

    def register(self, node_key: str, identifiers: list[tuple[str, str]]) -> None:
        for ident in identifiers:
            self._index.setdefault(ident, node_key)
