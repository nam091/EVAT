from __future__ import annotations

from typing import Any, Iterable

from app.engines.common import normalize_identifier

KEY_PRIORITY = ("sid", "ip", "fqdn", "hostname", "canonical_host", "namespace_service", "pod", "service", "name")
HOST_LIKE_KINDS = frozenset({"HOST", "COMPUTER", "DEVICE", "DOMAIN_CONTROLLER", "SERVER"})


def canonical_host_token(value: Any) -> str | None:
    text = str(value or "").strip().lower().rstrip(".")
    if not text:
        return None
    label = text.split(".", 1)[0]
    token = "".join(ch for ch in label if ch not in "-_ ")
    return token or None


def host_domain(value: Any) -> str | None:
    text = str(value or "").strip().lower().rstrip(".")
    if "." not in text:
        return None
    domain = text.split(".", 1)[1].strip(".")
    return domain or None


def _add_identifier(found: list[tuple[str, str]], kind: str, value: Any) -> None:
    norm = normalize_identifier(kind, value)
    if not norm:
        return
    if kind == "canonical_host":
        norm = canonical_host_token(value) or ""
        if not norm:
            return
    if (kind, norm) not in found:
        found.append((kind, norm))


def collect_identifiers(source: dict[str, Any]) -> list[tuple[str, str]]:
    """Collect normalized multi-key identifiers from a node candidate or attributes dict."""
    found: list[tuple[str, str]] = []

    def add(kind: str, value: Any) -> None:
        _add_identifier(found, kind, value)

    attrs = source.get("attributes") if isinstance(source.get("attributes"), dict) else source
    explicit = attrs.get("identifiers") if isinstance(attrs, dict) else None
    if isinstance(explicit, list):
        for item in explicit:
            if isinstance(item, dict):
                add(str(item.get("type", "")), item.get("value"))
            elif isinstance(item, (list, tuple)) and len(item) == 2:
                add(str(item[0]), item[1])

    kind = str(source.get("kind") or (attrs.get("kind") if isinstance(attrs, dict) else "") or "").upper()
    if isinstance(attrs, dict):
        for kind_name in ("ip", "fqdn", "hostname", "sid", "namespace_service", "pod", "service", "name"):
            value = attrs.get(kind_name)
            if isinstance(value, list):
                for entry in value:
                    add(kind_name, entry)
            elif value:
                add(kind_name, value)
        for key, kind_name in (("ips", "ip"), ("fqdns", "fqdn"), ("hostnames", "hostname")):
            values = attrs.get(key)
            if isinstance(values, list):
                for entry in values:
                    add(kind_name, entry)
        for extra_ip in attrs.get("pod_ips", []) or []:
            add("ip", extra_ip)
        for extra_svc in attrs.get("services", []) or []:
            add("service", extra_svc)
        ns = attrs.get("namespace")
        if ns and attrs.get("service_name"):
            add("namespace_service", f"{ns}/{attrs['service_name']}")
        if ns and attrs.get("name") and attrs.get("kind") in {"WORKLOAD", "POD", "SERVICE"}:
            add("namespace_service", f"{ns}/{attrs['name']}")

    host_values: list[Any] = []
    if isinstance(attrs, dict):
        for key in ("fqdn", "hostname", "hostnames", "fqdns"):
            value = attrs.get(key)
            if isinstance(value, list):
                host_values.extend(value)
            elif value:
                host_values.append(value)
    for ident_kind, value in list(found):
        if ident_kind in {"fqdn", "hostname"}:
            host_values.append(value)
    if kind in HOST_LIKE_KINDS:
        name = source.get("name") or (attrs.get("name") if isinstance(attrs, dict) else None)
        if name:
            host_values.append(name)
    for value in host_values:
        token = canonical_host_token(value)
        if token:
            _add_identifier(found, "canonical_host", token)
    return found


def identifier_set(node: dict[str, Any] | Any) -> set[tuple[str, str]]:
    if isinstance(node, dict):
        return set(collect_identifiers(node))
    attrs = getattr(node, "attributes", {}) or {}
    return set(collect_identifiers({"attributes": attrs, "name": getattr(node, "name", ""), "kind": getattr(node, "kind", "")}))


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


def _meta_from_node(source: dict[str, Any]) -> dict[str, Any]:
    identifiers = collect_identifiers(source)
    attrs = source.get("attributes") if isinstance(source.get("attributes"), dict) else source
    ips = {value for kind, value in identifiers if kind == "ip"}
    if isinstance(attrs, dict):
        for key in ("ip", "ips", "pod_ips"):
            value = attrs.get(key)
            if isinstance(value, list):
                ips.update(str(v).strip().lower() for v in value if v)
            elif value:
                ips.add(str(value).strip().lower())
    domains: set[str] = set()
    if isinstance(attrs, dict) and attrs.get("domain"):
        domains.add(str(attrs["domain"]).strip().lower().rstrip("."))
    for ident_kind, value in identifiers:
        if ident_kind in {"fqdn", "hostname"}:
            domain = host_domain(value)
            if domain:
                domains.add(domain)
    if isinstance(source.get("name"), str):
        domain = host_domain(source.get("name"))
        if domain:
            domains.add(domain)
    if isinstance(attrs, dict) and attrs.get("fqdn"):
        domain = host_domain(attrs.get("fqdn"))
        if domain:
            domains.add(domain)
    return {
        "ips": {ip for ip in ips if ip},
        "domains": {d for d in domains if d},
        "canonical_hosts": {value for kind, value in identifiers if kind == "canonical_host"},
    }


class EntityResolver:
    """Multi-key entity resolution over existing graph nodes.

    Keys: IP, FQDN, hostname, canonical host (domain suffix stripped, '-'/'_' ignored), SID, namespace/service.
    canonical_host merges only when (a) both sides share the same domain OR at least one side has no domain, AND
    (b) IP addresses do not conflict: if both sides have IPs, the IP sets must intersect.
    """

    def __init__(self, existing_nodes: Iterable[Any]):
        self._index: dict[tuple[str, str], str] = {}
        self._canonical: dict[str, list[str]] = {}
        self._meta: dict[str, dict[str, Any]] = {}
        for node in existing_nodes:
            key = node.node_key if hasattr(node, "node_key") else str(node["node_key"])
            attrs = node.attributes if hasattr(node, "attributes") else node.get("attributes", {})
            name = getattr(node, "name", None) if not isinstance(node, dict) else node.get("name", "")
            kind = getattr(node, "kind", None) if not isinstance(node, dict) else node.get("kind", "")
            source = {"attributes": attrs or {}, "name": name or "", "kind": kind or ""}
            identifiers = collect_identifiers(source)
            for ident in identifiers:
                if ident[0] == "canonical_host":
                    self._canonical.setdefault(ident[1], []).append(key)
                else:
                    self._index.setdefault(ident, key)
            self._meta[key] = _meta_from_node(source)

    def _compatible(self, existing_key: str, incoming_meta: dict[str, Any]) -> bool:
        existing = self._meta.get(existing_key, {"ips": set(), "domains": set()})
        existing_domains = existing.get("domains") or set()
        incoming_domains = incoming_meta.get("domains") or set()
        domain_ok = (not existing_domains) or (not incoming_domains) or bool(existing_domains & incoming_domains)
        existing_ips = existing.get("ips") or set()
        incoming_ips = incoming_meta.get("ips") or set()
        ip_ok = (not existing_ips) or (not incoming_ips) or bool(existing_ips & incoming_ips)
        return domain_ok and ip_ok

    def resolve(
        self,
        identifiers: list[tuple[str, str]],
        default_key: str,
        *,
        attributes: dict[str, Any] | None = None,
        name: str = "",
        kind: str = "",
    ) -> tuple[str, bool]:
        incoming_meta = _meta_from_node(
            {
                "attributes": attributes or {},
                "name": name,
                "kind": kind,
                "identifiers": [{"type": k, "value": v} for k, v in identifiers],
            }
        )
        for kind_name in KEY_PRIORITY:
            if kind_name == "canonical_host":
                continue
            for ident_kind, value in identifiers:
                if ident_kind != kind_name:
                    continue
                matched = self._index.get((ident_kind, value))
                if matched and (
                    kind_name not in {"hostname", "fqdn"} or self._compatible(matched, incoming_meta)
                ):
                    return matched, True
        canonical_values = [value for ident_kind, value in identifiers if ident_kind == "canonical_host"]
        if canonical_values:
            candidates: list[str] = []
            for value in canonical_values:
                for key in self._canonical.get(value, []):
                    if key not in candidates:
                        candidates.append(key)
            candidates.sort()
            for key in candidates:
                if self._compatible(key, incoming_meta):
                    return key, True
        for ident in identifiers:
            if ident[0] == "canonical_host":
                continue
            matched = self._index.get(ident)
            if matched and (ident[0] not in {"hostname", "fqdn"} or self._compatible(matched, incoming_meta)):
                return matched, True
        return default_key, False

    def register(
        self,
        node_key: str,
        identifiers: list[tuple[str, str]],
        *,
        attributes: dict[str, Any] | None = None,
        name: str = "",
        kind: str = "",
    ) -> None:
        for ident in identifiers:
            if ident[0] == "canonical_host":
                bucket = self._canonical.setdefault(ident[1], [])
                if node_key not in bucket:
                    bucket.append(node_key)
            else:
                self._index.setdefault(ident, node_key)
        meta = _meta_from_node({"attributes": attributes or {}, "name": name, "kind": kind, "identifiers": [{"type": k, "value": v} for k, v in identifiers]})
        existing = self._meta.setdefault(node_key, {"ips": set(), "domains": set(), "canonical_hosts": set()})
        existing["ips"] = set(existing.get("ips") or set()) | meta["ips"]
        existing["domains"] = set(existing.get("domains") or set()) | meta["domains"]
        existing["canonical_hosts"] = set(existing.get("canonical_hosts") or set()) | meta["canonical_hosts"]
