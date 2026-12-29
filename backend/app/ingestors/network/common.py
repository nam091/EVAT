from __future__ import annotations

import ipaddress
from typing import Any

from app.engines.acl import normalize_network

EXTERNAL_NODE_KEY = "ext:internet"
TLS_PORTS = {443, 8443, 636, 990, 9443}
EXTERNAL_TOKENS = ("wan", "outside", "untrust", "internet", "external", "public", "untrusted")
CLEARTEXT_PROTOCOLS = {"telnet", "http", "snmp", "snmpv1", "snmpv2", "snmpv2c"}
ADMIN_SERVICES = {22, 23, 3389, 445, 161, 5900, 5985, 5986}


def _is_external_name(name: str) -> bool:
    lowered = str(name or "").lower()
    return any(token in lowered for token in EXTERNAL_TOKENS)


def zone_role(name: str, external: bool = False) -> str:
    if external:
        return "External Entity"
    lowered = name.lower()
    if "dmz" in lowered or "edge" in lowered or "perimeter" in lowered:
        return "DMZ Zone"
    if any(token in lowered for token in ("lan", "user", "client", "office", "corp", "staff")):
        return "User LAN"
    if any(token in lowered for token in ("mgmt", "manage", "admin", "oob")):
        return "Management Zone"
    if any(token in lowered for token in ("data", "db", "database", "storage")):
        return "Data Zone"
    if any(token in lowered for token in ("server", "app", "prod", "internal", "core", "trust")):
        return "Server Zone"
    return "Network Zone"


def _normalize_mask(mask: str) -> int | None:
    text = str(mask or "").strip()
    if text.isdigit():
        return int(text)
    try:
        return ipaddress.IPv4Network(f"0.0.0.0/{text}").prefixlen
    except ValueError:
        return None


def _network_from_ip_mask(ip: str, mask: str | None = None) -> str | None:
    ip = str(ip or "").strip()
    if not ip:
        return None
    try:
        if "/" in ip:
            iface = ipaddress.ip_interface(ip)
            return str(iface.network)
        if mask:
            prefix = _normalize_mask(mask)
            if prefix is not None:
                return str(ipaddress.ip_network(f"{ip}/{prefix}", strict=False))
        return str(ipaddress.ip_network(f"{ip}/32", strict=False))
    except ValueError:
        return None


def _service_label(protocol: str, ports: list[tuple[int, int]] | None) -> str:
    proto = (protocol or "any").lower()
    if ports is None:
        return "ANY/ANY" if proto in {"any", "ip", ""} else f"{proto.upper()}/ANY"
    parts: list[str] = []
    for lo, hi in ports:
        parts.append(str(lo) if lo == hi else f"{lo}-{hi}")
    return f"{proto.upper()}/{','.join(parts)}"


def _parse_action(value: str) -> str:
    token = str(value or "").strip().lower()
    if token in {"allow", "permit", "accept", "pass"}:
        return "ALLOW"
    if token in {"deny", "drop", "reject", "block"}:
        return "DENY"
    return "DENY"


class NetworkBundle:
    def __init__(self) -> None:
        self.zones: dict[str, dict[str, Any]] = {}
        self.devices: dict[str, dict[str, Any]] = {}
        self.rules: list[Any] = []
        self.routes: list[dict[str, Any]] = []
        self.hosts: list[dict[str, Any]] = []
        self.warnings: list[dict[str, str]] = []

    def add_warning(self, code: str, message: str) -> None:
        item = {"code": str(code), "message": str(message)}
        if item not in self.warnings:
            self.warnings.append(item)

    def merge_from(self, other: "NetworkBundle") -> None:
        for zone in other.zones.values():
            self.ensure_zone(zone["name"], trust_boundary=zone.get("trust_boundary"), external=zone.get("external"), cidrs=zone.get("cidrs"))
        for device in other.devices.values():
            self.ensure_device(
                device["name"],
                kind=device["kind"],
                vendor=device["vendor"],
                zones=device["zones"],
                interfaces=device["interfaces"],
                features=sorted(device["features"]),
                routes=device["routes"],
            )
            self.devices[device["name"]]["admin_exposed_interfaces"].extend(device.get("admin_exposed_interfaces") or [])
        self.rules.extend(other.rules)
        self.hosts.extend(other.hosts)
        for warning in other.warnings:
            self.add_warning(warning.get("code", ""), warning.get("message", ""))

    def ensure_zone(self, name: str, **extra: Any) -> dict[str, Any]:
        key = str(name or "").strip() or "Internal"
        existing = self.zones.get(key)
        external = bool(extra.get("external")) or _is_external_name(key)
        if existing is None:
            existing = {
                "name": key,
                "trust_boundary": extra.get("trust_boundary") or key,
                "cidrs": [],
                "external": external,
            }
            self.zones[key] = existing
        if extra.get("external"):
            existing["external"] = True
        if extra.get("trust_boundary"):
            existing["trust_boundary"] = extra["trust_boundary"]
        cidr = extra.get("cidr")
        if cidr:
            net = _network_from_ip_mask(cidr) if "/" not in str(cidr) else str(normalize_network(cidr))
            if net and net not in existing["cidrs"]:
                existing["cidrs"].append(net)
        for cidr_item in extra.get("cidrs") or []:
            if cidr_item and cidr_item not in existing["cidrs"]:
                existing["cidrs"].append(cidr_item)
        return existing

    def ensure_device(self, name: str, **extra: Any) -> dict[str, Any]:
        key = str(name or "").strip() or "Firewall"
        existing = self.devices.get(key)
        if existing is None:
            existing = {
                "name": key,
                "kind": extra.get("kind") or "FIREWALL",
                "vendor": extra.get("vendor") or "generic",
                "zones": [],
                "interfaces": [],
                "routes": [],
                "features": set(),
                "admin_exposed_interfaces": [],
            }
            self.devices[key] = existing
        for field in ("kind", "vendor"):
            if extra.get(field):
                existing[field] = extra[field]
        for zone in extra.get("zones") or []:
            if zone and zone not in existing["zones"]:
                existing["zones"].append(zone)
        for feature in extra.get("features") or []:
            existing["features"].add(str(feature).lower())
        for iface in extra.get("interfaces") or []:
            existing["interfaces"].append(iface)
            if iface.get("zone") and iface["zone"] not in existing["zones"]:
                existing["zones"].append(iface["zone"])
        for route in extra.get("routes") or []:
            existing["routes"].append(route)
            self.routes.append({**route, "device": key})
        return existing


def _zone_lookup(bundle: NetworkBundle, value: str) -> str | None:
    if value in bundle.zones:
        return value
    lowered = value.lower()
    for name in bundle.zones:
        if name.lower() == lowered:
            return name
    return None


def _infer_zone_for_ip(bundle: NetworkBundle, ip: str) -> str | None:
    try:
        addr = ipaddress.ip_address(str(ip).strip())
    except ValueError:
        return None
    best: tuple[int, str] | None = None
    for zone in bundle.zones.values():
        for cidr in zone.get("cidrs") or []:
            try:
                net = ipaddress.ip_network(cidr, strict=False)
            except ValueError:
                continue
            if net.version == addr.version and addr in net:
                if best is None or net.prefixlen > best[0]:
                    best = (net.prefixlen, zone["name"])
    return best[1] if best else None


def _infer_zone_for_network(bundle: NetworkBundle, cidr: str) -> str | None:
    try:
        target = ipaddress.ip_network(str(cidr), strict=False)
    except ValueError:
        return None
    if target.prefixlen == 0:
        return None
    best: tuple[int, str] | None = None
    for zone in bundle.zones.values():
        for zone_cidr in zone.get("cidrs") or []:
            try:
                net = ipaddress.ip_network(zone_cidr, strict=False)
            except ValueError:
                continue
            if net.version != target.version:
                continue
            if target.subnet_of(net) or target.overlaps(net):
                overlap = net.prefixlen if target.subnet_of(net) else 0
                if best is None or overlap > best[0]:
                    best = (overlap, zone["name"])
    return best[1] if best else None
