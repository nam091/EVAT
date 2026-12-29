from __future__ import annotations

import csv
import io
import ipaddress
import json
import re
from typing import Any

import yaml

from app.core.errors import ApiError
from app.engines.acl import (
    ACLRule,
    detect_shadowed_rules,
    is_any_any_allow,
    normalize_network,
    parse_port_spec,
)
from app.engines.common import ADMIN_PORTS, slug_token
from app.engines.sanitizer import is_zip_payload, safe_read_zip
from app.engines.stride import evidence_hint_for, map_rule_stride
from app.services.graph_store import IngestWriter

EXTERNAL_NODE_KEY = "ext:internet"
TLS_PORTS = {443, 8443, 636, 990, 9443}
EXTERNAL_TOKENS = ("wan", "outside", "untrust", "internet", "external", "public", "untrusted")
CLEARTEXT_PROTOCOLS = {"telnet", "http", "snmp", "snmpv1", "snmpv2", "snmpv2c"}
ADMIN_SERVICES = {22, 23, 3389, 445, 161, 5900, 5985, 5986}

FORTI_SERVICES: dict[str, tuple[str, list[tuple[int, int]] | None]] = {
    "ALL": ("any", None),
    "HTTPS": ("tcp", [(443, 443)]),
    "HTTP": ("tcp", [(80, 80)]),
    "SSH": ("tcp", [(22, 22)]),
    "TELNET": ("tcp", [(23, 23)]),
    "DNS": ("udp", [(53, 53)]),
    "PING": ("icmp", None),
    "SMTP": ("tcp", [(25, 25)]),
    "RDP": ("tcp", [(3389, 3389)]),
    "SMB": ("tcp", [(445, 445)]),
    "SNMP": ("udp", [(161, 161)]),
    "MYSQL": ("tcp", [(3306, 3306)]),
    "MSSQL": ("tcp", [(1433, 1433)]),
    "POSTGRESQL": ("tcp", [(5432, 5432)]),
    "REDIS": ("tcp", [(6379, 6379)]),
    "KAFKA": ("tcp", [(9092, 9092)]),
}
PAN_SERVICES = {
    "service-https": ("tcp", [(443, 443)]),
    "service-http": ("tcp", [(80, 80)]),
    "service-ssh": ("tcp", [(22, 22)]),
    "service-telnet": ("tcp", [(23, 23)]),
    "service-dns": ("udp", [(53, 53)]),
    "service-ms-rdp": ("tcp", [(3389, 3389)]),
    "service-ms-ds-smb": ("tcp", [(445, 445)]),
    "service-snmp": ("udp", [(161, 161)]),
    "service-db": ("tcp", [(3306, 3306)]),
    "service-ms-sql": ("tcp", [(1433, 1433)]),
    "service-postgresql": ("tcp", [(5432, 5432)]),
    "service-redis": ("tcp", [(6379, 6379)]),
    "any": ("any", None),
}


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
        self.rules: list[ACLRule] = []
        self.routes: list[dict[str, Any]] = []
        self.hosts: list[dict[str, Any]] = []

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


def _parse_structured(raw: Any) -> NetworkBundle:
    if not isinstance(raw, dict):
        raise ApiError(422, "INVALID_NETWORK_CONFIG", "Cấu hình mạng phải là đối tượng YAML/JSON.")
    data = raw.get("network") if isinstance(raw.get("network"), dict) else raw
    bundle = NetworkBundle()
    for zone in data.get("zones") or []:
        if isinstance(zone, str):
            bundle.ensure_zone(zone)
        elif isinstance(zone, dict) and zone.get("name"):
            bundle.ensure_zone(
                str(zone["name"]),
                trust_boundary=zone.get("trust_boundary"),
                cidr=zone.get("cidr") or zone.get("subnet"),
                cidrs=zone.get("cidrs") or [],
                external=bool(zone.get("external")) or _is_external_name(str(zone["name"])),
            )
    devices = data.get("devices") or []
    if isinstance(devices, dict):
        devices = [{"name": k, **(v or {})} for k, v in devices.items()]
    for device in devices:
        if not isinstance(device, dict) or not device.get("name"):
            continue
        name = str(device["name"])
        interfaces = []
        for iface in device.get("interfaces") or []:
            if not isinstance(iface, dict):
                continue
            zone_name = str(iface.get("zone") or device.get("zone") or "Internal")
            bundle.ensure_zone(zone_name)
            interfaces.append(
                {
                    "name": str(iface.get("name") or "if"),
                    "zone": zone_name,
                    "ip": iface.get("ip"),
                    "cidr": _network_from_ip_mask(str(iface.get("ip") or ""), str(iface.get("mask") or "") or None),
                }
            )
        dev = bundle.ensure_device(
            name,
            kind=str(device.get("kind") or "FIREWALL").upper(),
            vendor=str(device.get("vendor") or "generic"),
            zones=[str(z) for z in (device.get("zones") or [])],
            interfaces=interfaces,
            features=[str(f) for f in (device.get("admin_protocols") or device.get("features") or [])],
            routes=list(device.get("routes") or []),
        )
        for zone_name in dev["zones"]:
            bundle.ensure_zone(zone_name)
        if device.get("cleartext_management"):
            dev["features"].add("cleartext_management")
        for iface in interfaces:
            zone = bundle.zones.get(iface["zone"])
            if zone and iface.get("cidr"):
                bundle.ensure_zone(iface["zone"], cidr=iface["cidr"])
        if device.get("exposed_admin"):
            for zone_name in dev["zones"]:
                if bundle.zones.get(zone_name, {}).get("external"):
                    dev["admin_exposed_interfaces"].append({"zone": zone_name, "protocols": ["ssh"]})
        for idx, rule in enumerate(device.get("acl") or device.get("rules") or []):
            if isinstance(rule, dict):
                bundle.rules.append(_structured_rule(rule, default_device=name, default_order=idx + 1))

    acl_rules = data.get("acl") or data.get("rules") or data.get("firewall_rules") or []
    if isinstance(acl_rules, list):
        for idx, rule in enumerate(acl_rules):
            if isinstance(rule, dict):
                bundle.rules.append(_structured_rule(rule, default_device=None, default_order=idx + 1))
    for route in data.get("routes") or []:
        if isinstance(route, dict):
            bundle.routes.append(route)
    for host in data.get("hosts") or []:
        if isinstance(host, dict) and host.get("ip"):
            bundle.hosts.append(host)
    if not bundle.rules and not bundle.devices and not bundle.hosts:
        raise ApiError(422, "INVALID_NETWORK_CONFIG", "Không tìm thấy thiết bị, zone, ACL hoặc host nào trong cấu hình mạng.")
    return bundle


def _structured_rule(rule: dict[str, Any], *, default_device: str | None, default_order: int) -> ACLRule:
    order = int(rule.get("order") or default_order)
    ports = parse_port_spec(rule.get("ports") if rule.get("ports") is not None else rule.get("port"))
    protocol = str(rule.get("protocol") or "any").lower()
    attrs = dict(rule.get("attributes") or {})
    attrs["device"] = rule.get("device") or default_device
    if rule.get("auth") is not None:
        attrs["auth"] = bool(rule.get("auth"))
    return ACLRule(
        order=order,
        action=_parse_action(str(rule.get("action") or "deny")),
        src=str(rule.get("src") or rule.get("source") or "any"),
        dst=str(rule.get("dst") or rule.get("destination") or "any"),
        protocol=protocol,
        ports=ports,
        name=str(rule.get("name") or f"rule-{order}"),
        zone_from=str(rule.get("zone_from") or rule.get("from_zone") or ""),
        zone_to=str(rule.get("zone_to") or rule.get("to_zone") or ""),
        raw=json.dumps({k: v for k, v in rule.items() if k not in {"auth"}}, ensure_ascii=False, default=str),
        attributes=attrs,
    )


# ---------------------------------------------------------------------------
# Cisco IOS / NX-OS / ASA parser
# ---------------------------------------------------------------------------

def _cisco_addr(tokens: list[str], index: int) -> tuple[str, int]:
    if index >= len(tokens):
        return "any", index
    token = tokens[index]
    lowered = token.lower()
    if lowered == "any":
        return "any", index + 1
    if lowered == "host" and index + 1 < len(tokens):
        return f"{tokens[index + 1]}/32", index + 2
    if lowered in {"object", "object-group"} and index + 1 < len(tokens):
        return "any", index + 2
    if "/" in token:
        return token, index + 1
    if index + 1 < len(tokens) and re.match(r"^\d+\.\d+\.\d+\.\d+$", tokens[index + 1]):
        return f"{token}/{tokens[index + 1]}", index + 2
    if re.match(r"^\d+\.\d+\.\d+\.\d+$", token):
        return f"{token}/32", index + 1
    return "any", index + 1


def _cisco_ports(tokens: list[str], index: int) -> tuple[list[tuple[int, int]] | None, int]:
    if index >= len(tokens):
        return None, index
    keyword = tokens[index].lower()
    if keyword == "eq" and index + 1 < len(tokens):
        parsed = parse_port_spec(tokens[index + 1])
        return parsed, index + 2
    if keyword == "range" and index + 2 < len(tokens):
        parsed = parse_port_spec(f"{tokens[index + 1]}-{tokens[index + 2]}")
        return parsed, index + 3
    if keyword == "neq":
        return None, index + 2
    return None, index


def _parse_cisco_acl_line(tokens: list[str], *, order: int, name: str, zone_from: str = "", device: str = "") -> ACLRule | None:
    if len(tokens) < 3:
        return None
    action = _parse_action(tokens[0])
    protocol = tokens[1].lower()
    if protocol == "ip":
        protocol = "any"
    idx = 2
    src, idx = _cisco_addr(tokens, idx)
    src_ports, idx = _cisco_ports(tokens, idx)
    dst, idx = _cisco_addr(tokens, idx)
    dst_ports, idx = _cisco_ports(tokens, idx)
    ports = dst_ports if dst_ports is not None else src_ports
    return ACLRule(
        order=order,
        action=action,
        src=src,
        dst=dst,
        protocol=protocol,
        ports=ports,
        name=name,
        zone_from=zone_from,
        raw=" ".join(tokens),
        attributes={"device": device or None},
    )


def _parse_cisco(text: str, filename: str) -> NetworkBundle:
    bundle = NetworkBundle()
    hostname = ""
    interfaces: list[dict[str, Any]] = []
    current_iface: dict[str, Any] | None = None
    acl_blocks: dict[str, list[tuple[int, str]]] = {}
    current_acl: str | None = None
    acl_applied: dict[str, tuple[str, str]] = {}  # acl name -> (iface zone, direction)
    vlan_names: dict[str, str] = {}
    current_vlan: str | None = None
    acl_order = 0
    one_liner_acl: list[tuple[str, str]] = []
    routes: list[dict[str, Any]] = []
    features: set[str] = set()

    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("!"):
            if line.startswith("!"):
                current_acl = None
            continue
        tokens = line.split()
        lower = line.lower()
        head = tokens[0].lower()

        if head == "hostname" and len(tokens) > 1:
            hostname = tokens[1]
            continue
        if head == "vlan" and len(tokens) == 2 and tokens[1].isdigit():
            current_vlan = tokens[1]
            continue
        if head == "name" and current_vlan and len(tokens) > 1 and not line.startswith("nameif"):
            vlan_names[current_vlan] = " ".join(tokens[1:])
            continue
        if head == "interface" and len(tokens) > 1:
            iface_name = " ".join(tokens[1:])
            current_iface = {"name": iface_name, "zone": "", "ip": None, "cidr": None, "acl_in": None}
            interfaces.append(current_iface)
            current_acl = None
            continue
        if current_iface is not None:
            if head == "nameif" and len(tokens) > 1:
                current_iface["zone"] = tokens[1]
                continue
            if head == "zone-member" and len(tokens) > 2 and tokens[1].lower() == "security":
                current_iface["zone"] = tokens[2]
                continue
            if head == "ip" and len(tokens) > 2 and tokens[1].lower() == "address":
                cidr = _network_from_ip_mask(tokens[2], tokens[3] if len(tokens) > 3 else None)
                current_iface["ip"] = tokens[2]
                current_iface["cidr"] = cidr
                continue
            if head == "description":
                current_iface["description"] = " ".join(tokens[1:])
                continue
            if head == "switchport" and "access vlan" in lower:
                vlan_id = tokens[-1]
                current_iface["zone"] = vlan_names.get(vlan_id, f"VLAN-{vlan_id}")
                continue
            if head == "ip" and len(tokens) > 3 and tokens[1].lower() == "access-group":
                current_iface["acl_in"] = tokens[2]
                acl_applied[tokens[2]] = (current_iface.get("zone") or "", "in")
                continue
            if head in {"permit", "deny"} and current_acl:
                acl_order += 1
                acl_blocks.setdefault(current_acl, []).append((acl_order, line))
                continue
        if head == "zone-pair" and "security" in lower and "source" in lower and "destination" in lower:
            continue
        if head == "ip" and len(tokens) > 2 and tokens[1].lower() == "access-list":
            acl_type = tokens[2].lower()
            if acl_type in {"extended", "standard"} and len(tokens) > 3:
                current_acl = tokens[3]
                acl_blocks.setdefault(current_acl, [])
                continue
        if head == "access-list" and len(tokens) > 2:
            current_acl = None
            if tokens[2].lower() in {"extended", "standard"} and len(tokens) > 3:
                name = tokens[3]
                body = " ".join(tokens[4:])
            else:
                name = tokens[1]
                body = " ".join(tokens[3:]) if tokens[2].lower() in {"permit", "deny"} else " ".join(tokens[2:])
            if body:
                one_liner_acl.append((name, body))
            continue
        if current_acl and head in {"permit", "deny"}:
            acl_order += 1
            acl_blocks.setdefault(current_acl, []).append((acl_order, line))
            continue
        if head == "ip" and len(tokens) > 3 and tokens[1].lower() == "route":
            dst = tokens[2]
            if dst.lower() == "vrf":
                continue
            if "/" in dst:
                prefix = dst
                next_hop = tokens[3]
            elif len(tokens) > 4:
                prefix = _network_from_ip_mask(tokens[2], tokens[3]) or "0.0.0.0/0"
                next_hop = tokens[4]
            else:
                prefix = _network_from_ip_mask(tokens[2], tokens[3]) or "0.0.0.0/0"
                next_hop = None
            routes.append({"prefix": prefix, "next_hop": next_hop})
            continue
        if lower.startswith("transport input"):
            if "telnet" in lower or lower.endswith(" all"):
                features.add("telnet")
            continue
        if lower.startswith("ip http server") or lower.startswith("ip http secure-server"):
            if "secure-server" not in lower:
                features.add("http")
            continue
        if lower.startswith("snmp-server community"):
            features.add("snmp")
            continue
        if head == "username" and (" password " in f" {lower} " or " secret " in f" {lower} "):
            if " password " in f" {lower} ":
                features.add("plaintext_password")
            continue
        if head == "password" or (head == "enable" and len(tokens) > 1 and tokens[1].lower() in {"password", "secret"}):
            if "password" in lower:
                features.add("plaintext_password")
            continue
        if head == "access-group" and len(tokens) > 3:
            acl_name = tokens[1]
            iface_name = tokens[-1]
            iface = next((i for i in interfaces if i["name"].lower() == iface_name.lower()), None)
            if iface:
                acl_applied[acl_name] = (iface.get("zone") or "", "in")
            continue

    device_name = hostname or (filename.rsplit(".", 1)[0] if filename else "Cisco-Device")
    for iface in interfaces:
        zone_name = iface.get("zone") or iface["name"]
        iface["zone"] = zone_name
        bundle.ensure_zone(zone_name, cidr=iface.get("cidr"))
    device_interfaces = [
        {"name": i["name"], "zone": i["zone"], "ip": i.get("ip"), "cidr": i.get("cidr")} for i in interfaces
    ]
    has_acl = bool(acl_blocks or one_liner_acl)
    kind = "FIREWALL" if has_acl or any("security-level" in line.lower() for line in text.splitlines()) else ("SWITCH" if vlan_names else "ROUTER")
    bundle.ensure_device(
        device_name,
        kind=kind,
        vendor="cisco",
        interfaces=device_interfaces,
        features=sorted(features),
        routes=routes,
    )
    for iface in interfaces:
        if iface.get("acl_in"):
            acl_applied.setdefault(iface["acl_in"], (iface.get("zone") or "", "in"))

    def zone_for_acl(acl_name: str) -> str:
        return acl_applied.get(acl_name, ("", ""))[0]

    for acl_name, entries in acl_blocks.items():
        for order, line in entries:
            tokens = line.split()
            if tokens and tokens[0].lower() in {"permit", "deny"}:
                rule = _parse_cisco_acl_line(tokens, order=order, name=acl_name, zone_from=zone_for_acl(acl_name), device=device_name)
                if rule:
                    bundle.rules.append(rule)
    for idx, (acl_name, body) in enumerate(one_liner_acl, start=1):
        tokens = body.split()
        rule = _parse_cisco_acl_line(tokens, order=acl_order + idx, name=acl_name, zone_from=zone_for_acl(acl_name), device=device_name)
        if rule:
            bundle.rules.append(rule)
    if not interfaces and not has_acl and not routes:
        raise ApiError(422, "INVALID_NETWORK_CONFIG", "Không nhận diện được cấu hình thiết bị mạng Cisco (interface/ACL/route).")
    return bundle


# ---------------------------------------------------------------------------
# FortiGate parser
# ---------------------------------------------------------------------------

def _forti_service(tokens: list[str]) -> tuple[str, list[tuple[int, int]] | None]:
    if not tokens:
        return "any", None
    protocols: set[str] = set()
    ports: list[tuple[int, int]] = []
    any_service = False
    for token in tokens:
        upper = token.strip().strip('"').upper()
        if upper in {"ALL", "ANY"}:
            any_service = True
            continue
        if upper in FORTI_SERVICES:
            proto, ranges = FORTI_SERVICES[upper]
            if ranges is None and proto == "any":
                any_service = True
            elif ranges is None:
                protocols.add(proto)
            else:
                protocols.add(proto)
                for rng in ranges:
                    if rng not in ports:
                        ports.append(rng)
            continue
        match = re.match(r"^(TCP|UDP)/(\d+(?:-\d+)?)$", upper)
        if match:
            protocols.add(match.group(1).lower())
            parsed = parse_port_spec(match.group(2))
            if parsed:
                for rng in parsed:
                    if rng not in ports:
                        ports.append(rng)
    if any_service:
        return "any", None
    if not ports:
        return ("tcp" if protocols == {"tcp"} else "any"), None
    protocol = next(iter(protocols)) if len(protocols) == 1 else "tcp"
    return protocol, ports


def _parse_fortigate(text: str, filename: str) -> NetworkBundle:
    bundle = NetworkBundle()
    interfaces: dict[str, dict[str, Any]] = {}
    addresses: dict[str, str] = {}
    policies: list[dict[str, Any]] = []
    hostname = ""
    section = ""
    current: dict[str, Any] | None = None
    mode = ""

    def flush_current() -> None:
        nonlocal current
        if current is None:
            return
        if mode == "interface":
            interfaces[current.get("_name", "")] = current
        elif mode == "address":
            addresses[current.get("_name", "")] = current.get("subnet", "any")
        elif mode == "policy":
            policies.append(current)
        current = None

    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line:
            continue
        lower = line.lower()
        if lower.startswith("config "):
            flush_current()
            if lower.startswith("config system interface"):
                mode, section = "interface", "interface"
            elif lower.startswith("config firewall address"):
                mode, section = "address", "address"
            elif lower.startswith("config firewall policy"):
                mode, section = "policy", "policy"
            elif lower.startswith("config system global"):
                mode, section = "global", "global"
            else:
                mode, section = "", "other"
            continue
        if lower == "end":
            flush_current()
            mode, section = "", ""
            continue
        if lower.startswith("edit "):
            flush_current()
            name = line[5:].strip().strip('"')
            if mode == "interface":
                current = {"_name": name, "name": name, "alias": "", "ip": None, "allowaccess": [], "cidr": None}
            elif mode == "address":
                current = {"_name": name, "name": name, "subnet": "any"}
            elif mode == "policy":
                current = {"_id": name, "name": name, "srcintf": [], "dstintf": [], "srcaddr": [], "dstaddr": [], "service": [], "action": "deny", "status": "enable"}
            continue
        if lower == "next":
            flush_current()
            continue
        if lower.startswith("set ") and current is not None:
            rest = line[4:].strip()
            key, _, value = rest.partition(" ")
            key = key.lower()
            value = value.strip()
            if mode == "global" and key == "hostname":
                hostname = value.strip('"')
                continue
            if mode == "interface":
                if key == "alias":
                    current["alias"] = value.strip('"')
                elif key == "ip":
                    parts = value.split()
                    if len(parts) >= 2:
                        current["ip"] = parts[0]
                        current["cidr"] = _network_from_ip_mask(parts[0], parts[1])
                elif key == "allowaccess":
                    current["allowaccess"] = [t.lower() for t in value.split()]
            elif mode == "address":
                if key == "subnet":
                    parts = value.split()
                    if len(parts) >= 2:
                        current["subnet"] = _network_from_ip_mask(parts[0], parts[1]) or "any"
            elif mode == "policy":
                if key in {"srcintf", "dstintf", "srcaddr", "dstaddr", "service"}:
                    tokens = [t.strip('"') for t in value.split()]
                    current[key].extend(tokens)
                elif key in {"action", "status"}:
                    current[key] = value.strip('"').lower()
                elif key == "name":
                    current["name"] = value.strip('"')
            continue

    flush_current()
    if not interfaces and not policies:
        raise ApiError(422, "INVALID_NETWORK_CONFIG", "Không nhận diện được cấu hình FortiGate (system interface / firewall policy).")

    def zone_for(intf: str) -> str:
        info = interfaces.get(intf)
        if info and info.get("alias"):
            return info["alias"]
        return intf

    device_name = hostname or (filename.rsplit(".", 1)[0] if filename else "FortiGate")
    device_interfaces: list[dict[str, Any]] = []
    features: set[str] = set()
    admin_exposed: list[dict[str, Any]] = []
    for intf_name, info in interfaces.items():
        zone_name = info.get("alias") or intf_name
        bundle.ensure_zone(zone_name, cidr=info.get("cidr"), external=_is_external_name(zone_name) or _is_external_name(intf_name))
        device_interfaces.append({"name": intf_name, "zone": zone_name, "ip": info.get("ip"), "cidr": info.get("cidr")})
        allow = info.get("allowaccess") or []
        if any(p in CLEARTEXT_PROTOCOLS for p in allow):
            for p in allow:
                if p in CLEARTEXT_PROTOCOLS:
                    features.add(p)
        if bundle.zones.get(zone_name, {}).get("external") and any(p in {"ssh", "https", "http", "telnet"} for p in allow):
            admin_exposed.append({"zone": zone_name, "protocols": [p for p in allow if p in {"ssh", "https", "http", "telnet"}]})
    device = bundle.ensure_device(
        device_name,
        kind="FIREWALL",
        vendor="fortigate",
        interfaces=device_interfaces,
        features=sorted(features),
    )
    device["admin_exposed_interfaces"].extend(admin_exposed)

    for idx, policy in enumerate(policies, start=1):
        if policy.get("status") == "disable":
            continue
        src_zone = zone_for(policy["srcintf"][0]) if policy.get("srcintf") else "any"
        dst_zone = zone_for(policy["dstintf"][0]) if policy.get("dstintf") else "any"
        src_addrs = policy.get("srcaddr") or ["all"]
        dst_addrs = policy.get("dstaddr") or ["all"]
        src = "any" if any(a.lower() in {"all", "any"} for a in src_addrs) else addresses.get(src_addrs[0], "any")
        dst = "any" if any(a.lower() in {"all", "any"} for a in dst_addrs) else addresses.get(dst_addrs[0], "any")
        protocol, ports = _forti_service(policy.get("service") or ["ALL"])
        bundle.rules.append(
            ACLRule(
                order=idx,
                action=_parse_action(policy.get("action") or "deny"),
                src=src,
                dst=dst,
                protocol=protocol,
                ports=ports,
                name=policy.get("name") or f"policy-{policy.get('_id', idx)}",
                zone_from=src_zone,
                zone_to=dst_zone,
                raw=json.dumps({k: v for k, v in policy.items() if k != "_id"}, ensure_ascii=False),
                attributes={"device": device_name, "policy_id": policy.get("_id")},
            )
        )
    return bundle


# ---------------------------------------------------------------------------
# Palo Alto parser
# ---------------------------------------------------------------------------

def _pan_tokens(line: str) -> list[str]:
    tokens = re.findall(r"\[[^\]]*\]|\"[^\"]*\"|\S+", line)
    result: list[str] = []
    for token in tokens:
        if token.startswith("[") and token.endswith("]"):
            inner = token[1:-1].strip()
            result.extend([p.strip('"') for p in inner.split() if p.strip()])
        else:
            result.append(token.strip('"'))
    return result


def _pan_service(tokens: list[str]) -> tuple[str, list[tuple[int, int]] | None]:
    if not tokens:
        return "any", None
    protocols: set[str] = set()
    ports: list[tuple[int, int]] = []
    for token in tokens:
        lowered = token.lower()
        if lowered in {"any", "application-default"}:
            return "any", None
        if lowered in PAN_SERVICES:
            proto, ranges = PAN_SERVICES[lowered]
            protocols.add(proto)
            if ranges:
                for rng in ranges:
                    if rng not in ports:
                        ports.append(rng)
            continue
        match = re.match(r"^(tcp|udp)/(\d+(?:-\d+)?)$", lowered)
        if match:
            protocols.add(match.group(1))
            parsed = parse_port_spec(match.group(2))
            if parsed:
                ports.extend(parsed)
    if not ports:
        return "any", None
    return (next(iter(protocols)) if len(protocols) == 1 else "tcp"), ports


def _parse_paloalto(text: str, filename: str) -> NetworkBundle:
    bundle = NetworkBundle()
    interfaces: dict[str, dict[str, Any]] = {}
    addresses: dict[str, str] = {}
    rules: dict[str, dict[str, Any]] = {}
    hostname = ""
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line.startswith("set "):
            continue
        tokens = _pan_tokens(line)[1:]
        if len(tokens) < 3:
            continue
        if tokens[:2] == ["deviceconfig", "system"] and "hostname" in tokens:
            hostname = tokens[-1]
            continue
        if tokens[0] == "network" and tokens[1] == "interface" and "layer3" in tokens and "ip" in tokens:
            idx = tokens.index("ip")
            iface = tokens[3] if len(tokens) > 3 else "ethernet"
            if idx + 1 < len(tokens):
                ip = tokens[idx + 1]
                interfaces.setdefault(iface, {"name": iface, "zone": "", "ip": ip, "cidr": _network_from_ip_mask(ip)})
            continue
        if tokens[0] == "zone" and len(tokens) >= 4:
            zone_name = tokens[1]
            iface_tokens = tokens[4:] if len(tokens) > 4 else []
            for iface in iface_tokens:
                if iface in {"layer3", "layer2", "virtual-wire", "tap", "external"}:
                    continue
                interfaces.setdefault(iface, {"name": iface, "zone": zone_name, "ip": None, "cidr": None})
                interfaces[iface]["zone"] = zone_name
            bundle.ensure_zone(zone_name, external=_is_external_name(zone_name))
            continue
        if tokens[0] == "address" and len(tokens) >= 4 and tokens[2] in {"ip-netmask", "ip-range"}:
            addresses[tokens[1]] = tokens[3]
            continue
        if tokens[:3] == ["rulebase", "security", "rules"] and len(tokens) >= 5:
            rule_name = tokens[3]
            rule = rules.setdefault(rule_name, {"name": rule_name, "from": [], "to": [], "source": [], "destination": [], "service": [], "action": "deny"})
            field = tokens[4]
            values = tokens[5:]
            if field in {"from", "to", "source", "destination", "service"}:
                rule[field].extend(values)
            elif field == "action" and values:
                rule["action"] = values[0]
            continue
    if not interfaces and not rules:
        raise ApiError(422, "INVALID_NETWORK_CONFIG", "Không nhận diện được cấu hình Palo Alto (zone/rulebase).")
    device_name = hostname or (filename.rsplit(".", 1)[0] if filename else "PAN-Firewall")
    device_interfaces = []
    for iface in interfaces.values():
        zone_name = iface.get("zone") or iface["name"]
        bundle.ensure_zone(zone_name, cidr=iface.get("cidr"), external=_is_external_name(zone_name))
        device_interfaces.append({"name": iface["name"], "zone": zone_name, "ip": iface.get("ip"), "cidr": iface.get("cidr")})
    bundle.ensure_device(device_name, kind="FIREWALL", vendor="paloalto", interfaces=device_interfaces)
    for idx, rule in enumerate(rules.values(), start=1):
        from_zone = rule["from"][0] if rule["from"] else "any"
        to_zone = rule["to"][0] if rule["to"] else "any"
        src = "any" if any(s.lower() == "any" for s in rule["source"]) or not rule["source"] else addresses.get(rule["source"][0], "any")
        dst = "any" if any(s.lower() == "any" for s in rule["destination"]) or not rule["destination"] else addresses.get(rule["destination"][0], "any")
        protocol, ports = _pan_service(rule["service"])
        bundle.rules.append(
            ACLRule(
                order=idx,
                action=_parse_action(rule["action"]),
                src=src,
                dst=dst,
                protocol=protocol,
                ports=ports,
                name=rule["name"],
                zone_from=from_zone,
                zone_to=to_zone,
                raw=json.dumps(rule, ensure_ascii=False),
                attributes={"device": device_name},
            )
        )
    return bundle


# ---------------------------------------------------------------------------
# Firewall CSV parser
# ---------------------------------------------------------------------------

def _parse_csv(text: str, filename: str) -> NetworkBundle:
    bundle = NetworkBundle()
    reader = csv.DictReader(io.StringIO(text))
    if not reader.fieldnames:
        raise ApiError(422, "INVALID_NETWORK_CONFIG", "Tệp CSV firewall rỗng hoặc thiếu tiêu đề.")
    normalized = {name.strip().lower(): name for name in reader.fieldnames if name}
    if not {"action", "src", "dst"} <= set(normalized):
        raise ApiError(422, "INVALID_NETWORK_CONFIG", "CSV firewall cần các cột tối thiểu: action, src, dst.")
    device_name = "Firewall"
    count = 0
    for idx, row in enumerate(reader, start=1):
        get = lambda key, default="": row.get(normalized.get(key, ""), default) or default  # noqa: E731
        device_name = str(get("device", "Firewall")).strip() or "Firewall"
        zone_from = str(get("zone_from", "")).strip()
        zone_to = str(get("zone_to", "")).strip()
        src = str(get("src", "any")).strip() or "any"
        dst = str(get("dst", "any")).strip() or "any"
        if not zone_from:
            zone_from = "External" if normalize_network(src).prefixlen == 0 else "Internal"
        if not zone_to:
            zone_to = "Internal"
        bundle.ensure_zone(zone_from, external=_is_external_name(zone_from) or zone_from == "External")
        bundle.ensure_zone(zone_to, external=_is_external_name(zone_to))
        protocol = str(get("protocol", "any")).strip().lower() or "any"
        ports = parse_port_spec(get("port", "") or get("ports", ""))
        attrs: dict[str, Any] = {"device": device_name}
        auth_value = str(get("auth", "")).strip().lower()
        if auth_value in {"true", "yes", "1"}:
            attrs["auth"] = True
        rule = ACLRule(
            order=int(get("order", str(idx)) or idx),
            action=_parse_action(get("action", "deny")),
            src=src,
            dst=dst,
            protocol=protocol,
            ports=ports,
            name=str(get("name", f"rule-{idx}")),
            zone_from=zone_from,
            zone_to=zone_to,
            raw=json.dumps(row, ensure_ascii=False),
            attributes=attrs,
        )
        bundle.rules.append(rule)
        count += 1
    if count == 0:
        raise ApiError(422, "INVALID_NETWORK_CONFIG", "Tệp CSV firewall không có rule nào.")
    bundle.ensure_device(device_name, kind="FIREWALL", vendor="csv")
    return bundle


# ---------------------------------------------------------------------------
# Unified ingestion + graph builder
# ---------------------------------------------------------------------------

def _parse_bundle(data: bytes, filename: str) -> NetworkBundle:
    if not data or not data.strip():
        raise ApiError(422, "EMPTY_FILE", "Tệp cấu hình mạng rỗng.")
    lower = filename.lower()
    if is_zip_payload(data, filename):
        entries = safe_read_zip(data, filename)
        if len(entries) == 1:
            return _parse_bundle(entries[0][1], entries[0][0])
        bundle = NetworkBundle()
        for name, payload in entries:
            if name.lower().endswith((".md", ".txt")) and not payload.strip().startswith((b"{", b"{")):
                continue
            sub = _parse_bundle(payload, name)
            for zone in sub.zones.values():
                bundle.ensure_zone(zone["name"], trust_boundary=zone.get("trust_boundary"), external=zone.get("external"), cidrs=zone.get("cidrs"))
            for device in sub.devices.values():
                bundle.ensure_device(
                    device["name"],
                    kind=device["kind"],
                    vendor=device["vendor"],
                    zones=device["zones"],
                    interfaces=device["interfaces"],
                    features=sorted(device["features"]),
                    routes=device["routes"],
                )
                bundle.devices[device["name"]]["admin_exposed_interfaces"].extend(device.get("admin_exposed_interfaces") or [])
            bundle.rules.extend(sub.rules)
            bundle.hosts.extend(sub.hosts)
        return bundle
    text = data.decode("utf-8", errors="replace")
    stripped = text.lstrip()
    if lower.endswith(".csv"):
        return _parse_csv(text, filename)
    if stripped.startswith("{") or stripped.startswith("[") or re.search(r"(?m)^(network|zones|devices|acl|firewall_rules):", text):
        try:
            parsed = json.loads(text) if stripped.startswith(("{", "[")) else yaml.safe_load(text)
        except (json.JSONDecodeError, yaml.YAMLError) as exc:
            raise ApiError(422, "INVALID_NETWORK_CONFIG", "Không thể phân tích cấu hình mạng YAML/JSON.") from exc
        return _parse_structured(parsed)
    lower_text = text.lower()
    if "config firewall policy" in lower_text or "config system interface" in lower_text:
        return _parse_fortigate(text, filename)
    if "set rulebase security rules" in lower_text or re.search(r"(?m)^set zone ", text):
        return _parse_paloalto(text, filename)
    if any(token in lower_text for token in ("interface ", "access-list", "hostname ", "ip route", "nameif ", "transport input")):
        return _parse_cisco(text, filename)
    raise ApiError(422, "INVALID_NETWORK_CONFIG", "Không nhận diện được định dạng cấu hình mạng (Cisco/FortiGate/Palo Alto/YAML/CSV).")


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


def _add_net_finding(
    writer: IngestWriter,
    *,
    asset_key: str,
    rule_code: str,
    suffix: str,
    title: str,
    description: str,
    recommendation: str,
    severity: str,
    flags: dict[str, Any],
    evidence: dict[str, Any],
) -> None:
    writer.upsert_finding(
        {
            "source_domain": "NETWORK",
            "vuln_id": f"{rule_code}:{suffix}",
            "cve": None,
            "cwe": [],
            "title": title,
            "description": description,
            "recommendation": recommendation,
            "severity": severity,
            "stride_labels": map_rule_stride(rule_code),
            "stride_unmapped": not map_rule_stride(rule_code),
            "structured_flags": flags,
            "evidence": evidence,
            "required_evidence_hint": evidence_hint_for("NETWORK", rule_code),
        },
        asset_key,
    )


def ingest_network(writer: IngestWriter, data: bytes, filename: str) -> dict[str, Any]:
    bundle = _parse_bundle(data, filename)
    writer.batch.source_mode = "CONFIG"

    # Ensure an external zone exists when rules originate from "any".
    if not any(z.get("external") for z in bundle.zones.values()):
        needs_external = any(
            (not rule.zone_from and normalize_network(rule.src).prefixlen == 0) or _is_external_name(rule.zone_from)
            for rule in bundle.rules
        )
        if needs_external or not bundle.zones:
            bundle.ensure_zone("External", external=True)

    zone_nodes: dict[str, str] = {}
    for zone in bundle.zones.values():
        external = bool(zone.get("external"))
        name = zone["name"]
        if external and name.lower() in {"external", "wan", "internet", "outside", "untrust"}:
            node_key = writer.upsert_node(
                {
                    "node_key": EXTERNAL_NODE_KEY,
                    "layer": "NETWORK",
                    "kind": "EXTERNAL_ENTITY",
                    "name": "Internet / WAN",
                    "role_tech": "External Entity",
                    "zone": name,
                    "trust_boundary": "External",
                    "machine_segregation": "EXTERNAL",
                    "source_domain": "NETWORK",
                    "attributes": {
                        "is_external": True,
                        "identifiers": [{"type": "name", "value": "internet"}],
                        "zone_name": name,
                        "cidrs": zone.get("cidrs") or [],
                    },
                }
            )
        else:
            seg = "PERIMETER" if "dmz" in name.lower() else ("EXTERNAL" if external else "INTERNAL")
            node_key = writer.upsert_node(
                {
                    "node_key": f"net:zone:{slug_token(name)}",
                    "layer": "NETWORK",
                    "kind": "EXTERNAL_ENTITY" if external else "ZONE",
                    "name": name,
                    "role_tech": zone_role(name, external),
                    "zone": name,
                    "trust_boundary": zone.get("trust_boundary") or name,
                    "machine_segregation": seg,
                    "source_domain": "NETWORK",
                    "attributes": {
                        "is_external": external,
                        "identifiers": [{"type": "name", "value": f"zone {name}".lower()}],
                        "zone_name": name,
                        "cidrs": zone.get("cidrs") or [],
                    },
                }
            )
        zone_nodes[name] = node_key

    device_nodes: dict[str, str] = {}
    for device in bundle.devices.values():
        interfaces = device.get("interfaces") or []
        ips = [str(i["ip"]) for i in interfaces if i.get("ip")]
        identifiers = [{"type": "hostname", "value": device["name"].lower()}] + [{"type": "ip", "value": ip} for ip in ips]
        node_key = writer.upsert_node(
            {
                "node_key": f"net:device:{slug_token(device['name'])}",
                "layer": "NETWORK",
                "kind": device["kind"] if device["kind"] in {"FIREWALL", "ROUTER", "SWITCH"} else "FIREWALL",
                "name": device["name"],
                "role_tech": "Firewall" if device["kind"] == "FIREWALL" else ("Router" if device["kind"] == "ROUTER" else "Switch"),
                "zone": "PERIMETER",
                "trust_boundary": "Perimeter",
                "machine_segregation": "PERIMETER",
                "source_domain": "NETWORK",
                "attributes": {
                    "identifiers": identifiers,
                    "hostname": device["name"].lower(),
                    "ips": ips,
                    "vendor": device["vendor"],
                    "device_kind": device["kind"],
                    "zones": device.get("zones") or [],
                    "interfaces": interfaces,
                    "routes": device.get("routes") or [],
                    "admin_features": sorted(device.get("features") or []),
                },
            }
        )
        device_nodes[device["name"]] = node_key
        for iface in interfaces:
            zone = _zone_lookup(bundle, iface.get("zone") or "")
            if zone and iface.get("cidr"):
                bundle.ensure_zone(zone, cidr=iface["cidr"])

    if not device_nodes and bundle.rules:
        synthetic = "Firewall"
        device_nodes[synthetic] = writer.upsert_node(
            {
                "node_key": "net:device:firewall",
                "layer": "NETWORK",
                "kind": "FIREWALL",
                "name": synthetic,
                "role_tech": "Firewall",
                "zone": "PERIMETER",
                "trust_boundary": "Perimeter",
                "machine_segregation": "PERIMETER",
                "source_domain": "NETWORK",
                "attributes": {"identifiers": [], "vendor": "generic", "device_kind": "FIREWALL"},
            }
        )
        bundle.ensure_device(synthetic, kind="FIREWALL", vendor="generic")

    default_device = next(iter(device_nodes)) if device_nodes else None

    # Explicit hosts in bundle
    for host in bundle.hosts:
        zone_name = _zone_lookup(bundle, str(host.get("zone") or "")) or _infer_zone_for_ip(bundle, str(host["ip"])) or "Internal"
        zone = bundle.ensure_zone(zone_name)
        identifiers = [{"type": "ip", "value": str(host["ip"])}]
        if host.get("fqdn"):
            identifiers.append({"type": "fqdn", "value": str(host["fqdn"]).lower()})
        if host.get("hostname") or host.get("name"):
            identifiers.append({"type": "hostname", "value": str(host.get("hostname") or host.get("name")).lower()})
        writer.upsert_node(
            {
                "node_key": f"host:{host['ip']}",
                "layer": "NETWORK",
                "kind": "HOST",
                "name": str(host.get("name") or host.get("fqdn") or host["ip"]),
                "role_tech": str(host.get("role_tech") or "Máy chủ"),
                "zone": zone_name,
                "trust_boundary": zone.get("trust_boundary") or zone_name,
                "machine_segregation": "PERIMETER" if "dmz" in zone_name.lower() else "INTERNAL",
                "source_domain": "NETWORK",
                "attributes": {
                    "identifiers": identifiers,
                    "ip": str(host["ip"]),
                    "ips": [str(host["ip"])],
                    "fqdn": host.get("fqdn"),
                    "hostname": host.get("hostname") or host.get("name"),
                },
            }
        )

    # Attach existing hosts/workloads to zones by IP (LPM over zone CIDRs)
    zone_host_edges = 0
    for node in list(writer.nodes.values()):
        if node.kind in {"ZONE", "FIREWALL", "ROUTER", "SWITCH", "EXTERNAL_ENTITY"}:
            continue
        attrs = dict(node.attributes or {})
        ips = list(attrs.get("ips") or [])
        if attrs.get("ip") and attrs["ip"] not in ips:
            ips.append(attrs["ip"])
        for ip in ips:
            zone_name = _infer_zone_for_ip(bundle, str(ip))
            if not zone_name:
                continue
            zone = bundle.zones[zone_name]
            zone_node_key = zone_nodes.get(zone_name)
            if not zone_node_key or zone_node_key == node.node_key:
                continue
            if node.layer == "NETWORK" and node.kind == "HOST" and node.trust_boundary in {"Mạng nội bộ", "Internal", "External", ""}:
                updated = dict(attrs)
                updated["zone_name"] = zone_name
                node.attributes = updated
                node.zone = zone_name
                node.trust_boundary = zone.get("trust_boundary") or zone_name
                if "dmz" in zone_name.lower():
                    node.machine_segregation = "PERIMETER"
            writer.upsert_edge(
                {
                    "source_key": zone_node_key,
                    "target_key": node.node_key,
                    "layer": "NETWORK",
                    "kind": "CONTAINS",
                    "label": "Thành viên",
                    "provenance": "OBSERVED",
                    "attributes": {"zone": zone_name},
                }
            )
            zone_host_edges += 1
            break

    # Evaluate ACL rules per device and build zone flows
    rules_by_device: dict[str, list[ACLRule]] = {}
    for rule in bundle.rules:
        dev = rule.attributes.get("device") or default_device
        if dev not in device_nodes:
            dev = default_device
        if dev is None:
            continue
        rules_by_device.setdefault(dev, []).append(rule)

    external_zone = next((name for name, z in bundle.zones.items() if z.get("external")), None)
    internal_zones = [name for name, z in bundle.zones.items() if not z.get("external")]
    flow_edges = 0
    shadowed_total = 0
    any_any_total = 0

    for device_name, rules in rules_by_device.items():
        device_key = device_nodes[device_name]
        rules_sorted = sorted(rules, key=lambda r: r.order)
        shadowed = detect_shadowed_rules(rules_sorted)
        shadowed_total += len(shadowed)
        shadowed_orders = {item["rule_order"] for item in shadowed}
        for item in shadowed:
            _add_net_finding(
                writer,
                asset_key=device_key,
                rule_code="EVAT-NET-002",
                suffix=f"{item['rule_order']}",
                title="Rule firewall bị che khuất (shadowed)",
                description=f"Rule #{item['rule_order']} “{item['rule_name']}” không bao giờ được đánh giá vì đã bị rule #{item['shadowed_by_order']} “{item['shadowed_by_name']}” ({item['shadowed_by_action']}) phủ toàn bộ.",
                recommendation="Rà soát thứ tự rule, loại bỏ rule dư thừa hoặc thu hẹp rule phía trên.",
                severity="LOW",
                flags={},
                evidence={**item, "device": device_name},
            )

        aggregated: dict[tuple[str, str], dict[str, Any]] = {}
        for rule in rules_sorted:
            if rule.order in shadowed_orders:
                continue
            if rule.action != "ALLOW":
                continue
            src_net = normalize_network(rule.src)
            dst_net = normalize_network(rule.dst)
            from_zone = _zone_lookup(bundle, rule.zone_from) if rule.zone_from else None
            if from_zone is None and rule.zone_from and rule.zone_from.lower() != "any":
                from_zone = rule.zone_from
            if from_zone is None:
                if src_net.prefixlen == 0:
                    from_zone = external_zone
                else:
                    from_zone = _infer_zone_for_network(bundle, str(src_net)) or _infer_zone_for_ip(bundle, str(next(iter(src_net.hosts()), "0.0.0.0")))
            to_zones: list[str] = []
            if rule.zone_to and rule.zone_to.lower() != "any":
                to_zone = _zone_lookup(bundle, rule.zone_to) or rule.zone_to
                to_zones = [to_zone]
            elif dst_net.prefixlen == 0:
                to_zones = list(internal_zones)
            else:
                inferred = _infer_zone_for_network(bundle, str(dst_net)) or _infer_zone_for_ip(bundle, str(next(iter(dst_net.hosts()), "0.0.0.0")))
                if inferred:
                    to_zones = [inferred]
            if not from_zone:
                continue
            if from_zone not in zone_nodes:
                bundle.ensure_zone(from_zone)
                zone_nodes[from_zone] = writer.upsert_node(
                    {
                        "node_key": f"net:zone:{slug_token(from_zone)}",
                        "layer": "NETWORK",
                        "kind": "ZONE",
                        "name": from_zone,
                        "role_tech": zone_role(from_zone),
                        "zone": from_zone,
                        "trust_boundary": from_zone,
                        "machine_segregation": "INTERNAL",
                        "source_domain": "NETWORK",
                        "attributes": {"identifiers": [{"type": "name", "value": f"zone {from_zone}".lower()}], "zone_name": from_zone},
                    }
                )
            is_any_any = is_any_any_allow(rule)
            if is_any_any:
                any_any_total += 1
                _add_net_finding(
                    writer,
                    asset_key=device_key,
                    rule_code="EVAT-NET-001",
                    suffix=rule.name or f"rule-{rule.order}",
                    title="Firewall cho phép Any-Any (ALLOW toàn bộ)",
                    description=f"Rule #{rule.order} “{rule.name}” trên {device_name} cho phép mọi nguồn tới mọi đích, mọi giao thức/cổng.",
                    recommendation="Thay bằng rule tối thiểu theo vùng, dịch vụ và cổng cụ thể; đặt deny mặc định.",
                    severity="HIGH",
                    flags={"any_any": True},
                    evidence={"device": device_name, "order": rule.order, "name": rule.name, "raw": rule.raw, "zone_from": from_zone, "zone_to": to_zones},
                )
            label = _service_label(rule.protocol, rule.ports)
            auth = bool(rule.attributes.get("auth"))
            rule_ports = [p for rng in (rule.ports or []) for p in rng]
            tls = bool(rule.ports) and (rule.protocol or "").lower() == "tcp" and all(p in TLS_PORTS for p in rule_ports)
            for to_zone in to_zones:
                if to_zone == from_zone or to_zone not in zone_nodes:
                    continue
                key = (from_zone, to_zone)
                entry = aggregated.setdefault(
                    key,
                    {"labels": [], "tls": True, "auth": True, "rules": [], "protocol": rule.protocol, "port": rule_ports[0] if rule_ports else None, "any_any": False},
                )
                if label not in entry["labels"]:
                    entry["labels"].append(label)
                entry["tls"] = entry["tls"] and tls and bool(rule.ports)
                entry["auth"] = entry["auth"] and auth
                entry["any_any"] = entry["any_any"] or is_any_any
                entry["rules"].append({"order": rule.order, "name": rule.name, "label": label, "action": rule.action})
                if entry["port"] is None and rule_ports:
                    entry["port"] = rule_ports[0]
                if from_zone == external_zone or (external_zone and bundle.zones.get(from_zone, {}).get("external")):
                    exposed_ports = sorted(set(rule_ports) & ADMIN_SERVICES)
                    if exposed_ports:
                        _add_net_finding(
                            writer,
                            asset_key=device_key,
                            rule_code="EVAT-NET-005",
                            suffix=f"{rule.name or rule.order}-{to_zone}",
                            title="Dịch vụ quản trị mở từ vùng không tin cậy",
                            description=f"Rule “{rule.name}” cho phép cổng quản trị {exposed_ports} từ {from_zone} vào {to_zone}.",
                            recommendation="Giới hạn quản trị qua VPN/bastion, chỉ cho phép IP quản trị và dùng SSH/HTTPS thay giao thức rõ.",
                            severity="HIGH",
                            flags={"exposed_admin_port": True, **({"cleartext_secret": True} if set(exposed_ports) & {23, 161} else {})},
                            evidence={"device": device_name, "rule": rule.name, "from_zone": from_zone, "to_zone": to_zone, "ports": exposed_ports},
                        )

        for (from_zone, to_zone), entry in aggregated.items():
            label = " · ".join(entry["labels"][:3]) + ("…" if len(entry["labels"]) > 3 else "")
            common = {
                "layer": "NETWORK",
                "kind": "FLOW",
                "protocol": str(entry["protocol"] or "any").lower(),
                "port": entry["port"],
                "label": label,
                "provenance": "OBSERVED",
                "has_tls": bool(entry["tls"]) and not entry["any_any"],
                "has_auth": bool(entry["auth"]) and not entry["any_any"],
                "attributes": {"device": device_name, "zone_from": from_zone, "zone_to": to_zone, "rules": entry["rules"], "services": entry["labels"], "any_any": entry["any_any"], "flow_pair": f"{device_name}|{from_zone}->{to_zone}"},
            }
            writer.upsert_edge({**common, "source_key": zone_nodes[from_zone], "target_key": device_key, "attributes": {**common["attributes"], "direction": "to_firewall"}})
            writer.upsert_edge({**common, "source_key": device_key, "target_key": zone_nodes[to_zone], "attributes": {**common["attributes"], "direction": "from_firewall"}})
            flow_edges += 2

    # Device cleartext management findings
    for device in bundle.devices.values():
        device_key = device_nodes.get(device["name"])
        if not device_key:
            continue
        for feature in sorted(device.get("features") or []):
            if feature not in CLEARTEXT_PROTOCOLS and feature not in {"cleartext_management", "plaintext_password"}:
                continue
            _add_net_finding(
                writer,
                asset_key=device_key,
                rule_code="EVAT-NET-003",
                suffix=feature,
                title=f"Giao thức quản trị không mã hóa ({feature})",
                description=f"Thiết bị {device['name']} bật hoặc lưu thông tin quản trị ở dạng rõ: {feature}.",
                recommendation="Tắt telnet/http/snmp v1-v2c; dùng SSH/HTTPS/SNMPv3 và lưu mật khẩu dạng hash an toàn.",
                severity="HIGH",
                flags={"cleartext_secret": True},
                evidence={"device": device["name"], "feature": feature},
            )
        for exposed in device.get("admin_exposed_interfaces") or []:
            _add_net_finding(
                writer,
                asset_key=device_key,
                rule_code="EVAT-NET-005",
                suffix=f"iface-{exposed.get('zone')}",
                title="Giao diện quản trị mở trên vùng không tin cậy",
                description=f"Thiết bị {device['name']} cho phép quản trị {', '.join(exposed.get('protocols') or [])} trên vùng {exposed.get('zone')}.",
                recommendation="Chỉ cho phép quản trị từ vùng quản trị/VPN, tắt http/telnet và giới hạn trusted hosts.",
                severity="HIGH",
                flags={"exposed_admin_port": True},
                evidence={"device": device["name"], "zone": exposed.get("zone"), "protocols": exposed.get("protocols") or []},
            )

    writer.deactivate_missing_findings("NETWORK", scope_assets=None)
    return {
        "source_mode": "CONFIG",
        "zones": len(bundle.zones),
        "devices": len(device_nodes),
        "rules": len(bundle.rules),
        "shadowed_rules": shadowed_total,
        "any_any_rules": any_any_total,
        "flows": flow_edges,
        "host_links": zone_host_edges,
    }
