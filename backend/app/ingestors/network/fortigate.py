from __future__ import annotations

import ipaddress
import json
import re
from typing import Any

from app.core.errors import ApiError
from app.engines.acl import ACLRule, parse_port_spec
from app.ingestors.network.common import (
    CLEARTEXT_PROTOCOLS,
    NetworkBundle,
    _is_external_name,
    _network_from_ip_mask,
    _parse_action,
)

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
    "LDAP": ("tcp", [(389, 389)]),
    "LDAPS": ("tcp", [(636, 636)]),
    "NTP": ("udp", [(123, 123)]),
    "FTP": ("tcp", [(21, 21)]),
    "TFTP": ("udp", [(69, 69)]),
    "SIP": ("udp", [(5060, 5060)]),
    "WINRM": ("tcp", [(5985, 5985), (5986, 5986)]),
}


def _forti_tokens(value: str) -> list[str]:
    tokens = re.findall(r'"[^"]*"|\S+', str(value or ""))
    return [token.strip('"') for token in tokens if token.strip('"')]


def _ports_from_forti(value: str) -> list[tuple[int, int]] | None:
    ranges: list[tuple[int, int]] = []
    for token in re.findall(r"\d+(?:-\d+)?", str(value or "")):
        parsed = parse_port_spec(token)
        if parsed:
            for rng in parsed:
                if rng not in ranges:
                    ranges.append(rng)
    return ranges or None


def _summarize_range(start: str, end: str) -> list[str] | None:
    try:
        first = ipaddress.ip_address(start)
        last = ipaddress.ip_address(end)
        if first.version != last.version or int(last) < int(first):
            return None
        return [str(net) for net in ipaddress.summarize_address_range(first, last)]
    except ValueError:
        return None


def _parse_fortigate(text: str, filename: str) -> NetworkBundle:
    bundle = NetworkBundle()
    interfaces: dict[str, dict[str, Any]] = {}
    addresses: dict[str, list[str] | None] = {}
    addrgrps: dict[str, list[str]] = {}
    service_defs: dict[str, list[tuple[str, list[tuple[int, int]] | None]]] = {}
    service_groups: dict[str, list[str]] = {}
    policies: list[dict[str, Any]] = []
    hostname = ""
    mode = ""
    current: dict[str, Any] | None = None
    warnings: list[tuple[str, str]] = []

    def warn(message: str) -> None:
        item = ("UNRESOLVED_OBJECT", message)
        if item not in warnings:
            warnings.append(item)

    def flush_current() -> None:
        nonlocal current
        if current is None:
            return
        if mode == "interface":
            interfaces[current.get("_name", "")] = current
        elif mode == "address":
            cidrs = current.get("cidrs")
            if cidrs is None and current.get("start_ip") and current.get("end_ip"):
                cidrs = _summarize_range(current["start_ip"], current["end_ip"])
            addresses[current.get("_name", "")] = cidrs
        elif mode == "addrgrp":
            addrgrps[current.get("_name", "")] = list(current.get("member") or [])
        elif mode == "service_custom":
            service_defs[current.get("_name", "")] = current
        elif mode == "service_group":
            service_groups[current.get("_name", "")] = list(current.get("member") or [])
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
                mode = "interface"
            elif lower.startswith("config firewall address"):
                mode = "address"
            elif lower.startswith("config firewall addrgrp"):
                mode = "addrgrp"
            elif lower.startswith("config firewall service custom"):
                mode = "service_custom"
            elif lower.startswith("config firewall service group"):
                mode = "service_group"
            elif lower.startswith("config firewall policy"):
                mode = "policy"
            elif lower.startswith("config system global"):
                mode = "global"
            else:
                mode = "other"
            continue
        if lower == "end":
            flush_current()
            mode = ""
            continue
        if lower.startswith("edit "):
            flush_current()
            name = line[5:].strip().strip('"')
            if mode == "interface":
                current = {"_name": name, "name": name, "alias": "", "ip": None, "allowaccess": [], "cidr": None}
            elif mode == "address":
                current = {"_name": name, "name": name, "subnet": "any", "type": "", "start_ip": None, "end_ip": None, "cidrs": None}
            elif mode == "addrgrp":
                current = {"_name": name, "name": name, "member": []}
            elif mode == "service_custom":
                current = {"_name": name, "name": name, "protocol": "TCP", "tcp": None, "udp": None, "sctp": None, "specs": []}
            elif mode == "service_group":
                current = {"_name": name, "name": name, "member": []}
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
                    current["allowaccess"] = [t.lower() for t in _forti_tokens(value)]
            elif mode == "address":
                if key == "type":
                    current["type"] = value.strip('"').lower()
                elif key == "subnet":
                    parts = value.split()
                    if len(parts) >= 2:
                        cidr = _network_from_ip_mask(parts[0], parts[1])
                        current["cidrs"] = [cidr] if cidr else None
                    else:
                        cidr = _network_from_ip_mask(parts[0]) if parts else None
                        current["cidrs"] = [cidr] if cidr else None
                elif key == "start-ip":
                    current["start_ip"] = value.strip('"')
                elif key == "end-ip":
                    current["end_ip"] = value.strip('"')
                elif key == "wildcard":
                    parts = value.split()
                    if len(parts) >= 2 and re.match(r"^\d+\.\d+\.\d+\.\d+$", parts[0]) and re.match(r"^\d+\.\d+\.\d+\.\d+$", parts[1]):
                        try:
                            ip_int = int(ipaddress.IPv4Address(parts[0]))
                            wildcard = int(ipaddress.IPv4Address(parts[1]))
                            start = ip_int & ~wildcard
                            end = start | wildcard
                            current["cidrs"] = _summarize_range(str(ipaddress.IPv4Address(start)), str(ipaddress.IPv4Address(end)))
                        except ValueError:
                            current["cidrs"] = None
            elif mode == "addrgrp":
                if key == "member":
                    for token in _forti_tokens(value):
                        if token not in current["member"]:
                            current["member"].append(token)
            elif mode == "service_custom":
                if key == "protocol":
                    current["protocol"] = value.strip('"').upper()
                elif key == "tcp-portrange":
                    current["tcp"] = _ports_from_forti(value)
                elif key == "udp-portrange":
                    current["udp"] = _ports_from_forti(value)
                elif key == "sctp-portrange":
                    current["sctp"] = _ports_from_forti(value)
            elif mode == "service_group":
                if key == "member":
                    for token in _forti_tokens(value):
                        if token not in current["member"]:
                            current["member"].append(token)
            elif mode == "policy":
                if key in {"srcintf", "dstintf", "srcaddr", "dstaddr", "service"}:
                    for token in _forti_tokens(value):
                        if token not in current[key]:
                            current[key].append(token)
                elif key in {"action", "status"}:
                    current[key] = value.strip('"').lower()
                elif key == "name":
                    current["name"] = value.strip('"')
            continue

    flush_current()

    # Finalize service custom definitions
    for name, info in list(service_defs.items()):
        specs: list[tuple[str, list[tuple[int, int]] | None]] = []
        protocol = str(info.get("protocol") or "TCP").upper() if isinstance(info, dict) else "TCP"
        if isinstance(info, dict):
            tcp = info.get("tcp")
            udp = info.get("udp")
            sctp = info.get("sctp")
            if protocol == "TCP" and tcp:
                specs.append(("tcp", tcp))
            elif protocol == "UDP" and udp:
                specs.append(("udp", udp))
            elif protocol == "SCTP" and sctp:
                specs.append(("sctp", sctp))
            else:
                if tcp:
                    specs.append(("tcp", tcp))
                if udp:
                    specs.append(("udp", udp))
                if sctp:
                    specs.append(("sctp", sctp))
                if not specs:
                    if protocol in {"ICMP", "ICMP6"}:
                        specs.append(("icmp", None))
                    elif protocol in {"IP", "ANY"}:
                        specs.append(("any", None))
                    else:
                        specs.append((protocol.lower() if protocol else "any", None))
        service_defs[name] = specs

    def lookup(mapping: dict[str, Any], name: str) -> Any:
        if name in mapping:
            return mapping[name]
        lowered = name.lower()
        for key, value in mapping.items():
            if key.lower() == lowered:
                return value
        return None

    def resolve_address(name: str, stack: tuple[str, ...] = ()) -> list[str] | None:
        token = str(name or "").strip()
        if not token:
            return None
        if token.lower() in {"all", "any"}:
            return ["any"]
        if token in stack or token.lower() in stack:
            warn(f"Tham chiếu vòng trong địa chỉ FortiGate: {token}")
            return None
        if lookup(addresses, token) is not None:
            cidrs = lookup(addresses, token)
            if cidrs:
                return list(cidrs)
            warn(f"Địa chỉ FortiGate không phân giải được thành CIDR: {token}")
            return None
        group = lookup(addrgrps, token)
        if group is not None:
            result: list[str] = []
            for member in group:
                sub = resolve_address(member, stack + (token,))
                if sub is None:
                    return None
                result.extend(sub)
            if not result:
                warn(f"Nhóm địa chỉ FortiGate rỗng hoặc không phân giải được: {token}")
                return None
            return sorted(set(result))
        warn(f"Không tìm thấy address/addrgrp FortiGate: {token}")
        return None

    def resolve_service(name: str, stack: tuple[str, ...] = ()) -> list[tuple[str, list[tuple[int, int]] | None]] | None:
        token = str(name or "").strip()
        if not token:
            return None
        upper = token.upper()
        if upper in {"ALL", "ANY"}:
            return [("any", None)]
        if token in stack or token.lower() in stack:
            warn(f"Tham chiếu vòng trong service FortiGate: {token}")
            return None
        if upper in FORTI_SERVICES:
            proto, ranges = FORTI_SERVICES[upper]
            return [(proto, ranges)]
        match = re.match(r"^(TCP|UDP)/(\d+(?:-\d+)?)$", upper)
        if match:
            parsed = parse_port_spec(match.group(2))
            return [(match.group(1).lower(), parsed)]
        custom = lookup(service_defs, token)
        if custom is not None:
            if not custom:
                warn(f"Service custom FortiGate không có port: {token}")
                return None
            return list(custom)
        group = lookup(service_groups, token)
        if group is not None:
            result: list[tuple[str, list[tuple[int, int]] | None]] = []
            for member in group:
                sub = resolve_service(member, stack + (token,))
                if sub is None:
                    return None
                result.extend(sub)
            if not result:
                warn(f"Service group FortiGate rỗng hoặc không phân giải được: {token}")
                return None
            return result
        warn(f"Không tìm thấy service/service group FortiGate: {token}")
        return None

    if not interfaces and not policies:
        raise ApiError(422, "INVALID_NETWORK_CONFIG", "Không nhận diện được cấu hình FortiGate (system interface / firewall policy).")

    def zone_for(intf: str) -> str:
        info = lookup(interfaces, intf)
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

    rule_order = 0
    for idx, policy in enumerate(policies, start=1):
        if policy.get("status") == "disable":
            continue
        src_zone = zone_for(policy["srcintf"][0]) if policy.get("srcintf") else "any"
        dst_zone = zone_for(policy["dstintf"][0]) if policy.get("dstintf") else "any"
        src_tokens = policy.get("srcaddr") or ["all"]
        dst_tokens = policy.get("dstaddr") or ["all"]
        service_tokens = policy.get("service") or ["ALL"]
        src_cidrs: list[str] = []
        dst_cidrs: list[str] = []
        unresolved = False
        for token in src_tokens:
            resolved = resolve_address(token)
            if resolved is None:
                unresolved = True
                break
            if "any" in resolved:
                src_cidrs = ["any"]
                break
            for cidr in resolved:
                if cidr not in src_cidrs:
                    src_cidrs.append(cidr)
        if unresolved:
            continue
        for token in dst_tokens:
            resolved = resolve_address(token)
            if resolved is None:
                unresolved = True
                break
            if "any" in resolved:
                dst_cidrs = ["any"]
                break
            for cidr in resolved:
                if cidr not in dst_cidrs:
                    dst_cidrs.append(cidr)
        if unresolved:
            continue
        service_specs: list[tuple[str, list[tuple[int, int]] | None]] = []
        for token in service_tokens:
            resolved = resolve_service(token)
            if resolved is None:
                unresolved = True
                break
            for spec in resolved:
                if spec not in service_specs:
                    service_specs.append(spec)
        if unresolved or not service_specs:
            continue
        if not src_cidrs:
            src_cidrs = ["any"]
        if not dst_cidrs:
            dst_cidrs = ["any"]
        for src in src_cidrs:
            for dst in dst_cidrs:
                for protocol, ports in service_specs:
                    rule_order += 1
                    bundle.rules.append(
                        ACLRule(
                            order=rule_order,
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
    for code, message in warnings:
        bundle.add_warning(code, message)
    return bundle
