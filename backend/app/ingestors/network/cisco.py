from __future__ import annotations

import ipaddress
import re
from typing import Any

from app.core.errors import ApiError
from app.engines.acl import ACLRule, parse_port_spec
from app.ingestors.network.common import (
    NetworkBundle,
    _network_from_ip_mask,
    _parse_action,
)

SERVICE_PORTS: dict[str, int] = {
    "ftp-data": 20,
    "ftp": 21,
    "ssh": 22,
    "telnet": 23,
    "smtp": 25,
    "domain": 53,
    "dns": 53,
    "www": 80,
    "http": 80,
    "pop3": 110,
    "ntp": 123,
    "imap4": 143,
    "snmp": 161,
    "ldap": 389,
    "https": 443,
    "ldaps": 636,
    "isakmp": 500,
    "syslog": 514,
    "ldapssl": 636,
    "sqlnet": 1521,
    "ms-sql-s": 1433,
    "ms-sql": 1433,
    "postgresql": 5432,
    "postgres": 5432,
    "mysql": 3306,
    "rdp": 3389,
    "ms-wbt-server": 3389,
    "tftp": 69,
    "kerberos": 88,
    "kpasswd": 464,
    "citrix-ica": 1494,
    "pptp": 1723,
    "radius": 1812,
    "radius-acct": 1813,
    "nfs": 2049,
    "sip": 5060,
    "rdp-tcp": 3389,
    "echo": 7,
    "discard": 9,
    "daytime": 13,
    "chargen": 19,
}


def _service_ports(name: str) -> list[tuple[int, int]] | None:
    token = str(name or "").strip().lower()
    if not token:
        return None
    if token in {"any", "all"}:
        return None
    if token in SERVICE_PORTS:
        port = SERVICE_PORTS[token]
        return [(port, port)]
    parsed = parse_port_spec(token)
    return parsed


def _summarize_range(start: str, end: str) -> list[str] | None:
    try:
        first = ipaddress.ip_address(start)
        last = ipaddress.ip_address(end)
        if first.version != last.version or int(last) < int(first):
            return None
        return [str(net) for net in ipaddress.summarize_address_range(first, last)]
    except ValueError:
        return None


def _cidr_from_netmask(ip: str, mask: str | None) -> str | None:
    text = str(ip or "").strip()
    if not text:
        return None
    if "/" in text:
        try:
            return str(ipaddress.ip_network(text, strict=False))
        except ValueError:
            return None
    if mask:
        prefix = mask.strip().lstrip("/")
        try:
            if prefix.isdigit():
                return str(ipaddress.ip_network(f"{text}/{prefix}", strict=False))
            return str(ipaddress.ip_network(f"{text}/{prefix}", strict=False))
        except ValueError:
            return None
    try:
        return str(ipaddress.ip_network(f"{text}/32", strict=False))
    except ValueError:
        return None


class CiscoResolver:
    def __init__(self) -> None:
        self.network_objects: dict[str, list[str]] = {}
        self.network_groups: dict[str, list[str]] = {}
        self.service_objects: dict[str, list[str]] = {}
        self.service_groups: dict[str, list[str]] = {}
        self.service_group_proto: dict[str, str] = {}
        self.warnings: list[tuple[str, str]] = []

    def warn(self, message: str) -> None:
        item = ("UNRESOLVED_OBJECT", message)
        if item not in self.warnings:
            self.warnings.append(item)

    def resolve_network(self, name: str, stack: tuple[str, ...] = ()) -> list[str] | None:
        key = str(name or "").strip()
        if not key:
            return None
        lowered = key.lower()
        if lowered in {"any", "any4", "all"}:
            return ["any"]
        if key in stack or lowered in stack:
            self.warn(f"Tham chiếu vòng trong object/group mạng Cisco: {key}")
            return None
        if key in self.network_objects:
            result: list[str] = []
            for line in self.network_objects[key]:
                tokens = line.split()
                if not tokens:
                    continue
                head = tokens[0].lower()
                if head == "host" and len(tokens) > 1:
                    cidr = _cidr_from_netmask(tokens[1], None)
                    if cidr:
                        result.append(cidr)
                elif head == "subnet" and len(tokens) > 2:
                    cidr = _cidr_from_netmask(tokens[1], tokens[2])
                    if cidr:
                        result.append(cidr)
                elif head == "range" and len(tokens) > 2:
                    result.extend(_summarize_range(tokens[1], tokens[2]) or [])
                elif head == "fqdn":
                    self.warn(f"Object network {key} dùng fqdn không phân giải được thành CIDR: {line}")
                else:
                    cidr = _cidr_from_netmask(tokens[0], tokens[1] if len(tokens) > 1 else None)
                    if cidr:
                        result.append(cidr)
            if not result:
                self.warn(f"Object network Cisco không có địa chỉ phân giải được: {key}")
                return None
            return sorted(set(result))
        if key in self.network_groups:
            result = []
            for line in self.network_groups[key]:
                tokens = line.split()
                if not tokens:
                    continue
                head = tokens[0].lower()
                if head in {"group-object"} and len(tokens) > 1:
                    sub = self.resolve_network(tokens[1], stack + (key,))
                    if sub is None:
                        return None
                    result.extend(sub)
                elif head in {"network-object", "object"} and len(tokens) > 1:
                    rest = tokens[1:]
                    if rest[0].lower() == "object" and len(rest) > 1:
                        sub = self.resolve_network(rest[1], stack + (key,))
                        if sub is None:
                            return None
                        result.extend(sub)
                    elif rest[0].lower() == "host" and len(rest) > 1:
                        cidr = _cidr_from_netmask(rest[1], None)
                        if cidr:
                            result.append(cidr)
                    else:
                        cidr = _cidr_from_netmask(rest[0], rest[1] if len(rest) > 1 else None)
                        if cidr:
                            result.append(cidr)
                elif head == "host" and len(tokens) > 1:
                    cidr = _cidr_from_netmask(tokens[1], None)
                    if cidr:
                        result.append(cidr)
                else:
                    cidr = _cidr_from_netmask(tokens[0], tokens[1] if len(tokens) > 1 else None)
                    if cidr:
                        result.append(cidr)
            if not result:
                self.warn(f"Object-group network Cisco không phân giải được: {key}")
                return None
            return sorted(set(result))
        self.warn(f"Không tìm thấy object/group mạng Cisco: {key}")
        return None

    def resolve_service(self, name: str, stack: tuple[str, ...] = ()) -> list[tuple[str, list[tuple[int, int]] | None]] | None:
        key = str(name or "").strip()
        if not key:
            return None
        lowered = key.lower()
        if lowered in {"any", "all"}:
            return [("any", None)]
        if key in stack or lowered in stack:
            self.warn(f"Tham chiếu vòng trong object/group service Cisco: {key}")
            return None
        if key in self.service_objects or key in self.service_groups:
            raw = self.service_objects.get(key, []) if key in self.service_objects else self.service_groups.get(key, [])
            default_proto = self.service_group_proto.get(key, "tcp")
            result: list[tuple[str, list[tuple[int, int]] | None]] = []
            for line in raw:
                parsed = self._parse_service_entry(line.split(), default_proto=default_proto)
                if parsed is None:
                    continue
                proto, ports = parsed
                if proto == "__GROUP__":
                    sub = self.resolve_service(ports or "", stack + (key,))
                    if sub is None:
                        return None
                    result.extend(sub)
                else:
                    result.append((proto, ports))
            if not result:
                self.warn(f"Object/group service Cisco không phân giải được: {key}")
                return None
            return result
        ports = _service_ports(key)
        if ports is not None:
            return [("tcp", ports)]
        self.warn(f"Không tìm thấy object/group service Cisco: {key}")
        return None

    def _parse_service_entry(self, tokens: list[str], default_proto: str = "") -> tuple[str, Any] | None:
        if not tokens:
            return None
        head = tokens[0].lower()
        if head in {"group-object", "object"} and len(tokens) > 1:
            name = tokens[1]
            if head == "object" and name.lower() in {"service", "object"} and len(tokens) > 2:
                name = tokens[2]
            return ("__GROUP__", name)
        if head in {"service-object", "service"}:
            rest = tokens[1:]
            proto = default_proto or "tcp"
            if rest and rest[0].lower() in {"tcp", "udp", "tcp-udp", "icmp", "ip"}:
                proto_token = rest[0].lower()
                if proto_token == "tcp-udp":
                    proto = "tcp"
                elif proto_token == "ip":
                    proto = "any"
                else:
                    proto = proto_token
                rest = rest[1:]
            if rest and rest[0].lower() == "object" and len(rest) > 1:
                return ("__GROUP__", rest[1])
            ports = self._parse_port_clause(rest)
            if ports is False:
                return None
            if ports is None and proto in {"icmp", "any"}:
                return (proto, None)
            if ports is None:
                # service keyword without explicit port (e.g. service tcp) means all ports of protocol
                return (proto, None)
            return (proto, ports)
        if head == "port-object":
            ports = self._parse_port_clause(tokens[1:])
            if ports is False:
                return None
            return (default_proto or "tcp", ports)
        # bare port clause in object-group service
        if head in {"eq", "range", "neq", "lt", "gt"}:
            ports = self._parse_port_clause(tokens)
            if ports is False:
                return None
            return (default_proto or "tcp", ports)
        return None

    def _parse_port_clause(self, tokens: list[str]) -> list[tuple[int, int]] | None | bool:
        """Return ports, None for any/unspecified, or False for unresolved service name."""
        idx = 0
        dest_ports: list[tuple[int, int]] | None = None
        source_ports: list[tuple[int, int]] | None = None
        saw_clause = False
        while idx < len(tokens):
            token = tokens[idx].lower()
            if token in {"source", "destination"}:
                target = token
                idx += 1
                continue
            if token in {"eq", "range", "neq", "lt", "gt"}:
                target = "dest"
                if idx > 0 and tokens[idx - 1].lower() in {"source", "destination"}:
                    target = tokens[idx - 1].lower()
                saw_clause = True
                if token == "eq" and idx + 1 < len(tokens):
                    value = tokens[idx + 1]
                    parsed = _service_ports(value)
                    if parsed is None:
                        if str(value).lower() in {"any", "all"}:
                            parsed = None
                        else:
                            self.warn(f"Không phân giải được service/port Cisco: {value}")
                            return False
                    if target == "source":
                        source_ports = parsed
                    else:
                        dest_ports = parsed
                    idx += 2
                    continue
                if token == "range" and idx + 2 < len(tokens):
                    left, right = tokens[idx + 1], tokens[idx + 2]
                    left_ports = _service_ports(left)
                    right_ports = _service_ports(right)
                    if left_ports is None or right_ports is None:
                        self.warn(f"Không phân giải được dải port Cisco: {left} {right}")
                        return False
                    lo = left_ports[0][0]
                    hi = right_ports[0][1]
                    parsed = [(min(lo, hi), max(lo, hi))]
                    if target == "source":
                        source_ports = parsed
                    else:
                        dest_ports = parsed
                    idx += 3
                    continue
                if token == "neq" and idx + 1 < len(tokens):
                    # 'neq' cannot be represented as a single inclusive port set; treat as unspecified port for that side.
                    idx += 2
                    continue
                if token in {"lt", "gt"} and idx + 1 < len(tokens):
                    parsed = _service_ports(tokens[idx + 1])
                    if parsed is None:
                        self.warn(f"Không phân giải được port Cisco: {tokens[idx + 1]}")
                        return False
                    bound = parsed[0][0]
                    if token == "lt":
                        parsed = [(1, max(1, bound - 1))]
                    else:
                        parsed = [(bound + 1, 65535)]
                    if target == "source":
                        source_ports = parsed
                    else:
                        dest_ports = parsed
                    idx += 2
                    continue
                idx += 1
                continue
            if token in {"tcp", "udp", "icmp", "ip"}:
                idx += 1
                continue
            # unknown token inside clause: stop, let caller handle (may be dst address)
            break
        if not saw_clause:
            return None
        return dest_ports if dest_ports is not None else source_ports


def _parse_cisco_acl_line(
    tokens: list[str],
    *,
    order: int,
    name: str,
    zone_from: str = "",
    device: str = "",
    resolver: CiscoResolver | None = None,
) -> list[ACLRule]:
    if len(tokens) < 3:
        return []
    action = _parse_action(tokens[0])
    protocol_token = tokens[1].lower()
    known_protocols = {"tcp", "udp", "icmp", "icmp6", "ip", "ipv4", "any", "gre", "esp", "ah", "sctp"}
    standard_acl = protocol_token not in known_protocols and not protocol_token.isdigit()
    if standard_acl:
        protocol = "any"
        idx = 1
    else:
        protocol = "any" if protocol_token in {"ip", "ipv4"} else protocol_token
        idx = 2
    src_tokens = tokens[idx:]
    # parse source address
    if idx >= len(tokens):
        return []
    first = tokens[idx].lower()
    if first == "any":
        src_cidrs: list[str] | None = ["any"]
        idx += 1
    elif first == "host" and idx + 1 < len(tokens):
        src_cidrs = [_cidr_from_netmask(tokens[idx + 1], None)]
        idx += 2
    elif first in {"object", "object-group"} and idx + 1 < len(tokens):
        obj_name = tokens[idx + 1]
        if resolver is None:
            resolver = CiscoResolver()
        src_cidrs = resolver.resolve_network(obj_name)
        idx += 2
    else:
        mask = tokens[idx + 1] if idx + 1 < len(tokens) and re.match(r"^\d+\.\d+\.\d+\.\d+$", tokens[idx + 1]) else None
        if mask:
            src_cidrs = [_cidr_from_netmask(tokens[idx], mask)]
            idx += 2
        else:
            src_cidrs = [_cidr_from_netmask(tokens[idx], None)]
            idx += 1
    if src_cidrs is None or any(c is None for c in src_cidrs):
        return []
    src_cidrs = [c for c in src_cidrs if c]

    # optional source ports
    src_ports: list[tuple[int, int]] | None = None
    if idx < len(tokens) and tokens[idx].lower() in {"eq", "range", "neq", "lt", "gt"}:
        parsed_ports = resolver._parse_port_clause(tokens[idx:]) if resolver else None
        if parsed_ports is False:
            return []
        # advance index by consuming clause keywords/values until next address-ish token
        consume = idx
        while consume < len(tokens) and tokens[consume].lower() in {"eq", "range", "neq", "lt", "gt"}:
            keyword = tokens[consume].lower()
            if keyword == "range":
                consume += 3
            elif keyword in {"eq", "neq", "lt", "gt"}:
                consume += 2
            else:
                consume += 1
        src_ports = parsed_ports if isinstance(parsed_ports, list) else None
        idx = consume

    if standard_acl or idx >= len(tokens):
        if standard_acl:
            dst_cidrs = ["any"]
            dst_ports = None
            rules: list[ACLRule] = []
            for src in src_cidrs:
                rules.append(
                    ACLRule(
                        order=order,
                        action=action,
                        src=src,
                        dst="any",
                        protocol="any",
                        ports=None,
                        name=name,
                        zone_from=zone_from,
                        raw=" ".join(tokens),
                        attributes={"device": device or None},
                    )
                )
            return rules
        return []
    first_dst = tokens[idx].lower()
    if first_dst == "any":
        dst_cidrs: list[str] | None = ["any"]
        idx += 1
    elif first_dst == "host" and idx + 1 < len(tokens):
        dst_cidrs = [_cidr_from_netmask(tokens[idx + 1], None)]
        idx += 2
    elif first_dst in {"object", "object-group"} and idx + 1 < len(tokens):
        obj_name = tokens[idx + 1]
        if resolver is None:
            resolver = CiscoResolver()
        dst_cidrs = resolver.resolve_network(obj_name)
        idx += 2
    else:
        mask = tokens[idx + 1] if idx + 1 < len(tokens) and re.match(r"^\d+\.\d+\.\d+\.\d+$", tokens[idx + 1]) else None
        if mask:
            dst_cidrs = [_cidr_from_netmask(tokens[idx], mask)]
            idx += 2
        else:
            dst_cidrs = [_cidr_from_netmask(tokens[idx], None)]
            idx += 1
    if dst_cidrs is None or any(c is None for c in dst_cidrs):
        return []
    dst_cidrs = [c for c in dst_cidrs if c]

    dst_ports: list[tuple[int, int]] | None = None
    service_specs: list[tuple[str, list[tuple[int, int]] | None]] = []
    if idx < len(tokens):
        token_lower = tokens[idx].lower()
        if token_lower in {"object", "object-group"} and idx + 1 < len(tokens):
            if resolver is None:
                resolver = CiscoResolver()
            resolved_services = resolver.resolve_service(tokens[idx + 1])
            if resolved_services is None:
                return []
            service_specs.extend(resolved_services)
        else:
            parsed_ports = resolver._parse_port_clause(tokens[idx:]) if resolver else None
            if parsed_ports is False:
                return []
            dst_ports = parsed_ports if isinstance(parsed_ports, list) else None
    if not service_specs:
        ports = dst_ports if dst_ports is not None else src_ports
        service_specs = [(protocol, ports)]
    rules: list[ACLRule] = []
    for src in src_cidrs:
        for dst in dst_cidrs:
            for svc_proto, svc_ports in service_specs:
                effective_proto = protocol if protocol not in {"any", ""} else svc_proto
                rules.append(
                    ACLRule(
                        order=order,
                        action=action,
                        src=src,
                        dst=dst,
                        protocol=effective_proto,
                        ports=svc_ports,
                        name=name,
                        zone_from=zone_from,
                        raw=" ".join(tokens),
                        attributes={"device": device or None},
                    )
                )
    return rules


def _parse_cisco(text: str, filename: str) -> NetworkBundle:
    bundle = NetworkBundle()
    resolver = CiscoResolver()
    hostname = ""
    interfaces: list[dict[str, Any]] = []
    current_iface: dict[str, Any] | None = None
    acl_blocks: dict[str, list[tuple[int, str]]] = {}
    current_acl: str | None = None
    acl_applied: dict[str, tuple[str, str]] = {}
    vlan_names: dict[str, str] = {}
    current_vlan: str | None = None
    acl_order = 0
    one_liner_acl: list[tuple[str, str]] = []
    routes: list[dict[str, Any]] = []
    features: set[str] = set()
    object_mode = ""
    object_name = ""
    object_proto = ""

    def set_object_mode(mode: str, name: str, proto: str = "") -> None:
        nonlocal object_mode, object_name, object_proto
        object_mode = mode
        object_name = name
        object_proto = proto

    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("!"):
            if line.startswith("!"):
                current_acl = None
                set_object_mode("", "")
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

        # object / object-group definitions
        if head == "object" and len(tokens) >= 3:
            kind = tokens[1].lower()
            if kind == "network":
                set_object_mode("net_obj", tokens[2])
                resolver.network_objects.setdefault(tokens[2], [])
                current_iface = None
                current_acl = None
                continue
            if kind == "service":
                set_object_mode("svc_obj", tokens[2])
                resolver.service_objects.setdefault(tokens[2], [])
                current_iface = None
                current_acl = None
                continue
        if head == "object-group" and len(tokens) >= 3:
            kind = tokens[1].lower()
            if kind == "network":
                set_object_mode("net_grp", tokens[2])
                resolver.network_groups.setdefault(tokens[2], [])
                current_iface = None
                current_acl = None
                continue
            if kind == "service":
                proto = tokens[3].lower() if len(tokens) > 3 and tokens[3].lower() in {"tcp", "udp", "tcp-udp"} else "tcp"
                if proto == "tcp-udp":
                    proto = "tcp"
                set_object_mode("svc_grp", tokens[2], proto)
                resolver.service_group_proto[tokens[2]] = proto
                resolver.service_groups.setdefault(tokens[2], [])
                current_iface = None
                current_acl = None
                continue
        top_level_keywords = {
            "interface", "access-list", "access-group", "hostname", "line", "zone-pair",
            "ip", "vlan", "username", "password", "enable", "transport", "snmp-server",
        }
        if object_mode and head in top_level_keywords and not raw_line[:1].isspace():
            set_object_mode("", "")
        if object_mode == "net_obj":
            if head in {"exit"}:
                set_object_mode("", "")
                continue
            resolver.network_objects[object_name].append(line)
            continue
        if object_mode == "svc_obj":
            if head in {"exit"}:
                set_object_mode("", "")
                continue
            resolver.service_objects[object_name].append(line)
            continue
        if object_mode == "net_grp":
            if head in {"exit"}:
                set_object_mode("", "")
                continue
            resolver.network_groups[object_name].append(line)
            continue
        if object_mode == "svc_grp":
            if head in {"exit"}:
                set_object_mode("", "")
                continue
            resolver.service_groups[object_name].append(line)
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
                name = tokens[1]
                body = " ".join(tokens[3:])
            elif tokens[2].lower() in {"permit", "deny"}:
                name = tokens[1]
                body = " ".join(tokens[2:])
            else:
                name = tokens[1]
                body = " ".join(tokens[2:])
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

    for code, message in resolver.warnings:
        bundle.add_warning(code, message)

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
                parsed_rules = _parse_cisco_acl_line(
                    tokens,
                    order=order,
                    name=acl_name,
                    zone_from=zone_for_acl(acl_name),
                    device=device_name,
                    resolver=resolver,
                )
                bundle.rules.extend(parsed_rules)
    for idx, (acl_name, body) in enumerate(one_liner_acl, start=1):
        tokens = body.split()
        parsed_rules = _parse_cisco_acl_line(
            tokens,
            order=acl_order + idx,
            name=acl_name,
            zone_from=zone_for_acl(acl_name),
            device=device_name,
            resolver=resolver,
        )
        bundle.rules.extend(parsed_rules)
    for code, message in resolver.warnings:
        bundle.add_warning(code, message)
    if not interfaces and not has_acl and not routes:
        raise ApiError(422, "INVALID_NETWORK_CONFIG", "Không nhận diện được cấu hình thiết bị mạng Cisco (interface/ACL/route).")
    return bundle
