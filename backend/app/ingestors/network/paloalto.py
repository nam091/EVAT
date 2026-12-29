from __future__ import annotations

import ipaddress
import json
import re
from typing import Any

from defusedxml.ElementTree import fromstring as safe_fromstring
from defusedxml.common import DefusedXmlException

from app.core.errors import ApiError
from app.engines.acl import ACLRule, parse_port_spec
from app.ingestors.network.common import (
    NetworkBundle,
    _is_external_name,
    _network_from_ip_mask,
    _parse_action,
)

PAN_SERVICES: dict[str, tuple[str, list[tuple[int, int]] | None]] = {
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


def _pan_tokens(line: str) -> list[str]:
    tokens = re.findall(r"\[[^\]]*\]|\"[^\"]*\"|\S+", line)
    result: list[str] = []
    for token in tokens:
        if token.startswith("[") and token.endswith("]"):
            inner = token[1:-1].strip()
            result.extend([p.strip('"') for p in re.findall(r'"[^"]*"|\S+', inner) if p.strip('"')])
        else:
            result.append(token.strip('"'))
    return result


def _pan_ports(value: Any) -> list[tuple[int, int]] | None:
    text = str(value or "").strip()
    if not text or text.lower() in {"any", "application-default"}:
        return None
    ranges: list[tuple[int, int]] = []
    for token in re.findall(r"\d+(?:-\d+)?", text):
        parsed = parse_port_spec(token)
        if parsed:
            for rng in parsed:
                if rng not in ranges:
                    ranges.append(rng)
    return ranges or None


def _summarize_range(value: str) -> list[str] | None:
    text = str(value or "").strip()
    if "-" not in text:
        return None
    left, right = [p.strip() for p in text.split("-", 1)]
    try:
        first = ipaddress.ip_address(left)
        last = ipaddress.ip_address(right)
        if first.version != last.version or int(last) < int(first):
            return None
        return [str(net) for net in ipaddress.summarize_address_range(first, last)]
    except ValueError:
        return None


class PanResolver:
    def __init__(self) -> None:
        self.address_defs: dict[str, list[str] | None] = {}
        self.address_groups: dict[str, list[str]] = {}
        self.service_defs: dict[str, list[tuple[str, list[tuple[int, int]] | None]]] = {}
        self.service_groups: dict[str, list[str]] = {}
        self.warnings: list[tuple[str, str]] = []

    def warn(self, message: str) -> None:
        item = ("UNRESOLVED_OBJECT", message)
        if item not in self.warnings:
            self.warnings.append(item)

    def _lookup(self, mapping: dict[str, Any], name: str) -> Any:
        if name in mapping:
            return mapping[name]
        lowered = name.lower()
        for key, value in mapping.items():
            if key.lower() == lowered:
                return value
        return None

    def resolve_address(self, name: str, stack: tuple[str, ...] = ()) -> list[str] | None:
        token = str(name or "").strip()
        if not token:
            return None
        if token.lower() in {"any", "all"}:
            return ["any"]
        if token in stack or token.lower() in stack:
            self.warn(f"Tham chiếu vòng trong address-group Palo Alto: {token}")
            return None
        if self._lookup(self.address_defs, token) is not None:
            cidrs = self._lookup(self.address_defs, token)
            if cidrs:
                return list(cidrs)
            self.warn(f"Address Palo Alto không phân giải được thành CIDR: {token}")
            return None
        group = self._lookup(self.address_groups, token)
        if group is not None:
            result: list[str] = []
            for member in group:
                sub = self.resolve_address(member, stack + (token,))
                if sub is None:
                    return None
                result.extend(sub)
            if not result:
                self.warn(f"Address-group Palo Alto rỗng hoặc không phân giải được: {token}")
                return None
            return sorted(set(result))
        self.warn(f"Không tìm thấy address/address-group Palo Alto: {token}")
        return None

    def resolve_service(self, name: str, stack: tuple[str, ...] = ()) -> list[tuple[str, list[tuple[int, int]] | None]] | None:
        token = str(name or "").strip()
        if not token:
            return None
        lowered = token.lower()
        if lowered in {"any", "application-default"}:
            return [("any", None)]
        if token in stack or lowered in stack:
            self.warn(f"Tham chiếu vòng trong service-group Palo Alto: {token}")
            return None
        if lowered in PAN_SERVICES:
            proto, ranges = PAN_SERVICES[lowered]
            return [(proto, ranges)]
        match = re.match(r"^(tcp|udp)/(\d+(?:-\d+)?)$", lowered)
        if match:
            return [(match.group(1), parse_port_spec(match.group(2)))]
        custom = self._lookup(self.service_defs, token)
        if custom is not None:
            if not custom:
                self.warn(f"Service Palo Alto không có port: {token}")
                return None
            return list(custom)
        group = self._lookup(self.service_groups, token)
        if group is not None:
            result: list[tuple[str, list[tuple[int, int]] | None]] = []
            for member in group:
                sub = self.resolve_service(member, stack + (token,))
                if sub is None:
                    return None
                result.extend(sub)
            if not result:
                self.warn(f"Service-group Palo Alto rỗng hoặc không phân giải được: {token}")
                return None
            return result
        self.warn(f"Không tìm thấy service/service-group Palo Alto: {token}")
        return None


def _pan_rule_expand(
    bundle: NetworkBundle,
    resolver: PanResolver,
    *,
    rule: dict[str, Any],
    device_name: str,
    order_start: int,
) -> int:
    from_zones = [str(z) for z in (rule.get("from") or []) if str(z).strip()] or ["any"]
    to_zones = [str(z) for z in (rule.get("to") or []) if str(z).strip()] or ["any"]
    src_values = [str(v) for v in (rule.get("source") or []) if str(v).strip()] or ["any"]
    dst_values = [str(v) for v in (rule.get("destination") or []) if str(v).strip()] or ["any"]
    service_values = [str(v) for v in (rule.get("service") or []) if str(v).strip()] or ["any"]
    if any(v.lower() in {"any", "all"} for v in src_values):
        src_cidrs = ["any"]
    else:
        src_cidrs = []
        for value in src_values:
            resolved = resolver.resolve_address(value)
            if resolved is None:
                return order_start
            for cidr in resolved:
                if cidr not in src_cidrs:
                    src_cidrs.append(cidr)
        if not src_cidrs:
            src_cidrs = ["any"]
    if any(v.lower() in {"any", "all"} for v in dst_values):
        dst_cidrs = ["any"]
    else:
        dst_cidrs = []
        for value in dst_values:
            resolved = resolver.resolve_address(value)
            if resolved is None:
                return order_start
            for cidr in resolved:
                if cidr not in dst_cidrs:
                    dst_cidrs.append(cidr)
        if not dst_cidrs:
            dst_cidrs = ["any"]
    service_specs: list[tuple[str, list[tuple[int, int]] | None]] = []
    for value in service_values:
        resolved = resolver.resolve_service(value)
        if resolved is None:
            return order_start
        for spec in resolved:
            if spec not in service_specs:
                service_specs.append(spec)
    if not service_specs:
        service_specs = [("any", None)]
    order = order_start
    for from_zone in from_zones[:1]:
        for to_zone in to_zones[:1]:
            for src in src_cidrs:
                for dst in dst_cidrs:
                    for protocol, ports in service_specs:
                        order += 1
                        bundle.rules.append(
                            ACLRule(
                                order=order,
                                action=_parse_action(rule.get("action") or "deny"),
                                src=src,
                                dst=dst,
                                protocol=protocol,
                                ports=ports,
                                name=str(rule.get("name") or f"rule-{order}"),
                                zone_from=from_zone,
                                zone_to=to_zone,
                                raw=json.dumps(rule, ensure_ascii=False),
                                attributes={"device": device_name},
                            )
                        )
    return order


def _parse_paloalto(text: str, filename: str) -> NetworkBundle:
    bundle = NetworkBundle()
    resolver = PanResolver()
    interfaces: dict[str, dict[str, Any]] = {}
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
        if tokens[0] == "address" and len(tokens) >= 4:
            name, kind = tokens[1], tokens[2]
            value = tokens[3]
            if kind == "ip-netmask":
                cidr = _network_from_ip_mask(value)
                resolver.address_defs[name] = [cidr] if cidr else None
            elif kind == "ip-range":
                resolver.address_defs[name] = _summarize_range(value)
            else:
                resolver.address_defs[name] = None
            continue
        if tokens[0] == "address-group" and len(tokens) >= 4:
            name = tokens[1]
            if tokens[2] == "static":
                resolver.address_groups[name] = [t for t in tokens[3:] if t not in {"static", "dynamic"}]
            else:
                resolver.address_groups.setdefault(name, [])
            continue
        if tokens[0] == "service" and len(tokens) >= 4:
            name = tokens[1]
            proto = ""
            ports: list[tuple[int, int]] | None = None
            idx = 2
            while idx < len(tokens):
                token = tokens[idx].lower()
                if token == "protocol" and idx + 1 < len(tokens):
                    proto = tokens[idx + 1].lower()
                    idx += 2
                elif token == "port" and idx + 1 < len(tokens):
                    ports = _pan_ports(" ".join(tokens[idx + 1 :]))
                    idx = len(tokens)
                else:
                    idx += 1
            if proto in {"tcp", "udp"}:
                resolver.service_defs[name] = [(proto, ports)]
            elif proto in {"icmp", "ip"}:
                resolver.service_defs[name] = [("icmp" if proto == "icmp" else "any", None)]
            else:
                resolver.service_defs[name] = []
            continue
        if tokens[0] == "service-group" and len(tokens) >= 4:
            name = tokens[1]
            members = tokens[2:]
            if members and members[0].lower() == "members":
                members = members[1:]
            resolver.service_groups[name] = members
            continue
        if tokens[:3] == ["rulebase", "security", "rules"] and len(tokens) >= 5:
            rule_name = tokens[3]
            rule = rules.setdefault(
                rule_name,
                {"name": rule_name, "from": [], "to": [], "source": [], "destination": [], "service": [], "action": "deny", "disabled": False},
            )
            field = tokens[4]
            values = tokens[5:]
            if field in {"from", "to", "source", "destination", "service"}:
                rule[field].extend(values)
            elif field == "action" and values:
                rule["action"] = values[0]
            elif field == "disabled" and values:
                rule["disabled"] = str(values[0]).lower() in {"yes", "true", "1"}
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
    order = 0
    for rule in rules.values():
        if rule.get("disabled"):
            continue
        order = _pan_rule_expand(bundle, resolver, rule=rule, device_name=device_name, order_start=order)
    for code, message in resolver.warnings:
        bundle.add_warning(code, message)
    return bundle


def _xml_local(tag: Any) -> str:
    text = str(tag)
    return text.rsplit("}", 1)[-1] if "}" in text else text


def _xml_members(elem: Any) -> list[str]:
    values: list[str] = []
    for desc in elem.iter():
        if desc is elem:
            continue
        if _xml_local(desc.tag) in {"member", "entry"}:
            text = (desc.text or "").strip() or desc.attrib.get("name", "").strip()
            if text and text not in values:
                values.append(text)
    return values


def _parse_paloalto_xml(text: str, filename: str) -> NetworkBundle:
    try:
        root = safe_fromstring(text.encode("utf-8"))
    except DefusedXmlException as exc:
        raise ApiError(422, "INVALID_XML", "Tệp XML chứa thực thể không an toàn (XXE/DTD).") from exc
    except Exception as exc:  # noqa: BLE001
        raise ApiError(422, "INVALID_XML", "Không thể phân tích cấu hình Palo Alto XML.") from exc
    bundle = NetworkBundle()
    resolver = PanResolver()
    hostname = ""
    device_entry_name = ""
    for elem in root.iter():
        local = _xml_local(elem.tag)
        if local == "hostname" and not hostname:
            hostname = (elem.text or "").strip()
        if local == "devices":
            for child in elem:
                if _xml_local(child.tag) == "entry" and child.attrib.get("name"):
                    device_entry_name = child.attrib["name"].strip()
                    break
        if hostname and device_entry_name:
            break
    device_name = hostname or device_entry_name or (filename.rsplit(".", 1)[0] if filename else "PAN-Firewall")

    interfaces: dict[str, dict[str, Any]] = {}
    zone_members: dict[str, list[str]] = {}
    rules: list[dict[str, Any]] = []

    for elem in root.iter():
        local = _xml_local(elem.tag)
        if local == "zone":
            for entry in elem:
                if _xml_local(entry.tag) != "entry":
                    continue
                zone_name = entry.attrib.get("name", "").strip()
                if not zone_name:
                    continue
                members = [m for m in _xml_members(entry) if m and m not in {"layer3", "layer2", "virtual-wire", "tap", "external"}]
                zone_members.setdefault(zone_name, [])
                for member in members:
                    if member not in zone_members[zone_name]:
                        zone_members[zone_name].append(member)
                    interfaces.setdefault(member, {"name": member, "zone": zone_name, "ip": None, "cidr": None})
                    interfaces[member]["zone"] = zone_name
                bundle.ensure_zone(zone_name, external=_is_external_name(zone_name))
        elif local == "interface":
            for entry in elem:
                if _xml_local(entry.tag) != "entry":
                    continue
                iface_name = entry.attrib.get("name", "").strip()
                if not iface_name:
                    continue
                ip_value = ""
                for desc in entry.iter():
                    if _xml_local(desc.tag) in {"ip-netmask", "ip", "address"} and (desc.text or "").strip():
                        candidate = (desc.text or "").strip()
                        if re.match(r"^\d+\.\d+\.\d+\.\d+(?:/\d+)?$", candidate):
                            ip_value = candidate
                            break
                if not ip_value:
                    ip_elem = next((d for d in entry.iter() if _xml_local(d.tag) == "ip"), None)
                    if ip_elem is not None:
                        for desc in ip_elem.iter():
                            if _xml_local(desc.tag) in {"ip-netmask", "ip", "member"} and (desc.text or "").strip():
                                candidate = (desc.text or "").strip()
                                if re.match(r"^\d+\.\d+\.\d+\.\d+(?:/\d+)?$", candidate):
                                    ip_value = candidate
                                    break
                ip_addr = ip_value.split("/", 1)[0] if ip_value else None
                cidr = _network_from_ip_mask(ip_value) if ip_value else None
                interfaces.setdefault(iface_name, {"name": iface_name, "zone": "", "ip": None, "cidr": None})
                interfaces[iface_name]["ip"] = ip_addr
                interfaces[iface_name]["cidr"] = cidr
        elif local == "address":
            for entry in elem:
                if _xml_local(entry.tag) != "entry":
                    continue
                addr_name = entry.attrib.get("name", "").strip()
                if not addr_name:
                    continue
                cidrs: list[str] | None = None
                for desc in entry.iter():
                    tag_name = _xml_local(desc.tag)
                    value = (desc.text or "").strip()
                    if tag_name == "ip-netmask" and value:
                        cidr = _network_from_ip_mask(value)
                        cidrs = [cidr] if cidr else None
                        break
                    if tag_name == "ip-range" and value:
                        cidrs = _summarize_range(value)
                        break
                resolver.address_defs[addr_name] = cidrs
        elif local == "address-group":
            for entry in elem:
                if _xml_local(entry.tag) != "entry":
                    continue
                group_name = entry.attrib.get("name", "").strip()
                if not group_name:
                    continue
                members = _xml_members(entry)
                resolver.address_groups[group_name] = members
        elif local == "service":
            for entry in elem:
                if _xml_local(entry.tag) != "entry":
                    continue
                svc_name = entry.attrib.get("name", "").strip()
                if not svc_name:
                    continue
                proto = ""
                ports: list[tuple[int, int]] | None = None
                for desc in entry.iter():
                    tag_name = _xml_local(desc.tag).lower()
                    value = (desc.text or "").strip()
                    if tag_name in {"tcp", "udp"} and not proto:
                        proto = tag_name
                    elif tag_name == "port" and value:
                        ports = _pan_ports(value)
                if proto in {"tcp", "udp"}:
                    resolver.service_defs[svc_name] = [(proto, ports)]
                elif proto in {"icmp", "ip"}:
                    resolver.service_defs[svc_name] = [("icmp" if proto == "icmp" else "any", None)]
                else:
                    resolver.service_defs[svc_name] = []
        elif local == "service-group":
            for entry in elem:
                if _xml_local(entry.tag) != "entry":
                    continue
                group_name = entry.attrib.get("name", "").strip()
                if not group_name:
                    continue
                resolver.service_groups[group_name] = _xml_members(entry)
        elif local == "rules":
            for entry in elem:
                if _xml_local(entry.tag) != "entry":
                    continue
                rule: dict[str, Any] = {
                    "name": entry.attrib.get("name", "").strip() or f"rule-{len(rules) + 1}",
                    "from": [],
                    "to": [],
                    "source": [],
                    "destination": [],
                    "service": [],
                    "action": "deny",
                    "disabled": False,
                }
                for child in entry:
                    tag_name = _xml_local(child.tag)
                    if tag_name in {"from", "to", "source", "destination", "service"}:
                        rule[tag_name] = _xml_members(child)
                    elif tag_name == "action":
                        rule["action"] = (child.text or "").strip().lower() or "deny"
                    elif tag_name == "disabled":
                        rule["disabled"] = (child.text or "").strip().lower() in {"yes", "true", "1"}
                rules.append(rule)

    for zone_name, members in zone_members.items():
        for member in members:
            interfaces.setdefault(member, {"name": member, "zone": zone_name, "ip": None, "cidr": None})
            interfaces[member]["zone"] = zone_name

    device_interfaces: list[dict[str, Any]] = []
    for iface in interfaces.values():
        zone_name = iface.get("zone") or iface["name"]
        if iface.get("cidr"):
            bundle.ensure_zone(zone_name, cidr=iface["cidr"], external=_is_external_name(zone_name))
        else:
            bundle.ensure_zone(zone_name, external=_is_external_name(zone_name))
        device_interfaces.append({"name": iface["name"], "zone": zone_name, "ip": iface.get("ip"), "cidr": iface.get("cidr")})
    bundle.ensure_device(device_name, kind="FIREWALL", vendor="paloalto", interfaces=device_interfaces)
    if not interfaces and not rules:
        raise ApiError(422, "INVALID_NETWORK_CONFIG", "Không nhận diện được cấu hình Palo Alto XML (interface/zone/rulebase).")
    order = 0
    for rule in rules:
        if rule.get("disabled"):
            continue
        order = _pan_rule_expand(bundle, resolver, rule=rule, device_name=device_name, order_start=order)
    for code, message in resolver.warnings:
        bundle.add_warning(code, message)
    return bundle
