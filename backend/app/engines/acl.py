from __future__ import annotations

import ipaddress
from dataclasses import dataclass, field
from typing import Any, Iterable

IPNetwork = ipaddress.IPv4Network | ipaddress.IPv6Network
IPAddress = ipaddress.IPv4Address | ipaddress.IPv6Address


@dataclass
class ACLRule:
    order: int
    action: str
    src: str = "any"
    dst: str = "any"
    protocol: str = "any"
    ports: list[tuple[int, int]] | None = None
    name: str = ""
    zone_from: str = ""
    zone_to: str = ""
    raw: str = ""
    attributes: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "order": self.order,
            "action": self.action,
            "src": self.src,
            "dst": self.dst,
            "protocol": self.protocol,
            "ports": self.ports,
            "name": self.name,
            "zone_from": self.zone_from,
            "zone_to": self.zone_to,
            "raw": self.raw,
            "attributes": self.attributes,
        }


def normalize_network(value: Any) -> IPNetwork:
    text = str(value or "").strip()
    if text.lower() in {"", "any", "any4", "all", "0.0.0.0/0"}:
        return ipaddress.ip_network("0.0.0.0/0")
    if text.lower() in {"any6", "::/0"}:
        return ipaddress.ip_network("::/0")
    if "/" not in text:
        text = text + "/32"
    try:
        return ipaddress.ip_network(text, strict=False)
    except ValueError:
        return ipaddress.ip_network("0.0.0.0/0")


def normalize_ip(value: Any) -> IPAddress | None:
    try:
        return ipaddress.ip_address(str(value or "").strip())
    except ValueError:
        return None


def parse_port_spec(spec: Any) -> list[tuple[int, int]] | None:
    if spec is None:
        return None
    if isinstance(spec, list):
        ranges: list[tuple[int, int]] = []
        for item in spec:
            parsed = parse_port_spec(item)
            if parsed is None:
                return None
            ranges.extend(parsed)
        return ranges or None
    if isinstance(spec, int):
        return [(spec, spec)]
    text = str(spec).strip().lower()
    if text in {"", "any", "all", "0", "any-any"}:
        return None
    ranges = []
    for part in text.replace(" ", "").split(","):
        if not part:
            continue
        if "-" in part:
            left, right = part.split("-", 1)
            try:
                lo, hi = int(left), int(right)
            except ValueError:
                continue
            ranges.append((min(lo, hi), max(lo, hi)))
        else:
            try:
                value = int(part)
            except ValueError:
                continue
            ranges.append((value, value))
    return ranges or None


def _networks_compatible(a: IPNetwork, b: IPNetwork) -> bool:
    return a.version == b.version


def rule_matches(rule: ACLRule, src_ip: Any, dst_ip: Any, protocol: str = "tcp", port: int | None = None) -> bool:
    src_addr = normalize_ip(src_ip)
    dst_addr = normalize_ip(dst_ip)
    if src_addr is None or dst_addr is None:
        return False
    src_net = normalize_network(rule.src)
    dst_net = normalize_network(rule.dst)
    if not _networks_compatible(src_net, src_addr) or src_addr not in src_net:
        return False
    if not _networks_compatible(dst_net, dst_addr) or dst_addr not in dst_net:
        return False
    proto = (protocol or "any").lower()
    rule_proto = (rule.protocol or "any").lower()
    if rule_proto not in {"any", ""} and rule_proto != proto:
        return False
    if rule.ports is not None:
        if proto not in {"tcp", "udp"} or port is None:
            return False
        if not any(lo <= int(port) <= hi for lo, hi in rule.ports):
            return False
    return True


def evaluate_acl(rules: Iterable[ACLRule], src_ip: Any, dst_ip: Any, protocol: str = "tcp", port: int | None = None) -> dict[str, Any]:
    """Ordered first-match ACL evaluation. Implicit default deny when no rule matches."""
    ordered = sorted(rules, key=lambda rule: rule.order)
    for rule in ordered:
        if rule_matches(rule, src_ip, dst_ip, protocol, port):
            return {
                "action": rule.action.upper(),
                "matched_rule": rule.to_dict(),
                "rule_order": rule.order,
                "implicit": False,
            }
    return {"action": "DENY", "matched_rule": None, "rule_order": None, "implicit": True}


def longest_prefix_match(routes: Iterable[dict[str, Any]], dst_ip: Any) -> dict[str, Any] | None:
    addr = normalize_ip(dst_ip)
    if addr is None:
        return None
    candidates: list[tuple[int, int, dict[str, Any]]] = []
    for route in routes:
        network = normalize_network(route.get("prefix") or route.get("destination") or route.get("dst"))
        if not _networks_compatible(network, addr) or addr not in network:
            continue
        metric = int(route.get("metric") or 0)
        candidates.append((network.prefixlen, -metric, route))
    if not candidates:
        return None
    candidates.sort(key=lambda item: (item[0], item[1]), reverse=True)
    return candidates[0][2]


def rule_covers(a: ACLRule, b: ACLRule) -> bool:
    """True when every packet matched by rule b is also matched by rule a (a is broader/equal)."""
    a_src, b_src = normalize_network(a.src), normalize_network(b.src)
    a_dst, b_dst = normalize_network(a.dst), normalize_network(b.dst)
    if not _networks_compatible(a_src, b_src) or not _networks_compatible(a_dst, b_dst):
        return False
    if a_src.prefixlen > b_src.prefixlen or not b_src.subnet_of(a_src):
        return False
    if a_dst.prefixlen > b_dst.prefixlen or not b_dst.subnet_of(a_dst):
        return False
    a_proto = (a.protocol or "any").lower()
    b_proto = (b.protocol or "any").lower()
    if a_proto not in {"any", ""} and a_proto != b_proto:
        return False
    if a.ports is not None:
        if b.ports is None:
            return False
        for lo, hi in b.ports:
            if not any(a_lo <= lo and hi <= a_hi for a_lo, a_hi in a.ports):
                return False
    return True


def detect_shadowed_rules(rules: Iterable[ACLRule]) -> list[dict[str, Any]]:
    ordered = sorted(rules, key=lambda rule: rule.order)
    shadowed: list[dict[str, Any]] = []
    for index, rule in enumerate(ordered):
        for earlier_index in range(index):
            earlier = ordered[earlier_index]
            if rule_covers(earlier, rule):
                shadowed.append(
                    {
                        "rule_order": rule.order,
                        "rule_name": rule.name,
                        "rule_action": rule.action,
                        "rule_raw": rule.raw,
                        "shadowed_by_order": earlier.order,
                        "shadowed_by_name": earlier.name,
                        "shadowed_by_action": earlier.action,
                        "shadowed_by_raw": earlier.raw,
                    }
                )
                break
    return shadowed


def is_any_any_allow(rule: ACLRule) -> bool:
    if rule.action.upper() != "ALLOW":
        return False
    src = normalize_network(rule.src)
    dst = normalize_network(rule.dst)
    proto = (rule.protocol or "any").lower()
    return src.prefixlen == 0 and dst.prefixlen == 0 and proto in {"any", "ip", ""} and rule.ports is None


def is_any_any_deny(rule: ACLRule) -> bool:
    if rule.action.upper() != "DENY":
        return False
    src = normalize_network(rule.src)
    dst = normalize_network(rule.dst)
    proto = (rule.protocol or "any").lower()
    return src.prefixlen == 0 and dst.prefixlen == 0 and proto in {"any", "ip", ""} and rule.ports is None
