from __future__ import annotations

import csv
import io
import ipaddress
import json
import re
import shlex
import zipfile
from dataclasses import dataclass, field
from typing import Any, Iterable

import yaml

MAX_NETWORK_UPLOAD_BYTES = 50 * 1024 * 1024
MAX_NETWORK_UNCOMPRESSED_BYTES = 100 * 1024 * 1024
MAX_NETWORK_FILE_BYTES = 20 * 1024 * 1024
MAX_NETWORK_ZIP_ENTRIES = 500
MAX_NETWORK_NODES = 50_000
MAX_NETWORK_LINKS = 100_000

SUPPORTED_EXTENSIONS = {".cfg", ".conf", ".txt", ".yaml", ".yml", ".json", ".csv"}
VENDORS = ("CISCO", "FORTINET", "PALOALTO", "JUNIPER", "GENERIC")
NODE_TYPES = (
    "WAN_INTERNET",
    "FIREWALL",
    "ROUTER",
    "CORE_SWITCH",
    "ACCESS_SWITCH",
    "VPN_GATEWAY",
    "VLAN_SEGMENT",
    "SUBNET",
    "MGMT_ZONE",
    "SERVER_ZONE",
    "USER_ZONE",
    "DMZ_ZONE",
)
ZONE_TIERS = ("WAN", "DMZ", "USER_LAN", "SERVER_LAN", "MGMT_OOB", "BRANCH_WAN")
EDGE_TYPES = (
    "EXPOSES_WAN",
    "ROUTES_TO",
    "PERMITS_TRAFFIC",
    "INTER_VLAN",
    "VPN_TUNNEL",
    "TRUNK_LINK",
    "MGMT_ACCESS",
)

ANY_TOKENS = {"any", "any4", "any6", "all", "*", "0.0.0.0/0", "::/0", "0.0.0.0 0.0.0.0"}
SECRET_KEY_RE = re.compile(
    r"(password|passwd|passphrase|secret|psk|pre[-_ ]?shared[-_ ]?key|community|token|api[-_ ]?key|private[-_ ]?key|auth[-_ ]?key|credential)",
    re.I,
)
ENC_RE = re.compile(r"\bENC\s+\S+", re.I)
INLINE_SECRET_RE = re.compile(
    r"(?i)\b(password|passwd|passphrase|secret|psk|pre[-_ ]?shared[-_ ]?key|community|token|api[-_ ]?key|private[-_ ]?key|auth[-_ ]?key)\b(\s*[:=]\s*)([^\s,;]+)"
)
SERVICE_PORTS: dict[str, tuple[list[int], list[list[int]], list[str]]] = {
    "HTTP": ([80], [], ["tcp"]),
    "HTTPS": ([443], [], ["tcp"]),
    "SSH": ([22], [], ["tcp"]),
    "TELNET": ([23], [], ["tcp"]),
    "RDP": ([3389], [], ["tcp"]),
    "SNMP": ([161, 162], [], ["udp"]),
    "DNS": ([53], [], ["tcp", "udp"]),
    "SMTP": ([25], [], ["tcp"]),
    "FTP": ([21], [], ["tcp"]),
    "TFTP": ([69], [], ["udp"]),
    "NTP": ([123], [], ["udp"]),
    "LDAP": ([389], [], ["tcp"]),
    "LDAPS": ([636], [], ["tcp"]),
    "SMB": ([445], [], ["tcp"]),
    "WINRM": ([5985, 5986], [], ["tcp"]),
    "PING": ([], [], ["icmp"]),
    "ALL": ([], [], []),
}


class NetworkIngestError(ValueError):
    """Raised when network configuration input is invalid or unsafe."""


@dataclass
class ParsedNetNode:
    node_key: str
    vendor: str
    node_type: str
    zone_tier: str
    name: str
    cidr: str | None
    vlan_id: int | None
    is_entry: bool
    is_crown_jewel: bool
    properties: dict[str, Any]


@dataclass
class ParsedNetLink:
    source_key: str
    target_key: str
    edge_type: str
    properties: dict[str, Any]


@dataclass
class ParsedNetGraph:
    nodes: list[ParsedNetNode]
    links: list[ParsedNetLink]
    files: list[str]
    records: int
    skipped_links: int
    secret_fields: int
    formats: dict[str, int] = field(default_factory=dict)


def _as_str(value: Any, default: str = "") -> str:
    if value is None:
        return default
    if isinstance(value, str):
        return value.strip()
    if isinstance(value, (int, float, bool)):
        return str(value)
    return default


def _as_bool(value: Any, default: bool = False) -> bool:
    if value is None:
        return default
    if isinstance(value, bool):
        return value
    if isinstance(value, (int, float)):
        return value != 0
    if isinstance(value, str):
        return value.strip().lower() in {"true", "1", "yes", "y", "enabled", "enable", "on", "all", "accept", "permit"}
    return default


def _slug(value: Any, fallback: str = "item") -> str:
    text = _as_str(value).lower()
    text = re.sub(r"[^a-z0-9._-]+", "-", text).strip("-._")
    text = re.sub(r"-{2,}", "-", text)
    return (text or fallback)[:96]


def _normalize_cidr(value: Any) -> str | None:
    text = _as_str(value)
    if not text:
        return None
    try:
        if "/" in text:
            return str(ipaddress.ip_network(text, strict=False))
        return str(ipaddress.ip_network(text, strict=False))
    except ValueError:
        return None


def _cidr_from_ip_mask(ip_text: str, mask_text: str | None = None) -> str | None:
    ip_text = _as_str(ip_text)
    if not ip_text:
        return None
    if "/" in ip_text:
        return _normalize_cidr(ip_text)
    if not mask_text:
        return None
    mask_text = _as_str(mask_text)
    try:
        if mask_text.isdigit():
            prefix = int(mask_text)
            return str(ipaddress.ip_network(f"{ip_text}/{prefix}", strict=False))
        return str(ipaddress.ip_network(f"{ip_text}/{mask_text}", strict=False))
    except ValueError:
        return None


def _is_ip(value: Any) -> bool:
    try:
        ipaddress.ip_address(_as_str(value))
        return True
    except ValueError:
        return False


def _is_cidr(value: Any) -> bool:
    text = _as_str(value)
    if "/" not in text:
        return False
    try:
        ipaddress.ip_network(text, strict=False)
        return True
    except ValueError:
        return False


def _is_any(value: Any) -> bool:
    return _as_str(value).lower() in ANY_TOKENS


def _infer_zone(name: str, role: str = "", description: str = "", default: str = "USER_LAN") -> tuple[str, str]:
    text = " ".join(part for part in (name, role, description) if part).lower()
    if any(token in text for token in ("oob", "out-of-band", "out of band")):
        return "MGMT_ZONE", "MGMT_OOB"
    if any(token in text for token in ("mgmt", "management", "admin")):
        return "MGMT_ZONE", "USER_LAN"
    if any(token in text for token in ("dmz", "perimeter", "untrusted-dmz")):
        return "DMZ_ZONE", "DMZ"
    if any(token in text for token in ("wan", "internet", "outside", "untrust", "public", "isp", "edge")):
        return "WAN_INTERNET", "WAN"
    if any(token in text for token in ("server", "database", "db", "application", "app", "crown", "critical", "data")):
        return "SERVER_ZONE", "SERVER_LAN"
    if any(token in text for token in ("branch", "remote-site", "remote site")):
        return "USER_ZONE", "BRANCH_WAN"
    if any(token in text for token in ("user", "guest", "employee", "corp", "lan", "internal", "inside", "trust", "vlan")):
        return "USER_ZONE", "USER_LAN"
    if default == "SERVER_LAN":
        return "SERVER_ZONE", "SERVER_LAN"
    if default == "DMZ":
        return "DMZ_ZONE", "DMZ"
    if default == "WAN":
        return "WAN_INTERNET", "WAN"
    if default == "MGMT_OOB":
        return "MGMT_ZONE", "MGMT_OOB"
    return "USER_ZONE", "USER_LAN"


def _normalize_vendor(value: Any, default: str = "GENERIC") -> str:
    text = _as_str(value).upper().replace(" ", "").replace("-", "").replace("_", "")
    mapping = {
        "CISCO": "CISCO",
        "CISCOIOS": "CISCO",
        "CISCONXOS": "CISCO",
        "CISCOASA": "CISCO",
        "FORTINET": "FORTINET",
        "FORTIGATE": "FORTINET",
        "PALOALTO": "PALOALTO",
        "PALOALTONETWORKS": "PALOALTO",
        "PANOS": "PALOALTO",
        "JUNIPER": "JUNIPER",
        "JUNOS": "JUNIPER",
        "GENERIC": "GENERIC",
    }
    return mapping.get(text, default if default in VENDORS else "GENERIC")


def _normalize_node_type(value: Any, default: str = "ROUTER") -> str:
    text = _as_str(value).upper().replace("-", "_").replace(" ", "_")
    mapping = {
        "INTERNET": "WAN_INTERNET",
        "WAN": "WAN_INTERNET",
        "WAN_INTERNET": "WAN_INTERNET",
        "FIREWALL": "FIREWALL",
        "ROUTER": "ROUTER",
        "CORE_SWITCH": "CORE_SWITCH",
        "SWITCH": "CORE_SWITCH",
        "DISTRIBUTION_SWITCH": "CORE_SWITCH",
        "ACCESS_SWITCH": "ACCESS_SWITCH",
        "VPN_GATEWAY": "VPN_GATEWAY",
        "VPN": "VPN_GATEWAY",
        "VLAN_SEGMENT": "VLAN_SEGMENT",
        "VLAN": "VLAN_SEGMENT",
        "SUBNET": "SUBNET",
        "MGMT_ZONE": "MGMT_ZONE",
        "MANAGEMENT_ZONE": "MGMT_ZONE",
        "SERVER_ZONE": "SERVER_ZONE",
        "USER_ZONE": "USER_ZONE",
        "DMZ_ZONE": "DMZ_ZONE",
        "DMZ": "DMZ_ZONE",
    }
    return mapping.get(text, default if default in NODE_TYPES else "ROUTER")


def _normalize_zone_tier(value: Any, default: str = "USER_LAN") -> str:
    text = _as_str(value).upper().replace("-", "_").replace(" ", "_")
    mapping = {
        "WAN": "WAN",
        "INTERNET": "WAN",
        "DMZ": "DMZ",
        "USER": "USER_LAN",
        "USER_LAN": "USER_LAN",
        "LAN": "USER_LAN",
        "INTERNAL": "USER_LAN",
        "SERVER": "SERVER_LAN",
        "SERVER_LAN": "SERVER_LAN",
        "DATA": "SERVER_LAN",
        "MGMT": "MGMT_OOB",
        "OOB": "MGMT_OOB",
        "MGMT_OOB": "MGMT_OOB",
        "BRANCH": "BRANCH_WAN",
        "BRANCH_WAN": "BRANCH_WAN",
    }
    return mapping.get(text, default if default in ZONE_TIERS else "USER_LAN")


def _normalize_edge_type(value: Any) -> str | None:
    text = _as_str(value).upper().replace("-", "_").replace(" ", "_")
    return text if text in EDGE_TYPES else None


def _parse_ports(value: Any) -> tuple[list[int], list[list[int]], bool, list[str]]:
    ports: set[int] = set()
    ranges: list[list[int]] = []
    protocols: set[str] = set()
    any_port = False
    if value is None:
        return [], [], True, []
    if isinstance(value, (int, float)):
        port = int(value)
        if 0 <= port <= 65535:
            ports.add(port)
        return sorted(ports), [], False, []
    if isinstance(value, list):
        for item in value:
            p, r, a, pr = _parse_ports(item)
            ports.update(p)
            ranges.extend(r)
            any_port = any_port or a
            protocols.update(pr)
        return sorted(ports), _dedupe_ranges(ranges), any_port, sorted(protocols)
    text = _as_str(value).lower()
    if not text:
        return [], [], True, []
    if text in {"any", "all", "*", "any_port", "all_ports"}:
        return [], [], True, []
    for token in re.split(r"[\s,;]+", text):
        token = token.strip()
        if not token:
            continue
        if token in {"any", "all", "*"}:
            any_port = True
            continue
        if token in SERVICE_PORTS:
            p, r, pr = SERVICE_PORTS[token]
            ports.update(p)
            ranges.extend(r)
            protocols.update(pr)
            if token == "ALL":
                any_port = True
            continue
        if token in {"tcp", "udp", "icmp", "ip", "sctp", "gre", "esp", "ah"}:
            protocols.add(token)
            continue
        match = re.fullmatch(r"(\d+)\s*-\s*(\d+)", token)
        if match:
            start, end = int(match.group(1)), int(match.group(2))
            if 0 <= start <= end <= 65535:
                ranges.append([start, end])
            continue
        if token.isdigit():
            port = int(token)
            if 0 <= port <= 65535:
                ports.add(port)
    return sorted(ports), _dedupe_ranges(ranges), any_port, sorted(protocols)


def _dedupe_ranges(ranges: Iterable[list[int]]) -> list[list[int]]:
    seen: set[tuple[int, int]] = set()
    out: list[list[int]] = []
    for item in ranges:
        if len(item) != 2:
            continue
        key = (int(item[0]), int(item[1]))
        if key not in seen:
            seen.add(key)
            out.append([key[0], key[1]])
    return sorted(out)


def _parse_protocols(value: Any) -> list[str]:
    if value is None:
        return []
    if isinstance(value, list):
        out: set[str] = set()
        for item in value:
            out.update(_parse_protocols(item))
        return sorted(out)
    text = _as_str(value).lower()
    if not text:
        return []
    out = set()
    for token in re.split(r"[\s,;/]+", text):
        token = token.strip()
        if not token:
            continue
        if token in {"tcp", "udp", "icmp", "ip", "sctp", "gre", "esp", "ah"}:
            out.add(token)
        elif token in SERVICE_PORTS:
            out.update(SERVICE_PORTS[token][2])
    return sorted(out)


def _sanitize_string(text: str) -> tuple[str, list[str]]:
    kinds: list[str] = []
    result = text
    if ENC_RE.search(result):
        result = ENC_RE.sub("[REDACTED]", result)
        kinds.append("enc")
    def _replace(match: re.Match[str]) -> str:
        kinds.append(match.group(1).lower())
        return f"{match.group(1)}{match.group(2)}[REDACTED]"
    result = INLINE_SECRET_RE.sub(_replace, result)
    return result, kinds


def _sanitize_value(value: Any, path: str = "", secret_fields: list[str] | None = None) -> Any:
    if secret_fields is None:
        secret_fields = []
    if isinstance(value, dict):
        out: dict[str, Any] = {}
        for key, item in value.items():
            key_text = str(key)
            child_path = f"{path}.{key_text}" if path else key_text
            if key_text in {"_has_inline_secret", "_secret_fields", "secret_fields", "cleartext_secrets"}:
                out[key_text] = _sanitize_value(item, child_path, secret_fields) if isinstance(item, (dict, list)) else item
                continue
            if SECRET_KEY_RE.search(key_text) and not isinstance(item, (dict, list)):
                out[key_text] = "[REDACTED]"
                secret_fields.append(child_path)
                continue
            out[key_text] = _sanitize_value(item, child_path, secret_fields)
        return out
    if isinstance(value, list):
        return [_sanitize_value(item, f"{path}[]", secret_fields) for item in value]
    if isinstance(value, str):
        cleaned, kinds = _sanitize_string(value)
        for kind in kinds:
            secret_fields.append(f"{path}:{kind}" if path else kind)
        return cleaned
    return value


def _sanitize_config_lines(text: str) -> tuple[list[str], list[str], int]:
    lines: list[str] = []
    kinds: list[str] = []
    count = 0
    for raw in text.splitlines():
        line = raw.rstrip("\r\n")
        original = line
        stripped = line.strip()
        if not stripped or stripped.startswith("!") or stripped.startswith("#"):
            lines.append(line)
            continue
        patterns = [
            (r"^(\s*enable\s+(?:secret|password)(?:\s+\d+)?\s+)(\S+)(.*)$", "enable_secret"),
            (r"^(\s*username\s+\S+\s+(?:password|secret)(?:\s+\d+)?\s+)(\S+)(.*)$", "username_password"),
            (r"^(\s*snmp-server\s+community\s+)(\S+)(.*)$", "snmp_community"),
            (r"^(\s*(?:crypto\s+isakmp\s+key|pre-shared-key|preshared-key|ikev2\s+key)\s+)(\S+)(.*)$", "pre_shared_key"),
            (r"^(\s*set\s+(?:password|passwd|passphrase|psksecret|pre-shared-key|community|private-key|auth-password|api-key|token)\s+)(.*)$", "fortigate_secret"),
            (r"^(\s*password\s+)(\S+)(.*)$", "password"),
        ]
        for pattern, kind in patterns:
            match = re.match(pattern, line, flags=re.I)
            if not match:
                continue
            if kind == "fortigate_secret":
                rest = match.group(2)
                if re.search(r"\bENC\s+", rest, flags=re.I):
                    line = match.group(1) + "[REDACTED]"
                else:
                    parts = rest.split(None, 1)
                    line = match.group(1) + "[REDACTED]" + ((" " + parts[1]) if len(parts) > 1 else "")
            else:
                line = match.group(1) + "[REDACTED]" + match.group(3)
            kinds.append(kind)
            count += 1
            break
        if line == original:
            cleaned, found = _sanitize_string(line)
            if found:
                line = cleaned
                kinds.extend(found)
                count += len(found)
        lines.append(line)
    return lines, sorted(set(kinds)), count


def _merge_properties(base: dict[str, Any], incoming: dict[str, Any]) -> dict[str, Any]:
    out = dict(base)
    for key, value in incoming.items():
        if key not in out or out[key] in (None, "", [], {}):
            out[key] = value
            continue
        current = out[key]
        if key in {"_secret_fields", "_source_files", "_source_formats"}:
            left = set(current if isinstance(current, list) else [])
            right = set(value if isinstance(value, list) else [])
            out[key] = sorted(str(item) for item in left | right)
        elif key in {"_has_inline_secret", "logging", "netflow", "legacy_mgmt", "any_source", "any_destination", "any_port", "flat", "weak_vpn", "mfa"}:
            if isinstance(current, bool) or isinstance(value, bool):
                out[key] = bool(current) or bool(value)
            else:
                left = set(current if isinstance(current, list) else [current])
                right = set(value if isinstance(value, list) else [value])
                out[key] = sorted(str(item) for item in left | right)
        elif isinstance(current, dict) and isinstance(value, dict):
            out[key] = _merge_properties(current, value)
        elif isinstance(current, list) and isinstance(value, list):
            seen: set[str] = set()
            merged: list[Any] = []
            for item in current + value:
                marker = json.dumps(item, sort_keys=True, ensure_ascii=False, default=str)
                if marker not in seen:
                    seen.add(marker)
                    merged.append(item)
            out[key] = merged
        elif isinstance(current, list):
            if value not in current:
                out[key] = current + [value]
        elif isinstance(value, list):
            out[key] = [current] + [item for item in value if item != current]
        else:
            out[key] = current
    return out


class _GraphBuilder:
    def __init__(self) -> None:
        self.nodes: dict[str, dict[str, Any]] = {}
        self.links: dict[tuple[str, str, str], dict[str, Any]] = {}
        self.files: list[str] = []
        self.records = 0
        self.secret_fields = 0
        self.formats: dict[str, int] = {}
        self.skipped_links = 0

    def add_node(
        self,
        node_key: str,
        *,
        vendor: str = "GENERIC",
        node_type: str = "ROUTER",
        zone_tier: str = "USER_LAN",
        name: str | None = None,
        cidr: str | None = None,
        vlan_id: int | None = None,
        is_entry: bool | None = None,
        is_crown_jewel: bool | None = None,
        properties: dict[str, Any] | None = None,
        source_file: str = "",
        source_format: str = "",
    ) -> str:
        key = _as_str(node_key)
        if not key:
            raise NetworkIngestError("Network node key must not be empty")
        vendor_norm = _normalize_vendor(vendor)
        type_norm = _normalize_node_type(node_type)
        zone_norm = _normalize_zone_tier(zone_tier)
        display_name = _as_str(name) or key
        cidr_norm = _normalize_cidr(cidr) if cidr else None
        vlan_norm: int | None = None
        if vlan_id is not None and str(vlan_id).strip() != "":
            try:
                vlan_norm = int(vlan_id)
            except (TypeError, ValueError):
                vlan_norm = None
            if vlan_norm is not None and not (0 <= vlan_norm <= 4094):
                raise NetworkIngestError(f"VLAN id out of range for node {key}")
        default_entry = type_norm == "WAN_INTERNET" or (type_norm in {"USER_ZONE", "VLAN_SEGMENT", "SUBNET"} and zone_norm == "USER_LAN")
        default_crown = type_norm == "SERVER_ZONE"
        entry = default_entry if is_entry is None else bool(is_entry)
        crown = default_crown if is_crown_jewel is None else bool(is_crown_jewel)
        props = dict(properties or {})
        if source_file:
            props["_source_files"] = sorted(set(props.get("_source_files", [])) | {source_file})
        if source_format:
            props["_source_formats"] = sorted(set(props.get("_source_formats", [])) | {source_format})
        props.setdefault("_secret_fields", [])
        props.setdefault("_has_inline_secret", bool(props.get("_secret_fields")))
        if key in self.nodes:
            existing = self.nodes[key]
            existing["properties"] = _merge_properties(existing["properties"], props)
            existing["is_entry"] = bool(existing["is_entry"] or entry)
            existing["is_crown_jewel"] = bool(existing["is_crown_jewel"] or crown)
            if not existing.get("cidr") and cidr_norm:
                existing["cidr"] = cidr_norm
            if existing.get("vlan_id") is None and vlan_norm is not None:
                existing["vlan_id"] = vlan_norm
            if existing.get("vendor") == "GENERIC" and vendor_norm != "GENERIC":
                existing["vendor"] = vendor_norm
            if existing.get("node_type") == "ROUTER" and type_norm != "ROUTER":
                existing["node_type"] = type_norm
            if existing.get("zone_tier") == "USER_LAN" and zone_norm != "USER_LAN":
                existing["zone_tier"] = zone_norm
            if existing.get("name") == key and display_name != key:
                existing["name"] = display_name
            return key
        self.nodes[key] = {
            "node_key": key,
            "vendor": vendor_norm,
            "node_type": type_norm,
            "zone_tier": zone_norm,
            "name": display_name,
            "cidr": cidr_norm,
            "vlan_id": vlan_norm,
            "is_entry": entry,
            "is_crown_jewel": crown,
            "properties": props,
        }
        return key

    def add_link(
        self,
        source_key: str,
        target_key: str,
        edge_type: str,
        properties: dict[str, Any] | None = None,
        *,
        source_file: str = "",
    ) -> None:
        source = _as_str(source_key)
        target = _as_str(target_key)
        edge = _normalize_edge_type(edge_type)
        if not source or not target or not edge:
            self.skipped_links += 1
            return
        if source == target:
            self.skipped_links += 1
            return
        props = dict(properties or {})
        if source_file:
            props["_source_files"] = sorted(set(props.get("_source_files", [])) | {source_file})
        key = (source, target, edge)
        if key in self.links:
            existing = self.links[key]
            if edge == "PERMITS_TRAFFIC":
                self._merge_permit_link(existing, props)
            elif edge == "VPN_TUNNEL":
                self._merge_vpn_link(existing, props)
            else:
                existing["properties"] = _merge_properties(existing["properties"], props)
            return
        if edge == "PERMITS_TRAFFIC":
            rule = _normalize_rule_props(props)
            props = _aggregate_rules([rule])
        self.links[key] = {"source_key": source, "target_key": target, "edge_type": edge, "properties": props}

    def _merge_permit_link(self, existing: dict[str, Any], props: dict[str, Any]) -> None:
        rule = _normalize_rule_props(props)
        current_rules = existing["properties"].get("rules")
        rules = list(current_rules) if isinstance(current_rules, list) else []
        marker = json.dumps(rule, sort_keys=True, ensure_ascii=False, default=str)
        existing_markers = {json.dumps(item, sort_keys=True, ensure_ascii=False, default=str) for item in rules}
        if marker not in existing_markers:
            rules.append(rule)
        existing["properties"] = _aggregate_rules(rules)

    def _merge_vpn_link(self, existing: dict[str, Any], props: dict[str, Any]) -> None:
        current = existing["properties"]
        tunnels = list(current.get("tunnels", [])) if isinstance(current.get("tunnels"), list) else []
        marker = json.dumps(props, sort_keys=True, ensure_ascii=False, default=str)
        if marker not in {json.dumps(item, sort_keys=True, ensure_ascii=False, default=str) for item in tunnels}:
            tunnels.append(props)
        merged = _merge_properties(current, props)
        merged["tunnels"] = tunnels
        merged["weak_vpn"] = any(bool(item.get("weak_vpn")) for item in tunnels) or bool(props.get("weak_vpn"))
        merged["mfa"] = all(bool(item.get("mfa")) for item in tunnels) if tunnels else bool(props.get("mfa"))
        ike_versions = {str(item.get("ike_version") or "") for item in tunnels}
        if "1" in ike_versions:
            merged["ike_version"] = "1"
        elif "2" in ike_versions:
            merged["ike_version"] = "2"
        existing["properties"] = merged

    def finalize(self) -> ParsedNetGraph:
        if len(self.nodes) > MAX_NETWORK_NODES:
            raise NetworkIngestError("Network node count exceeds the limit")
        if len(self.links) > MAX_NETWORK_LINKS:
            raise NetworkIngestError("Network link count exceeds the limit")
        valid_links: list[ParsedNetLink] = []
        for (source, target, edge), payload in sorted(self.links.items()):
            if source not in self.nodes or target not in self.nodes:
                self.skipped_links += 1
                continue
            valid_links.append(
                ParsedNetLink(
                    source_key=source,
                    target_key=target,
                    edge_type=edge,
                    properties=payload["properties"],
                )
            )
        nodes = [
            ParsedNetNode(
                node_key=item["node_key"],
                vendor=item["vendor"],
                node_type=item["node_type"],
                zone_tier=item["zone_tier"],
                name=item["name"],
                cidr=item["cidr"],
                vlan_id=item["vlan_id"],
                is_entry=bool(item["is_entry"]),
                is_crown_jewel=bool(item["is_crown_jewel"]),
                properties=item["properties"],
            )
            for item in sorted(self.nodes.values(), key=lambda node: node["node_key"])
        ]
        return ParsedNetGraph(
            nodes=nodes,
            links=valid_links,
            files=sorted(set(self.files)),
            records=self.records,
            skipped_links=self.skipped_links,
            secret_fields=self.secret_fields,
            formats=dict(sorted(self.formats.items())),
        )


def _normalize_rule_props(props: dict[str, Any]) -> dict[str, Any]:
    ports, ranges, any_port, protocols = _parse_ports(props.get("ports", props.get("port", props.get("service"))))
    explicit_protocols = _parse_protocols(props.get("protocols", props.get("protocol")))
    if explicit_protocols:
        protocols = sorted(set(protocols) | set(explicit_protocols))
    action = _as_str(props.get("action"), "permit").lower()
    if action in {"allow", "accept", "accepted", "pass", "permit"}:
        action = "permit"
    elif action in {"deny", "drop", "block", "reject", "denied"}:
        action = "deny"
    any_source = _as_bool(props.get("any_source")) or _is_any(props.get("source")) or _is_any(props.get("src"))
    any_destination = _as_bool(props.get("any_destination")) or _is_any(props.get("destination")) or _is_any(props.get("dst"))
    if "any_port" in props:
        any_port = _as_bool(props.get("any_port")) or any_port
    logging = _as_bool(props.get("logging", props.get("log", props.get("logtraffic"))))
    rule = dict(props)
    rule.update(
        {
            "action": action,
            "ports": ports,
            "port_ranges": ranges,
            "any_port": bool(any_port),
            "protocols": protocols,
            "any_source": bool(any_source),
            "any_destination": bool(any_destination),
            "logging": bool(logging),
        }
    )
    return rule


def _aggregate_rules(rules: list[dict[str, Any]]) -> dict[str, Any]:
    ports: set[int] = set()
    ranges: list[list[int]] = []
    protocols: set[str] = set()
    rule_ids: set[str] = set()
    source_zones: set[str] = set()
    destination_zones: set[str] = set()
    any_source = False
    any_destination = False
    any_port = False
    logging = False
    permit = False
    for rule in rules:
        ports.update(int(port) for port in rule.get("ports", []) if isinstance(port, (int, float)))
        ranges.extend(rule.get("port_ranges", []) if isinstance(rule.get("port_ranges"), list) else [])
        protocols.update(str(item) for item in rule.get("protocols", []) if item)
        if rule.get("rule_id"):
            rule_ids.add(str(rule["rule_id"]))
        if rule.get("source_zone"):
            source_zones.add(str(rule["source_zone"]))
        if rule.get("destination_zone"):
            destination_zones.add(str(rule["destination_zone"]))
        any_source = any_source or bool(rule.get("any_source"))
        any_destination = any_destination or bool(rule.get("any_destination"))
        any_port = any_port or bool(rule.get("any_port"))
        logging = logging or bool(rule.get("logging"))
        permit = permit or str(rule.get("action") or "permit").lower() == "permit"
    first = dict(rules[0]) if rules else {}
    first.update(
        {
            "rules": rules,
            "rule_ids": sorted(rule_ids),
            "rule_id": sorted(rule_ids)[0] if rule_ids else first.get("rule_id", ""),
            "ports": sorted(ports),
            "port_ranges": _dedupe_ranges(ranges),
            "protocols": sorted(protocols),
            "any_source": any_source,
            "any_destination": any_destination,
            "any_port": any_port,
            "logging": logging,
            "action": "permit" if permit else first.get("action", "deny"),
            "source_zones": sorted(source_zones),
            "destination_zones": sorted(destination_zones),
        }
    )
    return first


def _parse_zip_bytes(filename: str, data: bytes) -> list[tuple[str, bytes]]:
    try:
        archive = zipfile.ZipFile(io.BytesIO(data))
    except zipfile.BadZipFile as exc:
        raise NetworkIngestError(f"{filename}: invalid ZIP archive") from exc
    files: list[tuple[str, bytes]] = []
    total_uncompressed = 0
    with archive:
        infos = archive.infolist()
        if len(infos) > MAX_NETWORK_ZIP_ENTRIES:
            raise NetworkIngestError(f"{filename}: ZIP contains too many entries")
        for info in infos:
            if info.is_dir():
                continue
            name = info.filename.replace("\\", "/")
            if name.startswith("/") or ".." in name.split("/"):
                raise NetworkIngestError(f"{filename}: ZIP entry path traversal is not allowed")
            if info.flag_bits & 0x1:
                raise NetworkIngestError(f"{filename}: encrypted ZIP entries are not supported")
            ext = "." + name.rsplit(".", 1)[-1].lower() if "." in name else ""
            if ext not in SUPPORTED_EXTENSIONS:
                continue
            total_uncompressed += info.file_size
            if total_uncompressed > MAX_NETWORK_UNCOMPRESSED_BYTES:
                raise NetworkIngestError(f"{filename}: ZIP uncompressed size exceeds the limit")
            if info.file_size > MAX_NETWORK_FILE_BYTES:
                raise NetworkIngestError(f"{filename}: ZIP entry {name} exceeds the file size limit")
            try:
                content = archive.read(info)
            except (RuntimeError, zipfile.BadZipFile) as exc:
                raise NetworkIngestError(f"{filename}: cannot read ZIP entry {name}") from exc
            if len(content) > MAX_NETWORK_FILE_BYTES:
                raise NetworkIngestError(f"{filename}: ZIP entry {name} exceeds the file size limit")
            files.append((f"{filename}/{name}", content))
    if not files:
        raise NetworkIngestError(f"{filename}: ZIP contains no supported network files")
    return files


def _parse_cisco_blocks(lines: list[str]) -> list[dict[str, Any]]:
    blocks: list[dict[str, Any]] = []
    current: dict[str, Any] | None = None
    for raw in lines:
        line = raw.rstrip()
        stripped = line.strip()
        if not stripped or stripped.startswith("!"):
            if current is not None:
                blocks.append(current)
                current = None
            continue
        if not line[0].isspace():
            if current is not None:
                blocks.append(current)
            current = {"header": stripped, "lines": []}
        elif current is not None:
            current["lines"].append(stripped)
    if current is not None:
        blocks.append(current)
    return blocks


def _parse_cisco_endpoint(tokens: list[str], index: int, objects: dict[str, Any], groups: dict[str, Any]) -> tuple[dict[str, Any], int]:
    if index >= len(tokens):
        return {"any": True, "raw": "any"}, index
    token = tokens[index]
    lowered = token.lower()
    if lowered in ANY_TOKENS:
        return {"any": True, "raw": token}, index + 1
    if lowered == "host" and index + 1 < len(tokens):
        ip = tokens[index + 1]
        return {"ip": ip, "cidr": _cidr_from_ip_mask(ip, "32"), "raw": f"host {ip}"}, index + 2
    if lowered in {"object", "object-group"} and index + 1 < len(tokens):
        name = tokens[index + 1]
        return {"name": name, "raw": f"{token} {name}"}, index + 2
    if lowered == "interface" and index + 1 < len(tokens):
        return {"interface": tokens[index + 1], "raw": f"interface {tokens[index + 1]}"}, index + 2
    if lowered == "network" and index + 2 < len(tokens):
        cidr = _cidr_from_ip_mask(tokens[index + 1], tokens[index + 2])
        return {"cidr": cidr, "raw": f"network {tokens[index + 1]} {tokens[index + 2]}"}, index + 3
    if _is_cidr(token):
        return {"cidr": _normalize_cidr(token), "raw": token}, index + 1
    if _is_ip(token):
        if index + 1 < len(tokens) and (_is_ip(tokens[index + 1]) or tokens[index + 1].isdigit()):
            cidr = _cidr_from_ip_mask(token, tokens[index + 1])
            return {"cidr": cidr, "raw": f"{token} {tokens[index + 1]}"}, index + 2
        return {"ip": token, "cidr": _cidr_from_ip_mask(token, "32"), "raw": token}, index + 1
    return {"name": token, "raw": token}, index + 1


def _expand_cisco_endpoint(endpoint: dict[str, Any], objects: dict[str, Any], groups: dict[str, Any]) -> list[dict[str, Any]]:
    if endpoint.get("any"):
        return [{"any": True}]
    if endpoint.get("cidr") or endpoint.get("ip"):
        return [{"cidr": endpoint.get("cidr"), "ip": endpoint.get("ip")}]
    if endpoint.get("interface"):
        return [{"interface": endpoint["interface"]}]
    name = _as_str(endpoint.get("name"))
    if not name:
        return [{"any": True}]
    if name in objects:
        obj = objects[name]
        if obj.get("cidr"):
            return [{"cidr": obj["cidr"], "name": name}]
        if obj.get("ip"):
            return [{"ip": obj["ip"], "cidr": obj.get("cidr"), "name": name}]
        if obj.get("fqdn"):
            return [{"name": name, "fqdn": obj["fqdn"]}]
    if name in groups:
        expanded: list[dict[str, Any]] = []
        for member in groups[name]:
            expanded.extend(_expand_cisco_endpoint(member, objects, groups))
        return expanded or [{"name": name}]
    return [{"name": name}]


def _parse_cisco_acl_line(
    tokens: list[str],
    *,
    acl_name: str,
    seq: int,
    interface: str = "",
    direction: str = "",
    objects: dict[str, Any],
    groups: dict[str, Any],
    services: dict[str, Any],
) -> dict[str, Any] | None:
    if not tokens:
        return None
    action = tokens[0].lower()
    if action not in {"permit", "deny"}:
        return None
    if len(tokens) < 2:
        return None
    protocol = tokens[1].lower()
    index = 2
    source, index = _parse_cisco_endpoint(tokens, index, objects, groups)
    destination, index = _parse_cisco_endpoint(tokens, index, objects, groups)
    ports: set[int] = set()
    ranges: list[list[int]] = []
    protocols: set[str] = set()
    if protocol in {"tcp", "udp", "icmp", "ip", "sctp", "gre", "esp", "ah"}:
        protocols.add(protocol)
    logging = False
    any_port = protocol in {"ip", "icmp"} or protocol not in {"tcp", "udp", "sctp"}
    while index < len(tokens):
        token = tokens[index].lower()
        if token in {"log", "log-input"}:
            logging = True
            index += 1
        elif token == "eq" and index + 1 < len(tokens):
            p, r, a, pr = _parse_ports(tokens[index + 1])
            ports.update(p)
            ranges.extend(r)
            any_port = any_port or a
            protocols.update(pr)
            index += 2
        elif token == "range" and index + 2 < len(tokens):
            p, r, a, pr = _parse_ports(f"{tokens[index + 1]}-{tokens[index + 2]}")
            ports.update(p)
            ranges.extend(r)
            protocols.update(pr)
            index += 3
        elif token in {"gt", "lt", "neq"} and index + 1 < len(tokens):
            index += 2
        elif token == "time-range" and index + 1 < len(tokens):
            index += 2
        elif token in {"established", "inactive", "fragments", "echo", "echo-reply"}:
            if token == "inactive":
                return None
            index += 1
        elif token in services:
            svc = services[token]
            ports.update(svc.get("ports", []))
            ranges.extend(svc.get("port_ranges", []))
            protocols.update(svc.get("protocols", []))
            any_port = any_port or bool(svc.get("any_port"))
            index += 1
        elif token in SERVICE_PORTS:
            p, r, a, pr = _parse_ports(token)
            ports.update(p)
            ranges.extend(r)
            protocols.update(pr)
            any_port = any_port or a
            index += 1
        else:
            index += 1
    if ports or ranges:
        any_port = False
    elif protocol in {"tcp", "udp", "sctp"}:
        any_port = True
    return {
        "rule_id": f"{acl_name}:{seq}",
        "rule_name": acl_name,
        "action": action,
        "protocols": sorted(protocols),
        "ports": sorted(ports),
        "port_ranges": _dedupe_ranges(ranges),
        "any_port": bool(any_port),
        "source": source.get("raw", "any"),
        "destination": destination.get("raw", "any"),
        "source_endpoint": source,
        "destination_endpoint": destination,
        "any_source": bool(source.get("any")),
        "any_destination": bool(destination.get("any")),
        "logging": logging,
        "interface": interface,
        "direction": direction,
    }


def _parse_cisco_config(filename: str, text: str, builder: _GraphBuilder) -> None:
    lines, secret_kinds, secret_count = _sanitize_config_lines(text)
    builder.secret_fields += secret_count
    builder.formats["CISCO"] = builder.formats.get("CISCO", 0) + 1
    blocks = _parse_cisco_blocks(lines)
    hostname = ""
    domain = ""
    asa = False
    nxos = False
    interfaces: list[dict[str, Any]] = []
    vlan_decls: dict[int, str] = {}
    objects: dict[str, dict[str, Any]] = {}
    groups: dict[str, list[dict[str, Any]]] = {}
    services: dict[str, dict[str, Any]] = {}
    acl_rules: list[dict[str, Any]] = []
    acl_bindings: dict[str, list[tuple[str, str]]] = {}
    routes: list[dict[str, Any]] = []
    routing = False
    logging = False
    netflow = False
    legacy_mgmt: set[str] = set()
    management_protocols: set[str] = set()
    crypto_policies: list[dict[str, Any]] = []
    transform_sets: dict[str, dict[str, Any]] = {}
    crypto_map_peers: set[str] = set()
    tunnel_peers: set[str] = set()
    isakmp_peers: set[str] = set()
    mfa_enabled = False
    default_route = False
    acl_seq = 0

    for block in blocks:
        header = block["header"]
        sublines = block["lines"]
        lowered = header.lower()
        if lowered.startswith("hostname ") or lowered.startswith("switchname "):
            hostname = header.split(None, 1)[1].strip()
            continue
        if lowered.startswith("ip domain name ") or lowered.startswith("ip domain-name "):
            domain = header.split(None, 2)[2].strip()
            continue
        if lowered.startswith("asa version"):
            asa = True
            continue
        if lowered.startswith("version 9") or lowered.startswith("feature "):
            nxos = True
        if lowered.startswith("interface "):
            iface_name = header.split(None, 1)[1].strip()
            iface: dict[str, Any] = {
                "name": iface_name,
                "description": "",
                "nameif": "",
                "zone_member": "",
                "ip": "",
                "cidr": "",
                "vlan_id": None,
                "trunk": False,
                "trunk_vlans": [],
                "mode": "",
                "security_level": None,
                "shutdown": False,
                "vrf": "",
                "acl_in": "",
                "acl_out": "",
                "encapsulation_vlan": None,
                "netflow": False,
            }
            for sub in sublines:
                sub_lower = sub.lower()
                if sub_lower.startswith("nameif "):
                    iface["nameif"] = sub.split(None, 1)[1].strip()
                    asa = True
                elif sub_lower.startswith("description "):
                    iface["description"] = sub.split(None, 1)[1].strip()
                elif sub_lower.startswith("zone-member security "):
                    iface["zone_member"] = sub.split(None, 2)[2].strip()
                elif sub_lower.startswith("ip address "):
                    parts = sub.split()
                    if len(parts) >= 4 and parts[2].lower() not in {"dhcp", "negotiated"}:
                        iface["ip"] = parts[2]
                        iface["cidr"] = _cidr_from_ip_mask(parts[2], parts[3]) or ""
                    elif len(parts) >= 3 and "/" in parts[2]:
                        iface["ip"] = parts[2].split("/", 1)[0]
                        iface["cidr"] = _normalize_cidr(parts[2]) or ""
                elif sub_lower.startswith("switchport access vlan "):
                    try:
                        iface["vlan_id"] = int(sub.split()[-1])
                    except ValueError:
                        pass
                elif sub_lower.startswith("switchport trunk allowed vlan "):
                    iface["trunk"] = True
                    raw_vlans = sub.split("allowed vlan", 1)[1].strip()
                    for token in raw_vlans.replace(",", " ").split():
                        if token.lower() in {"add", "remove", "all", "none", "except"}:
                            continue
                        if "-" in token:
                            try:
                                start, end = token.split("-", 1)
                                for vid in range(int(start), int(end) + 1):
                                    if 0 <= vid <= 4094 and vid not in iface["trunk_vlans"]:
                                        iface["trunk_vlans"].append(vid)
                            except ValueError:
                                pass
                        elif token.isdigit():
                            vid = int(token)
                            if 0 <= vid <= 4094 and vid not in iface["trunk_vlans"]:
                                iface["trunk_vlans"].append(vid)
                elif sub_lower.startswith("switchport mode "):
                    iface["mode"] = sub.split()[-1].lower()
                    if iface["mode"] == "trunk":
                        iface["trunk"] = True
                elif sub_lower.startswith("encapsulation dot1q ") or sub_lower.startswith("encapsulation dot1Q "):
                    try:
                        iface["encapsulation_vlan"] = int(sub.split()[-1])
                    except ValueError:
                        pass
                elif sub_lower.startswith("security-level "):
                    try:
                        iface["security_level"] = int(sub.split()[-1])
                    except ValueError:
                        pass
                    asa = True
                elif sub_lower == "shutdown":
                    iface["shutdown"] = True
                elif sub_lower == "no shutdown":
                    iface["shutdown"] = False
                elif sub_lower.startswith("vrf member "):
                    iface["vrf"] = sub.split(None, 2)[2].strip()
                elif sub_lower.startswith("ip access-group "):
                    parts = sub.split()
                    if len(parts) >= 4:
                        acl_name = parts[2]
                        direction = parts[3].lower()
                        if direction == "in":
                            iface["acl_in"] = acl_name
                        elif direction == "out":
                            iface["acl_out"] = acl_name
                        acl_bindings.setdefault(acl_name, []).append((iface_name, direction))
                elif sub_lower.startswith("ip flow "):
                    iface["netflow"] = True
                    netflow = True
            interfaces.append(iface)
            continue
        if lowered.startswith("vlan ") and len(header.split()) >= 2 and header.split()[1].isdigit():
            vid = int(header.split()[1])
            vlan_name = ""
            for sub in sublines:
                if sub.lower().startswith("name "):
                    vlan_name = sub.split(None, 1)[1].strip()
            vlan_decls[vid] = vlan_name
            continue
        if lowered.startswith("ip access-list extended "):
            acl_name = header.split(None, 3)[3].strip()
            for sub in sublines:
                tokens = sub.split()
                if not tokens:
                    continue
                if tokens[0].lower() in {"permit", "deny"}:
                    acl_seq += 1
                    rule = _parse_cisco_acl_line(
                        tokens,
                        acl_name=acl_name,
                        seq=acl_seq,
                        objects=objects,
                        groups=groups,
                        services=services,
                    )
                    if rule:
                        acl_rules.append(rule)
            continue
        if lowered.startswith("access-list "):
            tokens = header.split()
            if len(tokens) >= 4 and tokens[2].lower() == "extended":
                acl_name = tokens[1]
                rule_tokens = tokens[3:]
            elif len(tokens) >= 3:
                acl_name = tokens[1]
                rule_tokens = tokens[2:]
            else:
                continue
            if rule_tokens and rule_tokens[0].lower() in {"permit", "deny"}:
                acl_seq += 1
                bindings = acl_bindings.get(acl_name, [])
                interface_name = bindings[0][0] if bindings else ""
                direction = bindings[0][1] if bindings else ""
                rule = _parse_cisco_acl_line(
                    rule_tokens,
                    acl_name=acl_name,
                    seq=acl_seq,
                    interface=interface_name,
                    direction=direction,
                    objects=objects,
                    groups=groups,
                    services=services,
                )
                if rule:
                    acl_rules.append(rule)
            continue
        if lowered.startswith("object network ") or lowered.startswith("object service "):
            kind = "network" if "network" in lowered else "service"
            name = header.split(None, 2)[2].strip()
            if kind == "network":
                obj: dict[str, Any] = {}
                for sub in sublines:
                    sub_lower = sub.lower()
                    if sub_lower.startswith("subnet "):
                        parts = sub.split()
                        if len(parts) >= 3:
                            obj["cidr"] = _cidr_from_ip_mask(parts[1], parts[2])
                    elif sub_lower.startswith("host "):
                        ip = sub.split(None, 1)[1].strip()
                        obj["ip"] = ip
                        obj["cidr"] = _cidr_from_ip_mask(ip, "32")
                    elif sub_lower.startswith("fqdn "):
                        obj["fqdn"] = sub.split(None, 1)[1].strip()
                objects[name] = obj
            else:
                svc: dict[str, Any] = {}
                for sub in sublines:
                    sub_lower = sub.lower()
                    if sub_lower.startswith("service "):
                        parts = sub.split()
                        if len(parts) >= 3:
                            proto = parts[1].lower()
                            rest = " ".join(parts[2:])
                            ports, ranges, any_port, protocols = _parse_ports(rest)
                            svc.update({"ports": ports, "port_ranges": ranges, "any_port": any_port, "protocols": sorted(set(protocols) | ({proto} if proto in {"tcp", "udp"} else set()))})
                services[name] = svc
            continue
        if lowered.startswith("object-group network ") or lowered.startswith("object-group service "):
            kind = "network" if "network" in lowered else "service"
            name = header.split(None, 2)[2].strip()
            if kind == "network":
                members: list[dict[str, Any]] = []
                for sub in sublines:
                    tokens = sub.split()
                    if not tokens:
                        continue
                    if tokens[0].lower() == "network-object":
                        if len(tokens) >= 3 and tokens[1].lower() == "host":
                            members.append({"ip": tokens[2], "cidr": _cidr_from_ip_mask(tokens[2], "32")})
                        elif len(tokens) >= 3 and tokens[1].lower() == "object":
                            members.append({"name": tokens[2]})
                        elif len(tokens) >= 3:
                            members.append({"cidr": _cidr_from_ip_mask(tokens[1], tokens[2])})
                    elif tokens[0].lower() == "object" and len(tokens) >= 2:
                        members.append({"name": tokens[1]})
                    elif tokens[0].lower() == "host" and len(tokens) >= 2:
                        members.append({"ip": tokens[1], "cidr": _cidr_from_ip_mask(tokens[1], "32")})
                groups[name] = members
            else:
                svc = {"ports": [], "port_ranges": [], "any_port": False, "protocols": []}
                for sub in sublines:
                    tokens = sub.split()
                    if not tokens:
                        continue
                    if tokens[0].lower() in {"service-object", "port-object"}:
                        rest = tokens[1:]
                        if rest and rest[0].lower() in {"object", "eq", "range"}:
                            if rest[0].lower() == "object" and len(rest) >= 2 and rest[1] in services:
                                target = services[rest[1]]
                                svc["ports"] = sorted(set(svc["ports"]) | set(target.get("ports", [])))
                                svc["port_ranges"] = _dedupe_ranges(svc["port_ranges"] + target.get("port_ranges", []))
                                svc["protocols"] = sorted(set(svc["protocols"]) | set(target.get("protocols", [])))
                                svc["any_port"] = svc["any_port"] or bool(target.get("any_port"))
                            elif rest[0].lower() == "eq" and len(rest) >= 2:
                                ports, ranges, any_port, protocols = _parse_ports(rest[1])
                                svc["ports"] = sorted(set(svc["ports"]) | set(ports))
                                svc["port_ranges"] = _dedupe_ranges(svc["port_ranges"] + ranges)
                                svc["protocols"] = sorted(set(svc["protocols"]) | set(protocols))
                                svc["any_port"] = svc["any_port"] or any_port
                            elif rest[0].lower() == "range" and len(rest) >= 3:
                                ports, ranges, any_port, protocols = _parse_ports(f"{rest[1]}-{rest[2]}")
                                svc["ports"] = sorted(set(svc["ports"]) | set(ports))
                                svc["port_ranges"] = _dedupe_ranges(svc["port_ranges"] + ranges)
                                svc["protocols"] = sorted(set(svc["protocols"]) | set(protocols))
                        elif rest:
                            proto = rest[0].lower()
                            ports, ranges, any_port, protocols = _parse_ports(" ".join(rest[1:]))
                            svc["ports"] = sorted(set(svc["ports"]) | set(ports))
                            svc["port_ranges"] = _dedupe_ranges(svc["port_ranges"] + ranges)
                            svc["protocols"] = sorted(set(svc["protocols"]) | set(protocols) | ({proto} if proto in {"tcp", "udp"} else set()))
                            svc["any_port"] = svc["any_port"] or any_port
                services[name] = svc
            continue
        if lowered.startswith("crypto isakmp policy ") or lowered.startswith("crypto ikev2 policy "):
            policy: dict[str, Any] = {"ike_version": "2" if "ikev2" in lowered else "1"}
            for sub in sublines:
                parts = sub.split()
                if len(parts) < 2:
                    continue
                key = parts[0].lower()
                if key in {"encryption", "hash", "integrity", "group", "authentication", "prf"}:
                    policy[key] = " ".join(parts[1:]).lower()
            crypto_policies.append(policy)
            continue
        if lowered.startswith("crypto ipsec transform-set "):
            name = header.split()[3]
            transform: dict[str, Any] = {"name": name, "transforms": []}
            for sub in sublines:
                token = sub.strip().lower()
                if token.startswith(("esp-", "ah-")):
                    transform["transforms"].append(token)
            transform_sets[name] = transform
            continue
        if lowered.startswith("crypto map "):
            parts = header.split()
            if len(parts) >= 3:
                map_name = parts[2]
                for sub in sublines:
                    sub_lower = sub.lower()
                    if sub_lower.startswith("set peer "):
                        for peer in sub.split()[2:]:
                            crypto_map_peers.add(peer)
                    elif sub_lower.startswith("set transform-set "):
                        for name in sub.split()[2:]:
                            if name in transform_sets:
                                transform_sets[name]["used"] = True
                    elif sub_lower.startswith("match address "):
                        pass
                if "set peer" in lowered:
                    for peer in header.split("set peer", 1)[1].split():
                        crypto_map_peers.add(peer)
                _ = map_name
            continue
        if lowered.startswith("tunnel-group "):
            parts = header.split()
            if len(parts) >= 2:
                tunnel_peers.add(parts[1])
            continue
        if lowered.startswith("crypto isakmp key "):
            match = re.search(r"address\s+(\S+)", header, flags=re.I)
            if match:
                isakmp_peers.add(match.group(1))
            continue
        if lowered.startswith("line vty"):
            for sub in sublines:
                sub_lower = sub.lower()
                if sub_lower.startswith("transport input "):
                    tokens = sub_lower.split()[2:]
                    if "telnet" in tokens or "all" in tokens:
                        legacy_mgmt.add("TELNET")
                        management_protocols.add("telnet")
                    if "ssh" in tokens or "all" in tokens:
                        management_protocols.add("ssh")
            continue
        if lowered.startswith("ip route "):
            parts = header.split()
            if len(parts) >= 4 and "/" in parts[2]:
                network = _normalize_cidr(parts[2])
                next_hop = parts[3]
                routes.append({"network": network, "next_hop": next_hop})
                if network == "0.0.0.0/0":
                    default_route = True
            elif len(parts) >= 5:
                network = _cidr_from_ip_mask(parts[2], parts[3])
                next_hop = parts[4]
                routes.append({"network": network, "next_hop": next_hop})
                if network == "0.0.0.0/0":
                    default_route = True
            continue
        if lowered.startswith("ip routing") or lowered.startswith("router "):
            routing = True
            continue
        if lowered.startswith("logging "):
            logging = True
            continue
        if lowered.startswith("ip flow-export") or lowered.startswith("ip flow ingress") or lowered.startswith("ip flow egress"):
            netflow = True
            continue
        if lowered.startswith("snmp-server community "):
            legacy_mgmt.add("SNMP")
            management_protocols.add("snmp")
            continue
        if lowered.startswith("ip http server"):
            legacy_mgmt.add("HTTP")
            management_protocols.add("http")
            continue
        if lowered.startswith("ip http secure-server"):
            management_protocols.add("https")
            continue
        if lowered.startswith("ip ssh"):
            management_protocols.add("ssh")
            continue
        if lowered.startswith("transport input "):
            tokens = lowered.split()[2:]
            if "telnet" in tokens or "all" in tokens:
                legacy_mgmt.add("TELNET")
                management_protocols.add("telnet")
            if "ssh" in tokens or "all" in tokens:
                management_protocols.add("ssh")
            continue
        if any(token in lowered for token in ("two-factor", "mfa", "otp")):
            mfa_enabled = True
            continue
        if lowered.startswith("enable secret") or lowered.startswith("enable password") or lowered.startswith("username "):
            continue

    if not hostname:
        hostname = filename.rsplit("/", 1)[-1].rsplit(".", 1)[0] or "cisco-device"
    fqdn = f"{hostname}.{domain}" if domain else ""
    has_switchport = any(iface.get("vlan_id") is not None or iface.get("trunk") or iface.get("mode") for iface in interfaces)
    has_firewall = asa or any(iface.get("nameif") or iface.get("security_level") is not None for iface in interfaces)
    has_vpn = bool(crypto_policies or transform_sets or crypto_map_peers or tunnel_peers or isakmp_peers)
    if has_firewall:
        node_type = "FIREWALL"
        zone_tier = "DMZ"
    elif has_switchport:
        node_type = "CORE_SWITCH" if any(iface.get("trunk") for iface in interfaces) or len(vlan_decls) > 1 else "ACCESS_SWITCH"
        zone_tier = "USER_LAN"
    elif has_vpn and not routing and not routes:
        node_type = "VPN_GATEWAY"
        zone_tier = "DMZ"
    else:
        node_type = "ROUTER"
        zone_tier = "DMZ"
    device_key = f"device:{_slug(hostname)}"
    management_ip = ""
    ip_addresses: list[str] = []
    for iface in interfaces:
        if iface.get("ip"):
            ip_addresses.append(iface["ip"])
            if not management_ip and not iface["name"].lower().startswith("loopback"):
                management_ip = iface["ip"]
    if not management_ip:
        for iface in interfaces:
            if iface.get("ip"):
                management_ip = iface["ip"]
                break
    sanitized_interfaces = []
    for iface in interfaces:
        sanitized_interfaces.append(
            {
                "name": iface["name"],
                "description": iface["description"],
                "nameif": iface["nameif"],
                "zone": iface["zone_member"],
                "ip": iface["ip"],
                "cidr": iface["cidr"],
                "vlan_id": iface["vlan_id"],
                "trunk": iface["trunk"],
                "trunk_vlans": sorted(iface["trunk_vlans"]),
                "mode": iface["mode"],
                "security_level": iface["security_level"],
                "shutdown": iface["shutdown"],
                "vrf": iface["vrf"],
                "acl_in": iface["acl_in"],
                "acl_out": iface["acl_out"],
                "encapsulation_vlan": iface["encapsulation_vlan"],
                "netflow": iface["netflow"],
            }
        )
    device_props: dict[str, Any] = {
        "hostname": hostname,
        "management_ip": management_ip,
        "ip_addresses": sorted(set(ip_addresses)),
        "fqdn": fqdn,
        "interfaces": sanitized_interfaces,
        "routes": routes,
        "legacy_mgmt": sorted(legacy_mgmt),
        "management_protocols": sorted(management_protocols),
        "logging": logging,
        "netflow": netflow,
        "vpn_crypto": crypto_policies,
        "transform_sets": list(transform_sets.values()),
        "_has_inline_secret": secret_count > 0,
        "_secret_fields": secret_kinds,
    }
    builder.add_node(
        device_key,
        vendor="CISCO",
        node_type=node_type,
        zone_tier=zone_tier,
        name=hostname,
        properties=device_props,
        source_file=filename,
        source_format="CISCO_ASA" if asa else ("CISCO_NXOS" if nxos else "CISCO_IOS"),
    )
    builder.records += 1

    vlan_nodes: dict[int, str] = {}
    for vid, vlan_name in sorted(vlan_decls.items()):
        inferred_type, inferred_zone = _infer_zone(vlan_name or f"VLAN {vid}", default="USER_LAN")
        if inferred_type == "WAN_INTERNET":
            inferred_type, inferred_zone = "VLAN_SEGMENT", "USER_LAN"
        key = f"vlan:{vid}"
        vlan_nodes[vid] = builder.add_node(
            key,
            vendor="CISCO",
            node_type=inferred_type,
            zone_tier=inferred_zone,
            name=vlan_name or f"VLAN {vid}",
            vlan_id=vid,
            is_crown_jewel=inferred_type == "SERVER_ZONE",
            properties={"vlan_id": vid, "vlan_name": vlan_name, "source_format": "CISCO"},
            source_file=filename,
            source_format="CISCO",
        )

    zone_nodes: dict[str, str] = {}
    cidr_zone: list[tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, str]] = []
    interface_zone: dict[str, str] = {}
    wan_nodes: set[str] = set()

    def ensure_zone(zone_name: str, description: str = "", default: str = "USER_LAN") -> str:
        inferred_type, inferred_zone = _infer_zone(zone_name, description=description, default=default)
        if inferred_type == "WAN_INTERNET":
            key = f"zone:{_slug(zone_name or 'wan')}"
            builder.add_node(
                key,
                vendor="CISCO",
                node_type="WAN_INTERNET",
                zone_tier="WAN",
                name=zone_name or "WAN",
                is_entry=True,
                is_crown_jewel=False,
                properties={"zone": zone_name, "source_format": "CISCO"},
                source_file=filename,
                source_format="CISCO",
            )
            wan_nodes.add(key)
            return key
        key = f"zone:{_slug(zone_name)}"
        builder.add_node(
            key,
            vendor="CISCO",
            node_type=inferred_type,
            zone_tier=inferred_zone,
            name=zone_name,
            is_entry=inferred_type in {"USER_ZONE"} or inferred_zone == "USER_LAN",
            is_crown_jewel=inferred_type == "SERVER_ZONE",
            properties={"zone": zone_name, "source_format": "CISCO"},
            source_file=filename,
            source_format="CISCO",
        )
        return key

    for iface in interfaces:
        if iface.get("shutdown"):
            continue
        zone_name = iface.get("nameif") or iface.get("zone_member") or iface.get("description") or ""
        vlan_id = iface.get("vlan_id") or iface.get("encapsulation_vlan")
        if iface["name"].lower().startswith("vlan") and iface["name"][4:].isdigit():
            vlan_id = int(iface["name"][4:])
        if vlan_id is not None:
            if vlan_id not in vlan_nodes:
                inferred_type, inferred_zone = _infer_zone(zone_name or f"VLAN {vlan_id}", default="USER_LAN")
                if inferred_type == "WAN_INTERNET":
                    inferred_type, inferred_zone = "VLAN_SEGMENT", "USER_LAN"
                vlan_nodes[vlan_id] = builder.add_node(
                    f"vlan:{vlan_id}",
                    vendor="CISCO",
                    node_type=inferred_type,
                    zone_tier=inferred_zone,
                    name=zone_name or f"VLAN {vlan_id}",
                    vlan_id=vlan_id,
                    is_crown_jewel=inferred_type == "SERVER_ZONE",
                    properties={"vlan_id": vlan_id, "source_format": "CISCO"},
                    source_file=filename,
                    source_format="CISCO",
                )
            vlan_key = vlan_nodes[vlan_id]
            builder.add_link(
                device_key,
                vlan_key,
                "INTER_VLAN",
                {"vlan_id": vlan_id, "interface": iface["name"], "trunk": bool(iface.get("trunk")), "source_format": "CISCO"},
                source_file=filename,
            )
            if iface.get("trunk"):
                for trunk_vid in iface.get("trunk_vlans", []):
                    if trunk_vid not in vlan_nodes:
                        vlan_nodes[trunk_vid] = builder.add_node(
                            f"vlan:{trunk_vid}",
                            vendor="CISCO",
                            node_type="VLAN_SEGMENT",
                            zone_tier="USER_LAN",
                            name=f"VLAN {trunk_vid}",
                            vlan_id=trunk_vid,
                            properties={"vlan_id": trunk_vid, "source_format": "CISCO"},
                            source_file=filename,
                            source_format="CISCO",
                        )
                    builder.add_link(
                        device_key,
                        vlan_nodes[trunk_vid],
                        "INTER_VLAN",
                        {"vlan_id": trunk_vid, "interface": iface["name"], "trunk": True, "source_format": "CISCO"},
                        source_file=filename,
                    )
            interface_zone[iface["name"]] = vlan_key
            if iface.get("cidr"):
                try:
                    network = ipaddress.ip_network(iface["cidr"], strict=False)
                    cidr_zone.append((network, vlan_key))
                except ValueError:
                    pass
            continue
        if zone_name:
            zone_key = ensure_zone(zone_name, iface.get("description", ""))
            zone_nodes[zone_name.lower()] = zone_key
            interface_zone[iface["name"]] = zone_key
            if zone_key in wan_nodes:
                builder.add_link(device_key, zone_key, "EXPOSES_WAN", {"interface": iface["name"], "source_format": "CISCO"}, source_file=filename)
                builder.add_link(zone_key, device_key, "EXPOSES_WAN", {"interface": iface["name"], "source_format": "CISCO"}, source_file=filename)
            else:
                builder.add_link(zone_key, device_key, "ROUTES_TO", {"interface": iface["name"], "source_format": "CISCO"}, source_file=filename)
                if node_type != "FIREWALL":
                    builder.add_link(device_key, zone_key, "ROUTES_TO", {"interface": iface["name"], "source_format": "CISCO"}, source_file=filename)
        if iface.get("cidr"):
            cidr = iface["cidr"]
            subnet_key = f"subnet:{cidr}"
            inferred_type, inferred_zone = _infer_zone(zone_name or iface["name"], iface.get("description", ""), default="USER_LAN")
            if inferred_type == "WAN_INTERNET":
                inferred_zone = "WAN"
            builder.add_node(
                subnet_key,
                vendor="CISCO",
                node_type="SUBNET",
                zone_tier=inferred_zone,
                name=cidr,
                cidr=cidr,
                properties={"cidr": cidr, "interface": iface["name"], "source_format": "CISCO"},
                source_file=filename,
                source_format="CISCO",
            )
            builder.add_link(device_key, subnet_key, "ROUTES_TO", {"interface": iface["name"], "cidr": cidr, "source_format": "CISCO"}, source_file=filename)
            builder.add_link(subnet_key, device_key, "ROUTES_TO", {"interface": iface["name"], "cidr": cidr, "source_format": "CISCO"}, source_file=filename)
            try:
                network = ipaddress.ip_network(cidr, strict=False)
                cidr_zone.append((network, interface_zone.get(iface["name"], subnet_key)))
            except ValueError:
                pass
            if iface.get("ip"):
                interface_zone[iface["ip"]] = interface_zone.get(iface["name"], subnet_key)

    if not wan_nodes and (default_route or any("outside" in (iface.get("nameif") or iface.get("description") or "").lower() for iface in interfaces)):
        wan_key = "wan:internet"
        builder.add_node(
            wan_key,
            vendor="CISCO",
            node_type="WAN_INTERNET",
            zone_tier="WAN",
            name="WAN",
            is_entry=True,
            is_crown_jewel=False,
            properties={"zone": "WAN", "source_format": "CISCO"},
            source_file=filename,
            source_format="CISCO",
        )
        wan_nodes.add(wan_key)
        builder.add_link(wan_key, device_key, "EXPOSES_WAN", {"source_format": "CISCO"}, source_file=filename)
        builder.add_link(device_key, wan_key, "EXPOSES_WAN", {"source_format": "CISCO"}, source_file=filename)

    def resolve_endpoint(endpoint: dict[str, Any], *, destination: bool) -> tuple[list[str], bool]:
        expanded = _expand_cisco_endpoint(endpoint, objects, groups)
        keys: list[str] = []
        any_flag = False
        for item in expanded:
            if item.get("any"):
                any_flag = True
                continue
            cidr = item.get("cidr")
            ip = item.get("ip")
            name = _as_str(item.get("name"))
            interface_name = _as_str(item.get("interface"))
            if interface_name and interface_name in interface_zone:
                keys.append(interface_zone[interface_name])
                continue
            if cidr or ip:
                matched = None
                try:
                    target_ip = ipaddress.ip_address(ip) if ip else None
                    target_net = ipaddress.ip_network(cidr, strict=False) if cidr else None
                except ValueError:
                    target_ip = None
                    target_net = None
                for network, zone_key in cidr_zone:
                    if target_ip is not None and target_ip in network:
                        matched = zone_key
                        break
                    if target_net is not None and (target_net.subnet_of(network) or network.subnet_of(target_net)):
                        matched = zone_key
                        break
                if matched:
                    keys.append(matched)
                    continue
                if cidr:
                    subnet_key = f"subnet:{cidr}"
                    inferred_type, inferred_zone = _infer_zone(name or cidr, default="SERVER_LAN" if destination else "USER_LAN")
                    if inferred_type == "WAN_INTERNET":
                        inferred_zone = "WAN"
                    builder.add_node(
                        subnet_key,
                        vendor="CISCO",
                        node_type="SUBNET",
                        zone_tier=inferred_zone,
                        name=name or cidr,
                        cidr=cidr,
                        is_entry=(not destination and inferred_zone == "USER_LAN"),
                        is_crown_jewel=(destination and inferred_zone == "SERVER_LAN"),
                        properties={"cidr": cidr, "source_format": "CISCO"},
                        source_file=filename,
                        source_format="CISCO",
                    )
                    keys.append(subnet_key)
                    continue
                if ip:
                    subnet_key = f"subnet:{ip}/32"
                    builder.add_node(
                        subnet_key,
                        vendor="CISCO",
                        node_type="SUBNET",
                        zone_tier="SERVER_LAN" if destination else "USER_LAN",
                        name=name or ip,
                        cidr=f"{ip}/32",
                        is_crown_jewel=destination,
                        properties={"cidr": f"{ip}/32", "source_format": "CISCO"},
                        source_file=filename,
                        source_format="CISCO",
                    )
                    keys.append(subnet_key)
                    continue
            if name:
                zone_key = ensure_zone(name, default="SERVER_LAN" if destination else "USER_LAN")
                keys.append(zone_key)
        return sorted(set(keys)), any_flag

    all_zone_keys = sorted(
        {
            key
            for key, node in builder.nodes.items()
            if node["node_type"] in {"USER_ZONE", "SERVER_ZONE", "DMZ_ZONE", "MGMT_ZONE", "VLAN_SEGMENT"}
        }
    )
    for rule in acl_rules:
        source_keys, source_any = resolve_endpoint(rule.get("source_endpoint", {"any": True}), destination=False)
        dest_keys, dest_any = resolve_endpoint(rule.get("destination_endpoint", {"any": True}), destination=True)
        if source_any:
            if not wan_nodes:
                wan_key = "wan:internet"
                builder.add_node(
                    wan_key,
                    vendor="CISCO",
                    node_type="WAN_INTERNET",
                    zone_tier="WAN",
                    name="WAN",
                    is_entry=True,
                    is_crown_jewel=False,
                    properties={"zone": "WAN", "source_format": "CISCO"},
                    source_file=filename,
                    source_format="CISCO",
                )
                wan_nodes.add(wan_key)
                builder.add_link(wan_key, device_key, "EXPOSES_WAN", {"source_format": "CISCO"}, source_file=filename)
            source_keys = sorted(wan_nodes)
        if dest_any:
            dest_keys = all_zone_keys or []
            if not dest_keys:
                subnet_key = "subnet:0.0.0.0/0"
                builder.add_node(
                    subnet_key,
                    vendor="CISCO",
                    node_type="SUBNET",
                    zone_tier="WAN",
                    name="ANY",
                    cidr="0.0.0.0/0",
                    properties={"cidr": "0.0.0.0/0", "source_format": "CISCO"},
                    source_file=filename,
                    source_format="CISCO",
                )
                dest_keys = [subnet_key]
        if not source_keys:
            source_keys = sorted(wan_nodes) or [device_key]
        if not dest_keys:
            continue
        for source_key in source_keys:
            if source_key in wan_nodes:
                builder.add_link(source_key, device_key, "EXPOSES_WAN", {"source_format": "CISCO"}, source_file=filename)
            elif source_key != device_key:
                builder.add_link(source_key, device_key, "ROUTES_TO", {"source_format": "CISCO"}, source_file=filename)
        if rule["action"] != "permit":
            continue
        for dest_key in dest_keys:
            if dest_key == device_key:
                continue
            props = {
                "rule_id": rule["rule_id"],
                "rule_name": rule["rule_name"],
                "action": "permit",
                "protocols": rule["protocols"],
                "ports": rule["ports"],
                "port_ranges": rule["port_ranges"],
                "any_port": rule["any_port"],
                "source": rule["source"],
                "destination": rule["destination"],
                "source_zone": source_keys[0] if len(source_keys) == 1 else "any",
                "destination_zone": dest_key,
                "any_source": source_any,
                "any_destination": dest_any,
                "logging": rule["logging"],
                "interface": rule.get("interface", ""),
                "direction": rule.get("direction", ""),
                "source_format": "CISCO",
            }
            builder.add_link(device_key, dest_key, "PERMITS_TRAFFIC", props, source_file=filename)
            if source_keys and any(builder.nodes.get(key, {}).get("node_type") == "MGMT_ZONE" for key in source_keys):
                builder.add_link(
                    source_keys[0],
                    device_key,
                    "MGMT_ACCESS",
                    {
                        "rule_id": rule["rule_id"],
                        "ports": rule["ports"],
                        "port_ranges": rule["port_ranges"],
                        "protocols": rule["protocols"],
                        "any_port": rule["any_port"],
                        "logging": rule["logging"],
                        "legacy": any(port in {21, 23, 69, 80, 161, 162, 514} for port in rule["ports"]),
                        "source_format": "CISCO",
                    },
                    source_file=filename,
                )

    if acl_rules:
        builder.nodes[device_key]["properties"]["rules"] = [
            {key: value for key, value in rule.items() if key not in {"source_endpoint", "destination_endpoint"}}
            for rule in acl_rules
        ]
        builder.nodes[device_key]["properties"]["rule_count"] = len(acl_rules)

    if has_vpn:
        ike_versions = {str(policy.get("ike_version")) for policy in crypto_policies}
        ike_version = "2" if "2" in ike_versions and "1" not in ike_versions else "1"
        suite_parts: list[str] = []
        for policy in crypto_policies:
            for key in ("encryption", "hash", "integrity", "group", "authentication"):
                if policy.get(key):
                    suite_parts.append(f"{key}={policy[key]}")
        for transform in transform_sets.values():
            suite_parts.extend(transform.get("transforms", []))
        crypto_suite = ",".join(sorted(set(suite_parts))) or "default"
        weak_tokens = ("des", "3des", "md5", "sha1", "group=1", "group=2", "group=5", "dhgrp=1", "dhgrp=2", "dhgrp=5")
        weak_vpn = ike_version != "2" or any(token in crypto_suite.lower() for token in weak_tokens)
        peers = sorted(crypto_map_peers | tunnel_peers | isakmp_peers)
        if not peers:
            peers = ["vpn-peer"]
        internal_zone_keys = sorted(
            key
            for key, node in builder.nodes.items()
            if node["node_type"] in {"USER_ZONE", "SERVER_ZONE", "DMZ_ZONE", "MGMT_ZONE", "VLAN_SEGMENT"}
        )
        for peer in peers:
            target_key = None
            for key, node in builder.nodes.items():
                if node["node_type"] in {"ROUTER", "FIREWALL", "VPN_GATEWAY"} and peer in (node.get("properties", {}).get("ip_addresses") or []):
                    target_key = key
                    break
            if target_key is None:
                target_key = f"vpn:{_slug(peer)}"
                builder.add_node(
                    target_key,
                    vendor="CISCO",
                    node_type="VPN_GATEWAY",
                    zone_tier="BRANCH_WAN",
                    name=peer,
                    properties={"peer": peer, "source_format": "CISCO"},
                    source_file=filename,
                    source_format="CISCO",
                )
            vpn_props = {
                "rule_id": f"vpn:{peer}",
                "peer": peer,
                "ike_version": ike_version,
                "crypto_suite": crypto_suite,
                "weak_vpn": weak_vpn,
                "mfa": mfa_enabled,
                "logging": logging,
                "source_format": "CISCO",
            }
            builder.add_link(device_key, target_key, "VPN_TUNNEL", vpn_props, source_file=filename)
            if target_key.startswith("vpn:"):
                for zone_key in internal_zone_keys:
                    if zone_key != target_key:
                        builder.add_link(target_key, zone_key, "VPN_TUNNEL", vpn_props, source_file=filename)

    if management_protocols:
        port_map = {"ssh": 22, "https": 443, "http": 80, "telnet": 23, "snmp": 161}
        mgmt_ports = sorted({port_map[proto] for proto in management_protocols if proto in port_map})
        mgmt_protocols = sorted(management_protocols)
        mgmt_props = {
            "ports": mgmt_ports,
            "protocols": ["tcp"] if any(proto in {"ssh", "https", "http", "telnet"} for proto in mgmt_protocols) else ["udp"],
            "legacy": bool(legacy_mgmt),
            "logging": logging,
            "source_format": "CISCO",
        }
        if wan_nodes:
            for wan_key in sorted(wan_nodes):
                builder.add_link(wan_key, device_key, "MGMT_ACCESS", mgmt_props, source_file=filename)
        mgmt_zone_keys = sorted(
            key for key, node in builder.nodes.items() if node["node_type"] == "MGMT_ZONE"
        )
        for zone_key in mgmt_zone_keys:
            builder.add_link(zone_key, device_key, "MGMT_ACCESS", mgmt_props, source_file=filename)


def _parse_fortigate_blocks(lines: list[str]) -> list[dict[str, Any]]:
    blocks: list[dict[str, Any]] = []
    stack: list[str] = []
    current: dict[str, Any] | None = None
    for raw in lines:
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("config "):
            path = line[7:].strip()
            stack.append(path)
            current = {"path": " / ".join(stack), "name": "", "settings": {}}
            blocks.append(current)
            continue
        if line.startswith("edit "):
            name = line[5:].strip().strip('"')
            current = {"path": " / ".join(stack), "name": name, "settings": {}}
            blocks.append(current)
            continue
        if line == "next":
            current = None
            continue
        if line == "end":
            if stack:
                stack.pop()
            current = None
            continue
        if line.startswith("set ") and current is not None:
            rest = line[4:].strip()
            parts = rest.split(None, 1)
            key = parts[0]
            value = parts[1] if len(parts) > 1 else ""
            current["settings"].setdefault(key, []).append(value)
    return blocks


def _fg_tokens(settings: dict[str, list[str]], key: str) -> list[str]:
    tokens: list[str] = []
    for raw in settings.get(key, []):
        try:
            tokens.extend(shlex.split(raw))
        except ValueError:
            tokens.extend(raw.split())
    return [token.strip('"') for token in tokens if token.strip('"')]


def _fg_first(settings: dict[str, list[str]], key: str, default: str = "") -> str:
    tokens = _fg_tokens(settings, key)
    return tokens[0] if tokens else default


def _fg_bool(settings: dict[str, list[str]], key: str, default: bool = False) -> bool:
    tokens = _fg_tokens(settings, key)
    if not tokens:
        return default
    return any(token.lower() in {"enable", "enabled", "all", "on", "true", "yes", "1", "utm"} for token in tokens)


def _fg_ports_from_service(name: str, service_map: dict[str, dict[str, Any]]) -> tuple[list[int], list[list[int]], bool, list[str]]:
    key = name.strip().upper()
    if key in service_map:
        svc = service_map[key]
        return list(svc.get("ports", [])), list(svc.get("port_ranges", [])), bool(svc.get("any_port")), list(svc.get("protocols", []))
    if key in SERVICE_PORTS:
        ports, ranges, protocols = SERVICE_PORTS[key]
        return list(ports), list(ranges), key == "ALL", list(protocols)
    ports, ranges, any_port, protocols = _parse_ports(name)
    return ports, ranges, any_port, protocols


def _parse_fortigate_config(filename: str, text: str, builder: _GraphBuilder) -> None:
    lines, secret_kinds, secret_count = _sanitize_config_lines(text)
    builder.secret_fields += secret_count
    builder.formats["FORTINET"] = builder.formats.get("FORTINET", 0) + 1
    blocks = _parse_fortigate_blocks(lines)
    hostname = ""
    interfaces: dict[str, dict[str, Any]] = {}
    zones: dict[str, dict[str, Any]] = {}
    addresses: dict[str, dict[str, Any]] = {}
    address_groups: dict[str, list[str]] = {}
    services: dict[str, dict[str, Any]] = {}
    service_groups: dict[str, list[str]] = {}
    policies: list[dict[str, Any]] = []
    phase1: list[dict[str, Any]] = []
    phase2: list[dict[str, Any]] = []
    vips: dict[str, dict[str, Any]] = {}
    vip_groups: dict[str, list[str]] = {}
    admins: list[dict[str, Any]] = []
    global_logging = False
    global_netflow = False

    for block in blocks:
        path = block["path"]
        name = block["name"]
        settings = block["settings"]
        if path == "system global":
            hostname = _fg_first(settings, "hostname", hostname)
        elif path == "system interface" and name:
            ip_tokens = _fg_tokens(settings, "ip")
            cidr = _cidr_from_ip_mask(ip_tokens[0], ip_tokens[1]) if len(ip_tokens) >= 2 else None
            vlan_raw = _fg_first(settings, "vlanid", "")
            vlan_id = int(vlan_raw) if vlan_raw.isdigit() else None
            interfaces[name] = {
                "name": name,
                "alias": _fg_first(settings, "alias", ""),
                "description": _fg_first(settings, "description", ""),
                "role": _fg_first(settings, "role", "").lower(),
                "type": _fg_first(settings, "type", "").lower(),
                "ip": ip_tokens[0] if ip_tokens else "",
                "cidr": cidr or "",
                "vlan_id": vlan_id,
                "allowaccess": [token.lower() for token in _fg_tokens(settings, "allowaccess")],
                "status": _fg_first(settings, "status", "up").lower(),
                "interface": _fg_first(settings, "interface", ""),
                "dhcp": "dhcp" in _fg_tokens(settings, "mode") or "dhcp" in _fg_tokens(settings, "addressing-mode"),
            }
        elif path == "system zone" and name:
            zones[name] = {"name": name, "members": _fg_tokens(settings, "interface")}
        elif path == "firewall address" and name:
            subnet_tokens = _fg_tokens(settings, "subnet")
            cidr = _cidr_from_ip_mask(subnet_tokens[0], subnet_tokens[1]) if len(subnet_tokens) >= 2 else None
            addresses[name] = {
                "name": name,
                "cidr": cidr,
                "fqdn": _fg_first(settings, "fqdn", ""),
                "type": _fg_first(settings, "type", "").lower(),
                "start_ip": _fg_first(settings, "start-ip", ""),
                "end_ip": _fg_first(settings, "end-ip", ""),
            }
        elif path == "firewall addrgrp" and name:
            address_groups[name] = _fg_tokens(settings, "member")
        elif path == "firewall service custom" and name:
            ports: set[int] = set()
            ranges: list[list[int]] = []
            protocols: set[str] = set()
            any_port = False
            for key in ("tcp-portrange", "udp-portrange", "portrange"):
                for raw in settings.get(key, []):
                    p, r, a, pr = _parse_ports(raw)
                    ports.update(p)
                    ranges.extend(r)
                    any_port = any_port or a
                    protocols.update(pr)
                    if key.startswith("tcp"):
                        protocols.add("tcp")
                    elif key.startswith("udp"):
                        protocols.add("udp")
            protocol = _fg_first(settings, "protocol", "").lower()
            if protocol in {"tcp", "udp", "icmp", "ip"}:
                protocols.add(protocol)
            services[name.upper()] = {
                "name": name,
                "ports": sorted(ports),
                "port_ranges": _dedupe_ranges(ranges),
                "any_port": any_port,
                "protocols": sorted(protocols),
            }
        elif path == "firewall service group" and name:
            service_groups[name.upper()] = [token.upper() for token in _fg_tokens(settings, "member")]
        elif path == "firewall vip" and name:
            vips[name] = {
                "name": name,
                "extip": _fg_first(settings, "extip", ""),
                "mappedip": _fg_first(settings, "mappedip", ""),
                "portforward": _fg_bool(settings, "portforward"),
            }
        elif path == "firewall vipgrp" and name:
            vip_groups[name] = _fg_tokens(settings, "member")
        elif path == "firewall policy" and name:
            policies.append({"id": name, "settings": settings})
        elif path == "vpn ipsec phase1-interface" and name:
            phase1.append({"name": name, "settings": settings})
        elif path == "vpn ipsec phase2-interface" and name:
            phase2.append({"name": name, "settings": settings})
        elif path == "system admin" and name:
            admins.append({"name": name, "settings": settings})
        elif path.startswith("log "):
            global_logging = True
        elif path in {"system netflow", "system ntp"}:
            if path == "system netflow":
                global_netflow = True

    if not hostname:
        hostname = filename.rsplit("/", 1)[-1].rsplit(".", 1)[0] or "fortigate"
    device_key = f"device:{_slug(hostname)}"
    management_protocols: set[str] = set()
    legacy_mgmt: set[str] = set()
    interface_zone_map: dict[str, str] = {}
    zone_nodes: dict[str, str] = {}
    wan_nodes: set[str] = set()
    vlan_nodes: dict[int, str] = {}

    def ensure_zone(
        zone_name: str,
        *,
        role: str = "",
        description: str = "",
        alias: str = "",
        vlan_id: int | None = None,
        default: str = "USER_LAN",
    ) -> str:
        inferred_type, inferred_zone = _infer_zone(zone_name, role=role, description=f"{alias} {description}".strip(), default=default)
        if role == "wan" or inferred_type == "WAN_INTERNET":
            key = f"zone:{_slug(zone_name or 'wan')}"
            builder.add_node(
                key,
                vendor="FORTINET",
                node_type="WAN_INTERNET",
                zone_tier="WAN",
                name=alias or zone_name or "WAN",
                is_entry=True,
                is_crown_jewel=False,
                properties={"zone": zone_name, "role": role, "source_format": "FORTIGATE"},
                source_file=filename,
                source_format="FORTIGATE",
            )
            wan_nodes.add(key)
            return key
        if vlan_id is not None:
            key = f"vlan:{vlan_id}"
            builder.add_node(
                key,
                vendor="FORTINET",
                node_type=inferred_type if inferred_type in {"SERVER_ZONE", "DMZ_ZONE", "MGMT_ZONE", "USER_ZONE"} else "VLAN_SEGMENT",
                zone_tier=inferred_zone,
                name=alias or zone_name or f"VLAN {vlan_id}",
                vlan_id=vlan_id,
                is_entry=inferred_zone == "USER_LAN",
                is_crown_jewel=inferred_type == "SERVER_ZONE",
                properties={"zone": zone_name, "vlan_id": vlan_id, "role": role, "source_format": "FORTIGATE"},
                source_file=filename,
                source_format="FORTIGATE",
            )
            vlan_nodes[vlan_id] = key
            return key
        key = f"zone:{_slug(zone_name)}"
        builder.add_node(
            key,
            vendor="FORTINET",
            node_type=inferred_type,
            zone_tier=inferred_zone,
            name=alias or zone_name,
            is_entry=inferred_type == "USER_ZONE" or inferred_zone == "USER_LAN",
            is_crown_jewel=inferred_type == "SERVER_ZONE",
            properties={"zone": zone_name, "role": role, "source_format": "FORTIGATE"},
            source_file=filename,
            source_format="FORTIGATE",
        )
        return key

    for zone_name, zone in sorted(zones.items()):
        zone_key = ensure_zone(zone_name)
        zone_nodes[zone_name] = zone_key
        for member in zone.get("members", []):
            interface_zone_map[member] = zone_key
        if zone_key in wan_nodes:
            builder.add_link(zone_key, device_key, "EXPOSES_WAN", {"zone": zone_name, "source_format": "FORTIGATE"}, source_file=filename)
        else:
            builder.add_link(zone_key, device_key, "ROUTES_TO", {"zone": zone_name, "source_format": "FORTIGATE"}, source_file=filename)
            builder.add_link(device_key, zone_key, "ROUTES_TO", {"zone": zone_name, "source_format": "FORTIGATE"}, source_file=filename)

    for iface_name, iface in sorted(interfaces.items()):
        if iface.get("status") == "down":
            continue
        if iface_name in interface_zone_map:
            zone_key = interface_zone_map[iface_name]
        else:
            zone_key = ensure_zone(
                iface_name,
                role=iface.get("role", ""),
                description=iface.get("description", ""),
                alias=iface.get("alias", ""),
                vlan_id=iface.get("vlan_id"),
            )
            interface_zone_map[iface_name] = zone_key
            if zone_key in wan_nodes:
                builder.add_link(zone_key, device_key, "EXPOSES_WAN", {"interface": iface_name, "source_format": "FORTIGATE"}, source_file=filename)
            else:
                builder.add_link(zone_key, device_key, "ROUTES_TO", {"interface": iface_name, "source_format": "FORTIGATE"}, source_file=filename)
                builder.add_link(device_key, zone_key, "ROUTES_TO", {"interface": iface_name, "source_format": "FORTIGATE"}, source_file=filename)
            if iface.get("vlan_id") is not None:
                builder.add_link(device_key, zone_key, "INTER_VLAN", {"vlan_id": iface["vlan_id"], "interface": iface_name, "source_format": "FORTIGATE"}, source_file=filename)
        allowaccess = iface.get("allowaccess", [])
        for token in allowaccess:
            if token in {"ssh", "https", "http", "telnet", "snmp"}:
                management_protocols.add(token)
            if token in {"telnet", "http", "snmp"}:
                legacy_mgmt.add(token.upper())
        if iface.get("cidr"):
            cidr = iface["cidr"]
            subnet_key = f"subnet:{cidr}"
            inferred_type, inferred_zone = _infer_zone(iface_name, role=iface.get("role", ""), description=f"{iface.get('alias','')} {iface.get('description','')}".strip())
            if inferred_type == "WAN_INTERNET":
                inferred_zone = "WAN"
            builder.add_node(
                subnet_key,
                vendor="FORTINET",
                node_type="SUBNET",
                zone_tier=inferred_zone,
                name=cidr,
                cidr=cidr,
                properties={"cidr": cidr, "interface": iface_name, "source_format": "FORTIGATE"},
                source_file=filename,
                source_format="FORTIGATE",
            )
            builder.add_link(device_key, subnet_key, "ROUTES_TO", {"interface": iface_name, "cidr": cidr, "source_format": "FORTIGATE"}, source_file=filename)
            builder.add_link(subnet_key, device_key, "ROUTES_TO", {"interface": iface_name, "cidr": cidr, "source_format": "FORTIGATE"}, source_file=filename)

    device_props: dict[str, Any] = {
        "hostname": hostname,
        "management_ip": next((iface["ip"] for iface in interfaces.values() if iface.get("ip") and iface.get("role") != "wan"), ""),
        "ip_addresses": sorted({iface["ip"] for iface in interfaces.values() if iface.get("ip")}),
        "interfaces": [
            {
                "name": iface["name"],
                "alias": iface["alias"],
                "description": iface["description"],
                "role": iface["role"],
                "type": iface["type"],
                "ip": iface["ip"],
                "cidr": iface["cidr"],
                "vlan_id": iface["vlan_id"],
                "allowaccess": iface["allowaccess"],
                "status": iface["status"],
            }
            for iface in sorted(interfaces.values(), key=lambda item: item["name"])
        ],
        "legacy_mgmt": sorted(legacy_mgmt),
        "management_protocols": sorted(management_protocols),
        "logging": global_logging,
        "netflow": global_netflow,
        "_has_inline_secret": secret_count > 0,
        "_secret_fields": secret_kinds,
    }
    builder.add_node(
        device_key,
        vendor="FORTINET",
        node_type="FIREWALL",
        zone_tier="DMZ",
        name=hostname,
        properties=device_props,
        source_file=filename,
        source_format="FORTIGATE",
    )
    builder.records += 1

    def resolve_addresses(names: list[str], *, destination: bool) -> tuple[list[str], bool]:
        keys: list[str] = []
        any_flag = False
        for raw_name in names:
            name = raw_name.strip()
            if not name:
                continue
            if name.lower() in {"all", "any", "*"}:
                any_flag = True
                continue
            if name in address_groups:
                sub_keys, sub_any = resolve_addresses(address_groups[name], destination=destination)
                keys.extend(sub_keys)
                any_flag = any_flag or sub_any
                continue
            if name in addresses:
                addr = addresses[name]
                cidr = addr.get("cidr")
                if cidr:
                    if cidr == "0.0.0.0/0":
                        any_flag = True
                        continue
                    subnet_key = f"subnet:{cidr}"
                    inferred_type, inferred_zone = _infer_zone(name, default="SERVER_LAN" if destination else "USER_LAN")
                    if inferred_type == "WAN_INTERNET":
                        inferred_zone = "WAN"
                    builder.add_node(
                        subnet_key,
                        vendor="FORTINET",
                        node_type="SUBNET",
                        zone_tier=inferred_zone,
                        name=name,
                        cidr=cidr,
                        is_entry=(not destination and inferred_zone == "USER_LAN"),
                        is_crown_jewel=(destination and inferred_zone == "SERVER_LAN"),
                        properties={"cidr": cidr, "address_name": name, "source_format": "FORTIGATE"},
                        source_file=filename,
                        source_format="FORTIGATE",
                    )
                    keys.append(subnet_key)
                    continue
            if name in vips or name in vip_groups:
                continue
            inferred_type, _ = _infer_zone(name, default="SERVER_LAN" if destination else "USER_LAN")
            if inferred_type == "WAN_INTERNET":
                any_flag = True
                continue
            keys.append(ensure_zone(name, default="SERVER_LAN" if destination else "USER_LAN"))
        return sorted(set(keys)), any_flag

    all_zone_keys = sorted(
        {
            key
            for key, node in builder.nodes.items()
            if node["node_type"] in {"USER_ZONE", "SERVER_ZONE", "DMZ_ZONE", "MGMT_ZONE", "VLAN_SEGMENT"}
        }
    )
    for policy in policies:
        settings = policy["settings"]
        if _fg_first(settings, "status", "enable").lower() == "disable":
            continue
        action_raw = _fg_first(settings, "action", "deny").lower()
        action = "permit" if action_raw in {"accept", "allow", "permit"} else "deny"
        srcintf = _fg_tokens(settings, "srcintf")
        dstintf = _fg_tokens(settings, "dstintf")
        srcaddr = _fg_tokens(settings, "srcaddr")
        dstaddr = _fg_tokens(settings, "dstaddr")
        service_names = _fg_tokens(settings, "service")
        logging = _fg_bool(settings, "logtraffic") or _fg_bool(settings, "logtraffic-start")
        if logging:
            global_logging = True
        src_keys: list[str] = []
        srcintf_any = False
        for token in srcintf:
            if token.lower() in {"any", "all", "*"}:
                srcintf_any = True
            elif token in interface_zone_map:
                src_keys.append(interface_zone_map[token])
            else:
                src_keys.append(ensure_zone(token, default="USER_LAN"))
        addr_src_keys, addr_src_any = resolve_addresses(srcaddr, destination=False)
        src_any = srcintf_any or addr_src_any
        src_keys = sorted(set(src_keys) | set(addr_src_keys))
        dst_keys: list[str] = []
        dstintf_any = False
        for token in dstintf:
            if token.lower() in {"any", "all", "*"}:
                dstintf_any = True
            elif token in interface_zone_map:
                dst_keys.append(interface_zone_map[token])
            else:
                dst_keys.append(ensure_zone(token, default="SERVER_LAN"))
        addr_dst_keys, addr_dst_any = resolve_addresses(dstaddr, destination=True)
        dst_any = dstintf_any or addr_dst_any
        dst_keys = sorted(set(dst_keys) | set(addr_dst_keys))
        if dstintf_any or not dst_keys:
            dst_keys = all_zone_keys or []
            if not dst_keys:
                subnet_key = "subnet:0.0.0.0/0"
                builder.add_node(
                    subnet_key,
                    vendor="FORTINET",
                    node_type="SUBNET",
                    zone_tier="WAN",
                    name="ANY",
                    cidr="0.0.0.0/0",
                    properties={"cidr": "0.0.0.0/0", "source_format": "FORTIGATE"},
                    source_file=filename,
                    source_format="FORTIGATE",
                )
                dst_keys = [subnet_key]
        if srcintf_any or not src_keys:
            if not wan_nodes:
                wan_key = "wan:internet"
                builder.add_node(
                    wan_key,
                    vendor="FORTINET",
                    node_type="WAN_INTERNET",
                    zone_tier="WAN",
                    name="WAN",
                    is_entry=True,
                    is_crown_jewel=False,
                    properties={"zone": "WAN", "source_format": "FORTIGATE"},
                    source_file=filename,
                    source_format="FORTIGATE",
                )
                wan_nodes.add(wan_key)
                builder.add_link(wan_key, device_key, "EXPOSES_WAN", {"source_format": "FORTIGATE"}, source_file=filename)
            src_keys = sorted(wan_nodes)
        ports: set[int] = set()
        ranges: list[list[int]] = []
        protocols: set[str] = set()
        any_port = False
        for service_name in service_names:
            if service_name.upper() in service_groups:
                for member in service_groups[service_name.upper()]:
                    p, r, a, pr = _fg_ports_from_service(member, services)
                    ports.update(p)
                    ranges.extend(r)
                    any_port = any_port or a
                    protocols.update(pr)
                continue
            p, r, a, pr = _fg_ports_from_service(service_name, services)
            ports.update(p)
            ranges.extend(r)
            any_port = any_port or a
            protocols.update(pr)
        if not service_names:
            any_port = True
        if ports or ranges:
            any_port = False
        for source_key in src_keys:
            if source_key in wan_nodes:
                builder.add_link(source_key, device_key, "EXPOSES_WAN", {"source_format": "FORTIGATE"}, source_file=filename)
            elif source_key != device_key:
                builder.add_link(source_key, device_key, "ROUTES_TO", {"source_format": "FORTIGATE"}, source_file=filename)
        if action != "permit":
            continue
        rule_id = f"policy:{policy['id']}"
        rule_name = _fg_first(settings, "name", policy["id"])
        for dest_key in dst_keys:
            if dest_key == device_key:
                continue
            props = {
                "rule_id": rule_id,
                "rule_name": rule_name,
                "action": "permit",
                "protocols": sorted(protocols),
                "ports": sorted(ports),
                "port_ranges": _dedupe_ranges(ranges),
                "any_port": bool(any_port),
                "source": " ".join(srcaddr) or " ".join(srcintf) or "any",
                "destination": " ".join(dstaddr) or " ".join(dstintf) or "any",
                "source_zone": src_keys[0] if len(src_keys) == 1 else "any",
                "destination_zone": dest_key,
                "any_source": src_any,
                "any_destination": dst_any,
                "logging": logging,
                "source_format": "FORTIGATE",
            }
            builder.add_link(device_key, dest_key, "PERMITS_TRAFFIC", props, source_file=filename)
            if src_keys and any(builder.nodes.get(key, {}).get("node_type") == "MGMT_ZONE" for key in src_keys):
                builder.add_link(
                    src_keys[0],
                    device_key,
                    "MGMT_ACCESS",
                    {
                        "rule_id": rule_id,
                        "ports": sorted(ports),
                        "port_ranges": _dedupe_ranges(ranges),
                        "protocols": sorted(protocols),
                        "any_port": bool(any_port),
                        "logging": logging,
                        "legacy": any(port in {21, 23, 69, 80, 161, 162, 514} for port in ports),
                        "source_format": "FORTIGATE",
                    },
                    source_file=filename,
                )

    if policies:
        builder.nodes[device_key]["properties"]["rules"] = [
            {
                "rule_id": f"policy:{policy['id']}",
                "rule_name": _fg_first(policy["settings"], "name", policy["id"]),
                "action": _fg_first(policy["settings"], "action", "deny"),
                "srcintf": _fg_tokens(policy["settings"], "srcintf"),
                "dstintf": _fg_tokens(policy["settings"], "dstintf"),
                "srcaddr": _fg_tokens(policy["settings"], "srcaddr"),
                "dstaddr": _fg_tokens(policy["settings"], "dstaddr"),
                "service": _fg_tokens(policy["settings"], "service"),
                "logging": _fg_bool(policy["settings"], "logtraffic"),
            }
            for policy in policies
        ]
        builder.nodes[device_key]["properties"]["rule_count"] = len(policies)

    if phase1:
        internal_zone_keys = sorted(
            key
            for key, node in builder.nodes.items()
            if node["node_type"] in {"USER_ZONE", "SERVER_ZONE", "DMZ_ZONE", "MGMT_ZONE", "VLAN_SEGMENT"}
        )
        for tunnel in phase1:
            settings = tunnel["settings"]
            name = tunnel["name"]
            ike_version = _fg_first(settings, "ike-version", "1")
            proposal = " ".join(_fg_tokens(settings, "proposal"))
            dhgrp = " ".join(_fg_tokens(settings, "dhgrp"))
            crypto_suite = ",".join(part for part in (proposal, f"dhgrp={dhgrp}" if dhgrp else "") if part) or "default"
            weak_tokens = ("des", "3des", "md5", "sha1", "dhgrp=1", "dhgrp=2", "dhgrp=5")
            weak_vpn = ike_version != "2" or any(token in crypto_suite.lower() for token in weak_tokens)
            mfa = _fg_bool(settings, "two-factor") or _fg_bool(settings, "mfa") or _fg_bool(settings, "otp")
            remote_gw = _fg_first(settings, "remote-gw", "")
            remote_key = f"vpn:{_slug(name)}"
            builder.add_node(
                remote_key,
                vendor="FORTINET",
                node_type="VPN_GATEWAY",
                zone_tier="BRANCH_WAN",
                name=name,
                properties={"tunnel": name, "peer": remote_gw, "interface": _fg_first(settings, "interface", ""), "source_format": "FORTIGATE"},
                source_file=filename,
                source_format="FORTIGATE",
            )
            vpn_props = {
                "rule_id": f"vpn:{name}",
                "peer": remote_gw,
                "ike_version": ike_version,
                "crypto_suite": crypto_suite,
                "weak_vpn": weak_vpn,
                "mfa": mfa,
                "logging": global_logging,
                "source_format": "FORTIGATE",
            }
            builder.add_link(device_key, remote_key, "VPN_TUNNEL", vpn_props, source_file=filename)
            for zone_key in internal_zone_keys:
                if zone_key != remote_key:
                    builder.add_link(remote_key, zone_key, "VPN_TUNNEL", vpn_props, source_file=filename)

    if management_protocols:
        port_map = {"ssh": 22, "https": 443, "http": 80, "telnet": 23, "snmp": 161}
        mgmt_ports = sorted({port_map[proto] for proto in management_protocols if proto in port_map})
        mgmt_props = {
            "ports": mgmt_ports,
            "protocols": ["tcp"] if any(proto in {"ssh", "https", "http", "telnet"} for proto in management_protocols) else ["udp"],
            "legacy": bool(legacy_mgmt),
            "logging": global_logging,
            "source_format": "FORTIGATE",
        }
        for wan_key in sorted(wan_nodes):
            builder.add_link(wan_key, device_key, "MGMT_ACCESS", mgmt_props, source_file=filename)
        mgmt_zone_keys = sorted(key for key, node in builder.nodes.items() if node["node_type"] == "MGMT_ZONE")
        for zone_key in mgmt_zone_keys:
            builder.add_link(zone_key, device_key, "MGMT_ACCESS", mgmt_props, source_file=filename)
    builder.nodes[device_key]["properties"]["logging"] = global_logging
    builder.nodes[device_key]["properties"]["netflow"] = global_netflow


def _validate_vendor(raw: Any, default: str = "GENERIC") -> str:
    if raw is None or _as_str(raw) == "":
        return default
    text = _as_str(raw).upper().replace(" ", "").replace("-", "").replace("_", "")
    known = {
        "CISCO", "CISCOIOS", "CISCONXOS", "CISCOASA",
        "FORTINET", "FORTIGATE",
        "PALOALTO", "PALOALTONETWORKS", "PANOS",
        "JUNIPER", "JUNOS",
        "GENERIC",
    }
    if text not in known:
        raise NetworkIngestError(f"Unsupported network vendor: {raw}")
    return _normalize_vendor(raw, default)


def _validate_node_type(raw: Any, default: str | None = None) -> str:
    if raw is None or _as_str(raw) == "":
        if default is None:
            raise NetworkIngestError("Network node type is required")
        return default
    text = _as_str(raw).upper().replace("-", "_").replace(" ", "_")
    known = {
        "INTERNET", "WAN", "WAN_INTERNET", "FIREWALL", "ROUTER", "CORE_SWITCH", "SWITCH",
        "DISTRIBUTION_SWITCH", "ACCESS_SWITCH", "VPN_GATEWAY", "VPN", "VLAN_SEGMENT", "VLAN",
        "SUBNET", "MGMT_ZONE", "MANAGEMENT_ZONE", "SERVER_ZONE", "USER_ZONE", "DMZ_ZONE", "DMZ",
    }
    if text not in known:
        raise NetworkIngestError(f"Unsupported network node type: {raw}")
    return _normalize_node_type(raw, default or "ROUTER")


def _validate_zone_tier(raw: Any, default: str | None = None) -> str:
    if raw is None or _as_str(raw) == "":
        if default is None:
            raise NetworkIngestError("Network zone tier is required")
        return default
    text = _as_str(raw).upper().replace("-", "_").replace(" ", "_")
    known = {
        "WAN", "INTERNET", "DMZ", "USER", "USER_LAN", "LAN", "INTERNAL",
        "SERVER", "SERVER_LAN", "DATA", "MGMT", "OOB", "MGMT_OOB", "BRANCH", "BRANCH_WAN",
    }
    if text not in known:
        raise NetworkIngestError(f"Unsupported network zone tier: {raw}")
    return _normalize_zone_tier(raw, default or "USER_LAN")


def _normalize_vpn_props(props: dict[str, Any]) -> dict[str, Any]:
    out = dict(props)
    ike_version = _as_str(out.get("ike_version") or out.get("ikev") or out.get("version"), "1")
    if ike_version.lower() in {"ikev2", "v2", "2"}:
        ike_version = "2"
    elif ike_version.lower() in {"ikev1", "v1", "1"}:
        ike_version = "1"
    crypto_suite = _as_str(out.get("crypto_suite") or out.get("proposal") or out.get("encryption"), "default")
    mfa = _as_bool(out.get("mfa") or out.get("two_factor") or out.get("otp"))
    weak_tokens = ("des", "3des", "md5", "sha1", "dhgrp=1", "dhgrp=2", "dhgrp=5", "group=1", "group=2", "group=5")
    weak = _as_bool(out.get("weak_vpn")) or ike_version != "2" or any(token in crypto_suite.lower() for token in weak_tokens)
    out.update({"ike_version": ike_version, "crypto_suite": crypto_suite, "mfa": mfa, "weak_vpn": weak})
    return out


def _collect_secret_keys(value: Any, path: str = "") -> list[str]:
    found: list[str] = []
    if isinstance(value, dict):
        for key, item in value.items():
            key_text = str(key)
            if key_text in {"_has_inline_secret", "_secret_fields", "secret_fields", "cleartext_secrets"}:
                continue
            child = f"{path}.{key_text}" if path else key_text
            if SECRET_KEY_RE.search(key_text) and not isinstance(item, (dict, list)):
                found.append(child)
            else:
                found.extend(_collect_secret_keys(item, child))
    elif isinstance(value, list):
        for item in value:
            found.extend(_collect_secret_keys(item, f"{path}[]"))
    return found


def _structured_node_props(raw: dict[str, Any], secret_fields: list[str]) -> dict[str, Any]:
    props: dict[str, Any] = {}
    for key in ("properties", "metadata", "attributes", "attrs"):
        value = raw.get(key)
        if isinstance(value, dict):
            props = _merge_properties(props, value)
    for key in (
        "hostname", "management_ip", "mgmt_ip", "ip", "ip_address", "ip_addresses",
        "fqdn", "fqdns", "selectors", "interfaces", "rules", "logging", "netflow",
        "legacy_mgmt", "management_protocols", "vpn_crypto", "any_any", "flat_inter_vlan",
        "weak_vpn", "mfa", "ike_version", "crypto_suite", "ports", "protocols", "action",
        "rule_id", "rule_name", "source_zone", "destination_zone", "any_source",
        "any_destination", "any_port", "flat", "legacy", "description", "role", "alias",
    ):
        if key in raw and key not in props:
            props[key] = raw[key]
    if secret_fields:
        props["_secret_fields"] = sorted(set(props.get("_secret_fields", [])) | set(secret_fields))
        props["_has_inline_secret"] = True
    return props


def _parse_structured_network(filename: str, text: str, fmt: str, builder: _GraphBuilder) -> None:
    builder.formats[fmt] = builder.formats.get(fmt, 0) + 1
    if not text.strip():
        raise NetworkIngestError(f"{filename}: file is empty")
    try:
        if fmt == "YAML":
            raw_data = yaml.safe_load(text)
        else:
            raw_data = json.loads(text)
    except Exception as exc:
        raise NetworkIngestError(f"{filename}: invalid {fmt}") from exc
    secret_fields: list[str] = []
    data = _sanitize_value(raw_data, secret_fields=secret_fields)
    builder.secret_fields += len(secret_fields)
    if isinstance(data, list):
        data = {"nodes": data}
    if not isinstance(data, dict):
        raise NetworkIngestError(f"{filename}: network document must be an object or list")
    if isinstance(data.get("network"), dict):
        data = data["network"]
    nodes_raw = data.get("nodes") or data.get("devices") or data.get("assets") or data.get("vertices") or []
    links_raw = data.get("links") or data.get("edges") or data.get("connections") or []
    rules_raw = data.get("rules") or data.get("policies") or data.get("firewall_rules") or []
    if not isinstance(nodes_raw, list) or not isinstance(links_raw, list) or not isinstance(rules_raw, list):
        raise NetworkIngestError(f"{filename}: nodes, links and rules must be lists")
    if not nodes_raw and not links_raw and not rules_raw:
        raise NetworkIngestError(f"{filename}: no network nodes, links or rules found")
    for raw in nodes_raw:
        if not isinstance(raw, dict):
            raise NetworkIngestError(f"{filename}: each network node must be an object")
        key_raw = raw.get("node_key") or raw.get("key") or raw.get("id") or raw.get("name") or raw.get("hostname")
        if not key_raw:
            raise NetworkIngestError(f"{filename}: network node is missing key/name")
        key = _as_str(key_raw)
        name = _as_str(raw.get("name") or raw.get("hostname") or raw.get("label") or raw.get("display_name") or key)
        vendor_raw = raw.get("vendor") or raw.get("manufacturer") or raw.get("platform")
        vendor = _validate_vendor(vendor_raw, "GENERIC")
        zone_raw = raw.get("zone_tier") or raw.get("zone") or raw.get("tier") or raw.get("segment")
        type_raw = raw.get("node_type") or raw.get("type") or raw.get("role") or raw.get("kind")
        if type_raw is not None and _as_str(type_raw):
            node_type = _validate_node_type(type_raw)
        else:
            inferred_type, _ = _infer_zone(name, description=_as_str(zone_raw), default="USER_LAN")
            node_type = inferred_type
        if zone_raw is not None and _as_str(zone_raw):
            zone_tier = _validate_zone_tier(zone_raw)
        else:
            _, inferred_zone = _infer_zone(name, default="USER_LAN")
            zone_tier = inferred_zone
        cidr_raw = raw.get("cidr") or raw.get("subnet") or raw.get("network")
        cidr = None
        if cidr_raw is not None and _as_str(cidr_raw):
            cidr = _normalize_cidr(cidr_raw)
            if not cidr:
                raise NetworkIngestError(f"{filename}: invalid CIDR for node {key}")
        vlan_raw = raw.get("vlan_id", raw.get("vlan"))
        vlan_id = None
        if vlan_raw is not None and _as_str(vlan_raw) != "":
            try:
                vlan_id = int(vlan_raw)
            except (TypeError, ValueError) as exc:
                raise NetworkIngestError(f"{filename}: invalid VLAN id for node {key}") from exc
            if not (0 <= vlan_id <= 4094):
                raise NetworkIngestError(f"{filename}: VLAN id out of range for node {key}")
        is_entry_raw = raw.get("is_entry", raw.get("entry"))
        is_crown_raw = raw.get("is_crown_jewel", raw.get("crown_jewel", raw.get("crown")))
        local_secret_fields = _collect_secret_keys(raw)
        props = _structured_node_props(raw, local_secret_fields)
        builder.add_node(
            key,
            vendor=vendor,
            node_type=node_type,
            zone_tier=zone_tier,
            name=name,
            cidr=cidr,
            vlan_id=vlan_id,
            is_entry=_as_bool(is_entry_raw) if is_entry_raw is not None else None,
            is_crown_jewel=_as_bool(is_crown_raw) if is_crown_raw is not None else None,
            properties=props,
            source_file=filename,
            source_format=fmt,
        )
        builder.records += 1
    for raw in links_raw:
        if not isinstance(raw, dict):
            raise NetworkIngestError(f"{filename}: each network link must be an object")
        source = _as_str(raw.get("source_key") or raw.get("source") or raw.get("from") or raw.get("src"))
        target = _as_str(raw.get("target_key") or raw.get("target") or raw.get("to") or raw.get("dst"))
        edge_raw = raw.get("edge_type") or raw.get("type") or raw.get("kind")
        if not source or not target:
            raise NetworkIngestError(f"{filename}: network link is missing source/target")
        edge_type = _normalize_edge_type(edge_raw)
        if not edge_type:
            raise NetworkIngestError(f"{filename}: unsupported network edge type: {edge_raw}")
        props: dict[str, Any] = {}
        for key in ("properties", "metadata", "attributes", "attrs"):
            value = raw.get(key)
            if isinstance(value, dict):
                props = _merge_properties(props, value)
        for key in (
            "ports", "port", "port_ranges", "protocols", "protocol", "action", "logging", "log",
            "rule_id", "rule_name", "source", "destination", "source_zone", "destination_zone",
            "any_source", "any_destination", "any_port", "flat", "legacy", "crypto_suite",
            "ike_version", "mfa", "weak_vpn", "peer", "tunnel", "interface", "direction",
        ):
            if key in raw and key not in props:
                props[key] = raw[key]
        if edge_type == "PERMITS_TRAFFIC":
            nested_rules = props.get("rules")
            if isinstance(nested_rules, list) and nested_rules:
                for nested in nested_rules:
                    if isinstance(nested, dict):
                        merged = {**props, **nested}
                        merged.pop("rules", None)
                        builder.add_link(source, target, edge_type, merged, source_file=filename)
                continue
            props = _normalize_rule_props(props)
        elif edge_type == "VPN_TUNNEL":
            props = _normalize_vpn_props(props)
        elif edge_type == "INTER_VLAN":
            props["flat"] = _as_bool(props.get("flat"))
        elif edge_type == "MGMT_ACCESS":
            ports, ranges, any_port, protocols = _parse_ports(props.get("ports", props.get("port")))
            props.update({"ports": ports, "port_ranges": ranges, "any_port": any_port, "protocols": protocols})
            props["legacy"] = _as_bool(props.get("legacy")) or any(port in {21, 23, 69, 80, 161, 162, 514} for port in ports)
        builder.add_link(source, target, edge_type, props, source_file=filename)
        builder.records += 1
    for raw in rules_raw:
        if not isinstance(raw, dict):
            raise NetworkIngestError(f"{filename}: each network rule must be an object")
        source_raw = _as_str(raw.get("source_key") or raw.get("source") or raw.get("from") or raw.get("src"))
        target_raw = _as_str(raw.get("target_key") or raw.get("target") or raw.get("to") or raw.get("dst"))
        if not source_raw or not target_raw:
            raise NetworkIngestError(f"{filename}: network rule is missing source/target")
        def resolve_rule_node(value: str, *, destination: bool) -> str:
            if value in builder.nodes:
                return value
            candidate = f"zone:{_slug(value)}"
            if candidate in builder.nodes:
                return candidate
            inferred_type, inferred_zone = _infer_zone(value, default="SERVER_LAN" if destination else "USER_LAN")
            if inferred_type == "WAN_INTERNET":
                inferred_type, inferred_zone = "WAN_INTERNET", "WAN"
            return builder.add_node(
                candidate,
                vendor="GENERIC",
                node_type=inferred_type,
                zone_tier=inferred_zone,
                name=value,
                is_entry=inferred_type == "USER_ZONE" or inferred_zone == "USER_LAN",
                is_crown_jewel=inferred_type == "SERVER_ZONE",
                properties={"zone": value, "source_format": fmt},
                source_file=filename,
                source_format=fmt,
            )
        source_key = resolve_rule_node(source_raw, destination=False)
        target_key = resolve_rule_node(target_raw, destination=True)
        device_raw = _as_str(raw.get("device") or raw.get("firewall") or raw.get("node"))
        edge_source = device_raw if device_raw and device_raw in builder.nodes else source_key
        props = {key: value for key, value in raw.items() if key not in {"source", "target", "source_key", "target_key", "from", "to", "src", "dst", "device", "firewall", "node"}}
        props["source_zone"] = source_key
        props["destination_zone"] = target_key
        props = _normalize_rule_props(props)
        builder.add_link(edge_source, target_key, "PERMITS_TRAFFIC", props, source_file=filename)
        builder.records += 1


def _csv_header_map(fieldnames: list[str]) -> dict[str, str]:
    mapping: dict[str, str] = {}
    for name in fieldnames:
        normalized = re.sub(r"[^a-z0-9]+", "_", _as_str(name).lower()).strip("_")
        if normalized:
            mapping[normalized] = name
    return mapping


def _csv_value(row: dict[str, Any], mapping: dict[str, str], aliases: tuple[str, ...]) -> str:
    for alias in aliases:
        key = mapping.get(alias)
        if key is not None:
            value = row.get(key)
            if value is not None and str(value).strip() != "":
                return str(value).strip()
    return ""


def _parse_csv_rules(filename: str, text: str, builder: _GraphBuilder) -> None:
    builder.formats["CSV"] = builder.formats.get("CSV", 0) + 1
    if not text.strip():
        raise NetworkIngestError(f"{filename}: file is empty")
    try:
        reader = csv.DictReader(io.StringIO(text.lstrip("\ufeff")))
        fieldnames = reader.fieldnames or []
        rows = list(reader)
    except csv.Error as exc:
        raise NetworkIngestError(f"{filename}: invalid CSV") from exc
    if not fieldnames:
        raise NetworkIngestError(f"{filename}: CSV header is missing")
    if not rows:
        raise NetworkIngestError(f"{filename}: CSV contains no firewall rules")
    mapping = _csv_header_map(fieldnames)
    source_aliases = ("source", "src", "source_zone", "src_zone", "source_address", "source_ip", "from")
    dest_aliases = ("destination", "dst", "destination_zone", "dst_zone", "destination_address", "destination_ip", "to")
    if not any(alias in mapping for alias in source_aliases) or not any(alias in mapping for alias in dest_aliases):
        raise NetworkIngestError(f"{filename}: CSV must include source and destination columns")
    stem = filename.rsplit("/", 1)[-1].rsplit(".", 1)[0] or "firewall"
    device_key = f"device:{_slug(stem)}"
    vendor = "GENERIC"
    for row in rows:
        vendor_raw = _csv_value(row, mapping, ("vendor", "manufacturer", "platform"))
        if vendor_raw:
            vendor = _validate_vendor(vendor_raw, "GENERIC")
            break
    rules: list[dict[str, Any]] = []
    secret_fields: list[str] = []
    logging_any = False
    netflow_any = False
    builder.add_node(
        device_key,
        vendor=vendor,
        node_type="FIREWALL",
        zone_tier="DMZ",
        name=stem,
        properties={"hostname": stem, "source_format": "FIREWALL_CSV", "_has_inline_secret": False, "_secret_fields": []},
        source_file=filename,
        source_format="FIREWALL_CSV",
    )
    builder.records += 1
    wan_key = "wan:internet"
    zone_cache: dict[str, str] = {}

    def ensure_csv_zone(value: str, zone_hint: str, *, destination: bool) -> tuple[str, bool]:
        if _is_any(value) or _is_any(zone_hint):
            return "", True
        raw = value or zone_hint
        hint = zone_hint or value
        if _is_cidr(raw) or _is_ip(raw):
            cidr = _normalize_cidr(raw) if _is_cidr(raw) else _cidr_from_ip_mask(raw, "32")
            if not cidr:
                raise NetworkIngestError(f"{filename}: invalid CIDR in CSV: {raw}")
            key = f"subnet:{cidr}"
            if key not in builder.nodes:
                inferred_type, inferred_zone = _infer_zone(hint, default="SERVER_LAN" if destination else "USER_LAN")
                if inferred_type == "WAN_INTERNET":
                    inferred_zone = "WAN"
                try:
                    network = ipaddress.ip_network(cidr, strict=False)
                    is_private = network.is_private
                except ValueError:
                    is_private = False
                if not zone_hint:
                    if not is_private:
                        inferred_zone = "WAN"
                    elif destination:
                        inferred_zone = "SERVER_LAN"
                    else:
                        inferred_zone = "USER_LAN"
                builder.add_node(
                    key,
                    vendor=vendor,
                    node_type="SUBNET",
                    zone_tier=inferred_zone,
                    name=raw,
                    cidr=cidr,
                    is_entry=(not destination and inferred_zone == "USER_LAN"),
                    is_crown_jewel=(destination and inferred_zone == "SERVER_LAN"),
                    properties={"cidr": cidr, "source_format": "FIREWALL_CSV"},
                    source_file=filename,
                    source_format="FIREWALL_CSV",
                )
            return key, False
        cache_key = f"{raw}|{hint}|{destination}"
        if cache_key in zone_cache:
            return zone_cache[cache_key], False
        inferred_type, inferred_zone = _infer_zone(raw, description=hint, default="SERVER_LAN" if destination else "USER_LAN")
        if inferred_type == "WAN_INTERNET":
            key = f"zone:{_slug(raw or 'wan')}"
            builder.add_node(
                key,
                vendor=vendor,
                node_type="WAN_INTERNET",
                zone_tier="WAN",
                name=raw or "WAN",
                is_entry=True,
                is_crown_jewel=False,
                properties={"zone": raw, "source_format": "FIREWALL_CSV"},
                source_file=filename,
                source_format="FIREWALL_CSV",
            )
        else:
            key = f"zone:{_slug(raw)}"
            builder.add_node(
                key,
                vendor=vendor,
                node_type=inferred_type,
                zone_tier=inferred_zone,
                name=raw,
                is_entry=inferred_type == "USER_ZONE" or inferred_zone == "USER_LAN",
                is_crown_jewel=inferred_type == "SERVER_ZONE",
                properties={"zone": raw, "source_format": "FIREWALL_CSV"},
                source_file=filename,
                source_format="FIREWALL_CSV",
            )
        zone_cache[cache_key] = key
        return key, False

    for index, row in enumerate(rows, start=1):
        if not any(str(value or "").strip() for value in row.values()):
            continue
        sanitized_row: dict[str, Any] = {}
        for key, value in row.items():
            if key is None:
                continue
            cleaned, kinds = _sanitize_string(str(value or ""))
            sanitized_row[key] = cleaned
            for kind in kinds:
                secret_fields.append(f"row{index}:{kind}")
        source_raw = _csv_value(sanitized_row, mapping, source_aliases)
        dest_raw = _csv_value(sanitized_row, mapping, dest_aliases)
        source_hint = _csv_value(sanitized_row, mapping, ("source_zone", "src_zone", "source_segment"))
        dest_hint = _csv_value(sanitized_row, mapping, ("destination_zone", "dst_zone", "destination_segment"))
        if not source_raw and not source_hint:
            raise NetworkIngestError(f"{filename}: row {index} is missing source")
        if not dest_raw and not dest_hint:
            raise NetworkIngestError(f"{filename}: row {index} is missing destination")
        action_raw = _csv_value(sanitized_row, mapping, ("action", "decision", "verdict")).lower()
        action = "permit" if action_raw in {"", "allow", "accept", "permit", "pass"} else "deny"
        protocol_raw = _csv_value(sanitized_row, mapping, ("protocol", "proto"))
        ports_raw = _csv_value(sanitized_row, mapping, ("ports", "port", "service", "dst_port", "destination_port"))
        ports, ranges, any_port, protocols = _parse_ports(ports_raw)
        protocols = sorted(set(protocols) | set(_parse_protocols(protocol_raw)))
        if not ports_raw:
            any_port = True
        if ports or ranges:
            any_port = False
        logging = _as_bool(_csv_value(sanitized_row, mapping, ("logging", "log", "logtraffic")))
        logging_any = logging_any or logging
        netflow_any = netflow_any or _as_bool(_csv_value(sanitized_row, mapping, ("netflow", "flow_log", "flow_logs")))
        rule_id = _csv_value(sanitized_row, mapping, ("rule_id", "id", "rule", "name")) or f"row-{index}"
        rule_name = _csv_value(sanitized_row, mapping, ("rule_name", "name", "description")) or rule_id
        source_key, source_any = ensure_csv_zone(source_raw, source_hint, destination=False)
        dest_key, dest_any = ensure_csv_zone(dest_raw, dest_hint, destination=True)
        if source_any:
            builder.add_node(
                wan_key,
                vendor=vendor,
                node_type="WAN_INTERNET",
                zone_tier="WAN",
                name="WAN",
                is_entry=True,
                is_crown_jewel=False,
                properties={"zone": "WAN", "source_format": "FIREWALL_CSV"},
                source_file=filename,
                source_format="FIREWALL_CSV",
            )
            source_key = wan_key
        if source_key:
            if builder.nodes.get(source_key, {}).get("node_type") == "WAN_INTERNET":
                builder.add_link(source_key, device_key, "EXPOSES_WAN", {"source_format": "FIREWALL_CSV"}, source_file=filename)
            else:
                builder.add_link(source_key, device_key, "ROUTES_TO", {"source_format": "FIREWALL_CSV"}, source_file=filename)
        if dest_any:
            dest_keys = sorted(
                key
                for key, node in builder.nodes.items()
                if node["node_type"] in {"USER_ZONE", "SERVER_ZONE", "DMZ_ZONE", "MGMT_ZONE", "VLAN_SEGMENT"}
            )
            if not dest_keys:
                any_key = "subnet:0.0.0.0/0"
                builder.add_node(
                    any_key,
                    vendor=vendor,
                    node_type="SUBNET",
                    zone_tier="WAN",
                    name="ANY",
                    cidr="0.0.0.0/0",
                    properties={"cidr": "0.0.0.0/0", "source_format": "FIREWALL_CSV"},
                    source_file=filename,
                    source_format="FIREWALL_CSV",
                )
                dest_keys = [any_key]
        else:
            dest_keys = [dest_key] if dest_key else []
        rule_props = {
            "rule_id": rule_id,
            "rule_name": rule_name,
            "action": action,
            "protocols": protocols,
            "ports": ports,
            "port_ranges": ranges,
            "any_port": any_port,
            "source": source_raw or source_hint or "any",
            "destination": dest_raw or dest_hint or "any",
            "source_zone": source_key or "any",
            "destination_zone": dest_keys[0] if len(dest_keys) == 1 else "any",
            "any_source": source_any,
            "any_destination": dest_any,
            "logging": logging,
            "source_format": "FIREWALL_CSV",
        }
        rules.append(rule_props)
        if action != "permit":
            continue
        for target_key in dest_keys:
            if target_key == device_key:
                continue
            builder.add_link(device_key, target_key, "PERMITS_TRAFFIC", rule_props, source_file=filename)
            if source_key and builder.nodes.get(source_key, {}).get("node_type") == "MGMT_ZONE":
                builder.add_link(
                    source_key,
                    device_key,
                    "MGMT_ACCESS",
                    {
                        "rule_id": rule_id,
                        "ports": ports,
                        "port_ranges": ranges,
                        "protocols": protocols,
                        "any_port": any_port,
                        "logging": logging,
                        "legacy": any(port in {21, 23, 69, 80, 161, 162, 514} for port in ports),
                        "source_format": "FIREWALL_CSV",
                    },
                    source_file=filename,
                )
    builder.secret_fields += len(secret_fields)
    node = builder.nodes[device_key]
    node["properties"] = _merge_properties(
        node["properties"],
        {
            "rules": rules,
            "rule_count": len(rules),
            "logging": logging_any,
            "netflow": netflow_any,
            "_has_inline_secret": bool(secret_fields),
            "_secret_fields": sorted(set(secret_fields)),
        },
    )


def _decode_text(filename: str, data: bytes) -> str:
    if not data:
        raise NetworkIngestError(f"{filename}: file is empty")
    if len(data) > MAX_NETWORK_FILE_BYTES:
        raise NetworkIngestError(f"{filename}: file exceeds the size limit")
    try:
        return data.decode("utf-8-sig")
    except UnicodeDecodeError as exc:
        raise NetworkIngestError(f"{filename}: file must be UTF-8 text") from exc


def _parse_single_network_file(filename: str, data: bytes, builder: _GraphBuilder) -> None:
    if not data:
        raise NetworkIngestError(f"{filename}: file is empty")
    if len(data) > MAX_NETWORK_FILE_BYTES:
        raise NetworkIngestError(f"{filename}: file exceeds the size limit")
    ext = "." + filename.rsplit(".", 1)[-1].lower() if "." in filename.rsplit("/", 1)[-1] else ""
    if ext not in SUPPORTED_EXTENSIONS:
        raise NetworkIngestError(f"{filename}: unsupported network file type")
    text = _decode_text(filename, data)
    if ext in {".yaml", ".yml"}:
        _parse_structured_network(filename, text, "YAML", builder)
        return
    if ext == ".json":
        _parse_structured_network(filename, text, "JSON", builder)
        return
    if ext == ".csv":
        _parse_csv_rules(filename, text, builder)
        return
    lowered = text.lower()
    if "config system" in lowered or "config firewall" in lowered or "config vpn ipsec" in lowered:
        _parse_fortigate_config(filename, text, builder)
        return
    if any(token in lowered for token in ("hostname ", "interface ", "access-list ", "asa version", "router ", "ip route ", "switchport ")):
        _parse_cisco_config(filename, text, builder)
        return
    stripped = text.lstrip()
    if stripped.startswith("{") or stripped.startswith("["):
        _parse_structured_network(filename, text, "JSON", builder)
        return
    if "nodes:" in lowered or "links:" in lowered or "network:" in lowered:
        _parse_structured_network(filename, text, "YAML", builder)
        return
    first_line = stripped.splitlines()[0].lower() if stripped.splitlines() else ""
    if "," in first_line and any(alias in first_line for alias in ("source", "destination", "action", "rule")):
        _parse_csv_rules(filename, text, builder)
        return
    raise NetworkIngestError(f"{filename}: unsupported network configuration format")


def parse_network_files(files: list[tuple[str, bytes]]) -> ParsedNetGraph:
    if not files:
        raise NetworkIngestError("At least one network configuration file is required")
    builder = _GraphBuilder()
    expanded: list[tuple[str, bytes, str]] = []
    for filename, data in sorted(files, key=lambda item: item[0]):
        name = _as_str(filename) or "upload.cfg"
        if not data:
            raise NetworkIngestError(f"{name}: file is empty")
        if len(data) > MAX_NETWORK_UPLOAD_BYTES:
            raise NetworkIngestError(f"{name}: file exceeds the upload size limit")
        ext = "." + name.rsplit(".", 1)[-1].lower() if "." in name.rsplit("/", 1)[-1] else ""
        if ext == ".zip":
            entries = _parse_zip_bytes(name, data)
            for entry_name, entry_data in sorted(entries, key=lambda item: item[0]):
                expanded.append((entry_name, entry_data, name))
        else:
            expanded.append((name, data, name))
    if not expanded:
        raise NetworkIngestError("No supported network files found")
    for filename, data, top_name in expanded:
        _parse_single_network_file(filename, data, builder)
        builder.files.append(top_name)
    if not builder.nodes:
        raise NetworkIngestError("No network nodes found in the uploaded files")
    graph = builder.finalize()
    if not graph.nodes:
        raise NetworkIngestError("No network nodes found in the uploaded files")
    return graph


__all__ = [
    "MAX_NETWORK_FILE_BYTES",
    "MAX_NETWORK_LINKS",
    "MAX_NETWORK_NODES",
    "MAX_NETWORK_UNCOMPRESSED_BYTES",
    "MAX_NETWORK_UPLOAD_BYTES",
    "MAX_NETWORK_ZIP_ENTRIES",
    "NetworkIngestError",
    "ParsedNetGraph",
    "ParsedNetLink",
    "ParsedNetNode",
    "parse_network_files",
]
