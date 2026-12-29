#!/usr/bin/env python3
"""Package the public + authored LAN/WAN network dataset into ingest bundles.

Source layout (benchmarks/datasets/network_lan_wan):
  cisco_batfish/*.cfg   public Batfish example Cisco IOS configs
  fortigate/*.conf      public sanitized FortiGate config
  firewall_csv/*.csv    authored firewall rule export
  network_yaml/*.yaml   authored LAN/WAN topology fixture

Outputs:
  enterprise_bundle.zip  YAML + CSV + FortiGate config for the UI/API flow
  cisco_batfish.zip      Cisco IOS configs for parser/scale coverage
  manifest.json          dataset/adapter/bundle SHA-256 lock material

With --blind-rename-seed the adapter deterministically renames hostnames,
node names, IPs/CIDRs, VLAN IDs, rule IDs/names and file names while keeping
the structural graph (types, zones, vendors, edges, flags) identical.
"""
from __future__ import annotations

import argparse
import csv
import hashlib
import io
import ipaddress
import json
import re
import sys
import zipfile
from pathlib import Path
from typing import Any

import yaml

ROOT = Path(__file__).resolve().parents[2]
DEFAULT_SOURCE = ROOT / "benchmarks/datasets/network_lan_wan"
DEFAULT_OUT_DIR = ROOT / "benchmarks/reports/network_lan_wan"
GROUPS = {
    "network_yaml": ("*.yaml", "*.yml"),
    "firewall_csv": ("*.csv",),
    "fortigate": ("*.conf",),
    "cisco_batfish": ("*.cfg",),
}
ENTERPRISE_GROUPS = ("network_yaml", "firewall_csv", "fortigate")
CISCO_GROUP = "cisco_batfish"
IPV4_RE = re.compile(r"(?<![\w.])(?:\d{1,3}\.){3}\d{1,3}(?:/\d{1,2})?(?![\w.])")
HOSTNAME_RE = re.compile(r"^(\s*hostname\s+)(\S+)(.*)$", re.I)
FG_HOSTNAME_RE = re.compile(r'^(\s*set\s+hostname\s+")([^"]+)(".*)$', re.I)
FG_POLICY_NAME_RE = re.compile(r'^(\s*set\s+name\s+")([^"]+)(".*)$', re.I)
FG_COMMENT_RE = re.compile(r'^(\s*set\s+comments?\s+")([^"]*)(".*)$', re.I)
FG_SECRET_RE = re.compile(r"^(\s*set\s+(?:password|passwd|passphrase|psksecret|pre-shared-key|community|private-key|auth-password|api-key|token)\s+)(.*)$", re.I)
CISCO_SECRET_RE = re.compile(r"^(\s*(?:enable\s+(?:secret|password)|username\s+\S+\s+(?:password|secret)|snmp-server\s+community|pre-shared-key|ikev2\s+key)\s+(?:\d+\s+)?)(\S+)(.*)$", re.I)
CISCO_ACL_RE = re.compile(r"^(\s*access-list\s+)(\d+)(.*)$", re.I)
CISCO_MATCH_ACL_RE = re.compile(r"^(\s*match\s+ip\s+address\s+)(\d+)(.*)$", re.I)
CISCO_DOMAIN_RE = re.compile(r"^(\s*ip\s+domain\s+name\s+)(\S+)(.*)$", re.I)
CISCO_VLAN_RE = re.compile(r"(?i)\b(vlan\s+|vlanif\s*|interface\s+vlan\s*|switchport\s+access\s+vlan\s+|switchport\s+trunk\s+allowed\s+vlan\s+|encapsulation\s+dot1q\s+)(\d+)\b")


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _sha256_file(path: Path) -> str:
    return _sha256_bytes(path.read_bytes())


def _token(seed: int, label: str, value: str, length: int = 10) -> str:
    return hashlib.sha256(f"{seed}|{label}|{value}".encode("utf-8")).hexdigest()[:length]


def _collect_sources(source: Path) -> dict[str, list[Path]]:
    groups: dict[str, list[Path]] = {}
    for group, patterns in GROUPS.items():
        files: list[Path] = []
        for pattern in patterns:
            files.extend(sorted((source / group).glob(pattern)))
        groups[group] = files
    return groups


def _dataset_sha256(groups: dict[str, list[Path]], source: Path) -> tuple[str, list[str]]:
    digest = hashlib.sha256()
    rel_files: list[str] = []
    for group in sorted(groups):
        for path in groups[group]:
            rel = path.relative_to(source).as_posix()
            rel_files.append(rel)
            digest.update(rel.encode("utf-8"))
            digest.update(b"\0")
            digest.update(path.read_bytes())
            digest.update(b"\0")
    return digest.hexdigest(), rel_files


def _is_netmask(token: str) -> bool:
    if "/" in token:
        return False
    if token in {"0.0.0.0", "255.255.255.255"}:
        return True
    try:
        value = int(ipaddress.IPv4Address(token))
    except ValueError:
        return False
    if value == 0:
        return True
    inverted = (~value) & 0xFFFFFFFF
    return (inverted & (inverted + 1)) == 0 or (value & (value + 1)) == 0


def _is_any_ip(token: str) -> bool:
    return token in {"0.0.0.0", "0.0.0.0/0"}


def _blind_ip_maps(tokens: set[str], seed: int) -> dict[str, str]:
    first_map: dict[int, int] = {}
    second_map: dict[tuple[int, int], int] = {}
    third_map: dict[tuple[int, int, int], int] = {}
    used_first: set[int] = set()
    used_second: dict[int, set[int]] = {}
    used_third: dict[tuple[int, int], set[int]] = {}

    def map_first(original: int) -> int:
        if original in first_map:
            return first_map[original]
        counter = 0
        while True:
            candidate = 10 + (int(_token(seed, f"ip1|{original}|{counter}", str(original), 8), 16) % 241)
            if candidate != original and candidate not in used_first:
                used_first.add(candidate)
                first_map[original] = candidate
                return candidate
            counter += 1

    def map_second(original_first: int, original_second: int) -> int:
        key = (original_first, original_second)
        if key in second_map:
            return second_map[key]
        mapped_first = map_first(original_first)
        used = used_second.setdefault(mapped_first, set())
        counter = 0
        while True:
            candidate = int(_token(seed, f"ip2|{original_first}|{original_second}|{counter}", str(key), 8), 16) % 256
            if candidate not in used:
                used.add(candidate)
                second_map[key] = candidate
                return candidate
            counter += 1

    def map_third(original_first: int, original_second: int, original_third: int) -> int:
        key = (original_first, original_second, original_third)
        if key in third_map:
            return third_map[key]
        mapped_first = map_first(original_first)
        mapped_second = map_second(original_first, original_second)
        used = used_third.setdefault((mapped_first, mapped_second), set())
        counter = 0
        while True:
            candidate = int(_token(seed, f"ip3|{original_first}|{original_second}|{original_third}|{counter}", str(key), 8), 16) % 256
            if candidate not in used:
                used.add(candidate)
                third_map[key] = candidate
                return candidate
            counter += 1

    ip_map: dict[str, str] = {}
    for token in sorted(tokens):
        if _is_netmask(token) or _is_any_ip(token):
            continue
        has_slash = "/" in token
        address_part = token.split("/", 1)[0]
        prefix = int(token.split("/", 1)[1]) if has_slash else 32
        octets = [int(part) for part in address_part.split(".")]
        mapped = [
            map_first(octets[0]),
            map_second(octets[0], octets[1]),
            map_third(octets[0], octets[1], octets[2]),
            octets[3],
        ]
        candidate = ".".join(str(part) for part in mapped)
        if has_slash:
            candidate = f"{candidate}/{prefix}"
        ip_map[token] = candidate
    return ip_map


def _vlan_replacement(original: int, seed: int, used: set[int]) -> int:
    counter = 0
    while True:
        candidate = 100 + (int(_token(seed, f"vlan|{original}|{counter}", str(original), 8), 16) % 3900)
        if candidate not in used and candidate != original:
            used.add(candidate)
            return candidate
        counter += 1


def _blind_maps(groups: dict[str, list[Path]], seed: int) -> dict[str, Any]:
    ip_tokens: set[str] = set()
    host_map: dict[str, str] = {}
    rule_map: dict[str, str] = {}
    vlan_map: dict[int, int] = {}
    acl_map: dict[str, str] = {}
    used_hosts: set[str] = set()
    used_rules: set[str] = set()
    used_vlans: set[int] = set()
    used_acls: set[str] = set()

    def add_host(value: str) -> None:
        value = value.strip()
        if not value or value in host_map:
            return
        counter = 0
        while True:
            candidate = f"host-{_token(seed, f'host|{value}|{counter}', value)}"
            if candidate not in used_hosts and candidate != value:
                used_hosts.add(candidate)
                host_map[value] = candidate
                return
            counter += 1

    def add_rule(value: str) -> None:
        value = value.strip()
        if not value or value in rule_map:
            return
        counter = 0
        while True:
            candidate = f"rule-{_token(seed, f'rule|{value}|{counter}', value)}"
            if candidate not in used_rules and candidate != value:
                used_rules.add(candidate)
                rule_map[value] = candidate
                return
            counter += 1

    def add_acl(value: str) -> None:
        if value in acl_map:
            return
        counter = 0
        while True:
            candidate = str(200 + (int(_token(seed, f"acl|{value}|{counter}", value, 8), 16) % 700))
            if candidate not in used_acls and candidate != value:
                used_acls.add(candidate)
                acl_map[value] = candidate
                return
            counter += 1

    for group, files in groups.items():
        for path in files:
            text = path.read_text(encoding="utf-8", errors="replace")
            for match in IPV4_RE.finditer(text):
                ip_tokens.add(match.group(0))
            if group == "cisco_batfish":
                for line in text.splitlines():
                    m = HOSTNAME_RE.match(line)
                    if m:
                        add_host(m.group(2))
                    m = CISCO_ACL_RE.match(line)
                    if m:
                        add_acl(m.group(2))
                    m = CISCO_MATCH_ACL_RE.match(line)
                    if m:
                        add_acl(m.group(2))
            elif group == "fortigate":
                for line in text.splitlines():
                    m = FG_HOSTNAME_RE.match(line)
                    if m:
                        add_host(m.group(2))
                    m = FG_POLICY_NAME_RE.match(line)
                    if m:
                        add_rule(m.group(2))
            elif group == "network_yaml":
                data = yaml.safe_load(text) or {}
                if isinstance(data.get("network"), dict):
                    data = data["network"]
                for node in data.get("nodes", []) or []:
                    if not isinstance(node, dict):
                        continue
                    for key in ("node_key", "name", "hostname"):
                        if node.get(key):
                            add_host(str(node[key]))
                    if node.get("vlan_id") is not None:
                        try:
                            original_vlan = int(node["vlan_id"])
                        except (TypeError, ValueError):
                            original_vlan = None
                        if original_vlan is not None and original_vlan not in vlan_map:
                            vlan_map[original_vlan] = _vlan_replacement(original_vlan, seed, used_vlans)
                for link in data.get("links", []) or []:
                    if not isinstance(link, dict):
                        continue
                    for key in ("rule_id", "rule_name"):
                        if link.get(key):
                            add_rule(str(link[key]))
            elif group == "firewall_csv":
                reader = csv.DictReader(io.StringIO(text.lstrip("\ufeff")))
                for row in reader:
                    for key in ("rule_id", "rule_name"):
                        if row.get(key):
                            add_rule(str(row[key]))
    ip_map = _blind_ip_maps(ip_tokens, seed)
    return {
        "ip": ip_map,
        "host": host_map,
        "rule": rule_map,
        "vlan": vlan_map,
        "acl": acl_map,
    }


def _replace_ips(text: str, ip_map: dict[str, str]) -> str:
    return IPV4_RE.sub(lambda m: ip_map.get(m.group(0), m.group(0)), text)


def _replace_vlan_tokens(text: str, vlan_map: dict[int, int]) -> str:
    def repl(match: re.Match[str]) -> str:
        original = int(match.group(2))
        replacement = vlan_map.get(original)
        return f"{match.group(1)}{replacement if replacement is not None else original}"

    return CISCO_VLAN_RE.sub(repl, text)


def _blind_text_config(text: str, group: str, maps: dict[str, Any], seed: int) -> str:
    lines: list[str] = []
    for line in text.splitlines():
        if group == "cisco_batfish":
            m = HOSTNAME_RE.match(line)
            if m:
                line = f"{m.group(1)}{maps['host'].get(m.group(2), m.group(2))}{m.group(3)}"
            m = CISCO_DOMAIN_RE.match(line)
            if m:
                line = f"{m.group(1)}blind-{_token(seed, 'domain', m.group(2))}.example{m.group(3)}"
            m = CISCO_ACL_RE.match(line)
            if m:
                line = f"{m.group(1)}{maps['acl'].get(m.group(2), m.group(2))}{m.group(3)}"
            m = CISCO_MATCH_ACL_RE.match(line)
            if m:
                line = f"{m.group(1)}{maps['acl'].get(m.group(2), m.group(2))}{m.group(3)}"
            m = CISCO_SECRET_RE.match(line)
            if m:
                line = f"{m.group(1)}blind-{_token(seed, 'secret', m.group(2))}{m.group(3)}"
            line = _replace_vlan_tokens(line, maps["vlan"])
        elif group == "fortigate":
            m = FG_HOSTNAME_RE.match(line)
            if m:
                line = f"{m.group(1)}{maps['host'].get(m.group(2), m.group(2))}{m.group(3)}"
            m = FG_POLICY_NAME_RE.match(line)
            if m:
                line = f"{m.group(1)}{maps['rule'].get(m.group(2), m.group(2))}{m.group(3)}"
            m = FG_COMMENT_RE.match(line)
            if m:
                line = f"{m.group(1)}blind-{_token(seed, 'comment', m.group(2))}{m.group(3)}"
            m = FG_SECRET_RE.match(line)
            if m:
                line = f"{m.group(1)}blind-{_token(seed, 'secret', m.group(2))}"
        line = _replace_ips(line, maps["ip"])
        lines.append(line)
    return "\n".join(lines) + ("\n" if text.endswith("\n") else "")


def _blind_yaml(text: str, maps: dict[str, Any], seed: int) -> str:
    data = yaml.safe_load(text) or {}
    root = data["network"] if isinstance(data.get("network"), dict) else data

    def rename_node_key(value: Any) -> Any:
        return maps["host"].get(str(value), str(value))

    def rename_rule(value: Any) -> Any:
        return maps["rule"].get(str(value), str(value))

    def rename_scalar(value: Any) -> Any:
        if isinstance(value, str):
            if value in maps["host"]:
                return maps["host"][value]
            if value in maps["rule"]:
                return maps["rule"][value]
            if value in maps["ip"]:
                return maps["ip"][value]
            return value
        if isinstance(value, list):
            return [rename_scalar(item) for item in value]
        if isinstance(value, dict):
            return {key: rename_scalar(item) for key, item in value.items()}
        return value

    for node in root.get("nodes", []) or []:
        if not isinstance(node, dict):
            continue
        original_key = node.get("node_key")
        if original_key is not None:
            node["node_key"] = rename_node_key(original_key)
        for key in ("name", "hostname"):
            if node.get(key) is not None:
                node[key] = maps["host"].get(str(node[key]), str(node[key]))
        if node.get("management_ip") is not None:
            node["management_ip"] = maps["ip"].get(str(node["management_ip"]), node["management_ip"])
        if node.get("cidr") is not None:
            node["cidr"] = maps["ip"].get(str(node["cidr"]), node["cidr"])
        if node.get("vlan_id") is not None:
            try:
                original_vlan = int(node["vlan_id"])
            except (TypeError, ValueError):
                original_vlan = None
            if original_vlan is not None and original_vlan in maps["vlan"]:
                node["vlan_id"] = maps["vlan"][original_vlan]
        if node.get("snmp_community") is not None:
            node["snmp_community"] = f"blind-{_token(seed, 'secret', str(node['snmp_community']))}"
        for key in ("properties", "metadata", "attributes", "attrs"):
            if isinstance(node.get(key), dict):
                node[key] = rename_scalar(node[key])
    for link in root.get("links", []) or []:
        if not isinstance(link, dict):
            continue
        for key in ("source_key", "target_key"):
            if link.get(key) is not None:
                link[key] = rename_node_key(link[key])
        for key in ("rule_id", "rule_name"):
            if link.get(key) is not None:
                link[key] = rename_rule(link[key])
        for key in ("ports", "port_ranges", "protocols", "action", "logging", "any_source", "any_destination", "any_port", "flat", "legacy", "crypto_suite", "ike_version", "mfa", "weak_vpn", "edge_type"):
            if key in link:
                link[key] = rename_scalar(link[key])
    for rule in root.get("rules", []) or []:
        if not isinstance(rule, dict):
            continue
        for key in ("source", "source_key", "target", "target_key"):
            if rule.get(key) is not None:
                rule[key] = rename_scalar(rule[key])
        for key in ("rule_id", "rule_name"):
            if rule.get(key) is not None:
                rule[key] = rename_rule(rule[key])
    return yaml.safe_dump(data, sort_keys=False, allow_unicode=True, default_flow_style=False)


def _blind_csv(text: str, maps: dict[str, Any], seed: int) -> str:
    reader = csv.DictReader(io.StringIO(text.lstrip("\ufeff")))
    fieldnames = reader.fieldnames or []
    rows = list(reader)
    out = io.StringIO()
    writer = csv.DictWriter(out, fieldnames=fieldnames, lineterminator="\n")
    writer.writeheader()
    for row in rows:
        new_row: dict[str, Any] = {}
        for key, value in row.items():
            if key is None:
                continue
            text_value = "" if value is None else str(value)
            if key in {"rule_id", "rule_name"}:
                text_value = maps["rule"].get(text_value, text_value)
            elif key in {"source", "destination"}:
                text_value = maps["ip"].get(text_value, text_value)
            elif key in {"source_zone", "destination_zone"}:
                if text_value:
                    text_value = f"{text_value}-zone-{_token(seed, 'zone', text_value, 6)}"
            new_row[key] = text_value
        writer.writerow(new_row)
    return out.getvalue()


def _blind_file_name(rel_path: str, seed: int, order_index: int) -> str:
    path = Path(rel_path)
    return f"{order_index:03d}-file-{_token(seed, 'filename', rel_path)}-{_token(seed, 'filename2', rel_path, 4)}{path.suffix.lower()}"


def _write_zip(path: Path, entries: list[tuple[str, bytes]]) -> str:
    path.parent.mkdir(parents=True, exist_ok=True)
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=9) as archive:
        for name, data in entries:
            info = zipfile.ZipInfo(name, date_time=(2026, 1, 1, 0, 0, 0))
            info.compress_type = zipfile.ZIP_DEFLATED
            info.external_attr = 0o644 << 16
            archive.writestr(info, data)
    data = buffer.getvalue()
    path.write_bytes(data)
    return _sha256_bytes(data)


def _write_json(path: Path, payload: Any) -> str:
    path.parent.mkdir(parents=True, exist_ok=True)
    data = json.dumps(payload, indent=2, ensure_ascii=False, sort_keys=False) + "\n"
    path.write_text(data, encoding="utf-8")
    return _sha256_bytes(data.encode("utf-8"))


def build(source: Path, out_dir: Path, *, blind_seed: int | None = None) -> dict[str, Any]:
    groups = _collect_sources(source)
    dataset_sha, source_files = _dataset_sha256(groups, source)
    maps = _blind_maps(groups, blind_seed) if blind_seed is not None else None
    adapter_sha = _sha256_file(Path(__file__))

    enterprise_entries: list[tuple[str, bytes]] = []
    cisco_entries: list[tuple[str, bytes]] = []
    file_map: dict[str, str] = {}
    group_files: dict[str, list[dict[str, str]]] = {}
    ordered_paths = sorted(
        ((group, path) for group, files in groups.items() for path in files),
        key=lambda item: item[1].name,
    )
    order_by_rel = {
        path.relative_to(source).as_posix(): index
        for index, (_, path) in enumerate(ordered_paths)
    }
    for group, files in groups.items():
        group_files[group] = []
        for path in files:
            rel = path.relative_to(source).as_posix()
            raw = path.read_bytes()
            if blind_seed is not None and maps is not None:
                text = raw.decode("utf-8", errors="replace")
                if group == "network_yaml":
                    transformed = _blind_yaml(text, maps, blind_seed)
                elif group == "firewall_csv":
                    transformed = _blind_csv(text, maps, blind_seed)
                else:
                    transformed = _blind_text_config(text, group, maps, blind_seed)
                data = transformed.encode("utf-8")
                entry_name = _blind_file_name(rel, blind_seed, order_by_rel[rel])
            else:
                data = raw
                entry_name = path.name
            file_map[rel] = entry_name
            group_files[group].append(
                {
                    "source": rel,
                    "entry": entry_name,
                    "source_sha256": _sha256_bytes(raw),
                    "output_sha256": _sha256_bytes(data),
                }
            )
            if group in ENTERPRISE_GROUPS:
                enterprise_entries.append((entry_name, data))
            elif group == CISCO_GROUP:
                cisco_entries.append((entry_name, data))

    out_dir.mkdir(parents=True, exist_ok=True)
    enterprise_zip = out_dir / "enterprise_bundle.zip"
    cisco_zip = out_dir / "cisco_batfish.zip"
    enterprise_sha = _write_zip(enterprise_zip, enterprise_entries)
    cisco_sha = _write_zip(cisco_zip, cisco_entries)
    manifest = {
        "dataset": "public Batfish Cisco IOS configs + public FortiGate sample + authored LAN/WAN YAML/CSV fixtures",
        "source": str(source),
        "format": "network_bundle",
        "dataset_sha256": dataset_sha,
        "source_files": source_files,
        "source_files_count": len(source_files),
        "adapter_sha256": adapter_sha,
        "blind_rename_seed": blind_seed,
        "blind_rename": blind_seed is not None,
        "files": ["enterprise_bundle.zip", "cisco_batfish.zip"],
        "files_sha256": {
            "enterprise_bundle.zip": enterprise_sha,
            "cisco_batfish.zip": cisco_sha,
        },
        "bundles": {
            "enterprise_bundle.zip": {
                "groups": list(ENTERPRISE_GROUPS),
                "entries": [name for name, _ in sorted(enterprise_entries)],
                "entry_count": len(enterprise_entries),
            },
            "cisco_batfish.zip": {
                "groups": [CISCO_GROUP],
                "entries": [name for name, _ in sorted(cisco_entries)],
                "entry_count": len(cisco_entries),
            },
        },
        "groups": group_files,
        "file_map": file_map,
        "blind_rename_summary": (
            {
                "ips": len(maps["ip"]),
                "hosts": len(maps["host"]),
                "rules": len(maps["rule"]),
                "vlans": len(maps["vlan"]),
                "acls": len(maps["acl"]),
            }
            if maps is not None
            else {}
        ),
        "identifiers": {
            "hosts": sorted(maps["host"]) if maps is not None else [],
            "ips": sorted(maps["ip"]) if maps is not None else [],
            "rules": sorted(maps["rule"]) if maps is not None else [],
            "vlans": sorted(str(item) for item in maps["vlan"]) if maps is not None else [],
        },
    }
    manifest_sha = _write_json(out_dir / "manifest.json", manifest)
    manifest["manifest_sha256"] = manifest_sha
    return manifest


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source", default=str(DEFAULT_SOURCE))
    parser.add_argument("--out-dir", default=str(DEFAULT_OUT_DIR))
    parser.add_argument("--blind-rename-seed", type=int, default=None)
    args = parser.parse_args()
    manifest = build(Path(args.source), Path(args.out_dir), blind_seed=args.blind_rename_seed)
    print(json.dumps(manifest, indent=2, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    sys.exit(main())
