from __future__ import annotations

import csv
import ipaddress
import json
import re
from typing import Any

import yaml

from app.core.errors import ApiError
from app.engines.acl import ACLRule, detect_shadowed_rules, is_any_any_allow, normalize_network
from app.engines.common import ADMIN_PORTS, slug_token
from app.engines.sanitizer import is_zip_payload, safe_read_zip
from app.engines.stride import evidence_hint_for, map_rule_stride
from app.ingestors.network.cisco import _parse_cisco
from app.ingestors.network.common import (
    ADMIN_SERVICES,
    CLEARTEXT_PROTOCOLS,
    EXTERNAL_NODE_KEY,
    TLS_PORTS,
    NetworkBundle,
    _infer_zone_for_ip,
    _infer_zone_for_network,
    _is_external_name,
    _parse_action,
    _service_label,
    _zone_lookup,
    zone_role,
)
from app.ingestors.network.csv_rules import _parse_csv
from app.ingestors.network.fortigate import _parse_fortigate
from app.ingestors.network.paloalto import _parse_paloalto, _parse_paloalto_xml
from app.ingestors.network.structured import _parse_structured
from app.services.graph_store import IngestWriter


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
            bundle.merge_from(sub)
        return bundle
    text = data.decode("utf-8", errors="replace")
    stripped = text.lstrip()
    if stripped.startswith("<"):
        if lower.endswith(".xml") or any(token in stripped[:4000].lower() for token in ("<config", "<security", "<rulebase", "<rules", "<devices")):
            return _parse_paloalto_xml(stripped, filename)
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
    for warning in bundle.warnings:
        writer.add_warning(str(warning.get("code") or "UNRESOLVED_OBJECT"), str(warning.get("message") or ""))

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
        "unresolved_objects": sum(1 for w in bundle.warnings if w.get("code") == "UNRESOLVED_OBJECT"),
    }
