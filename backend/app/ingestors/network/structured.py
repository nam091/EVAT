from __future__ import annotations

import json
from typing import Any

from app.core.errors import ApiError
from app.engines.acl import ACLRule, parse_port_spec
from app.ingestors.network.common import (
    NetworkBundle,
    _is_external_name,
    _network_from_ip_mask,
    _parse_action,
)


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