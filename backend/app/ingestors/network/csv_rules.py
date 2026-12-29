from __future__ import annotations

import csv
import io
import json
from typing import Any

from app.core.errors import ApiError
from app.engines.acl import ACLRule, normalize_network, parse_port_spec
from app.ingestors.network.common import NetworkBundle, _is_external_name, _parse_action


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