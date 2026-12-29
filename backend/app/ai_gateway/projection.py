"""Outbound Allowlist Projection: only anonymous IDs + structural enums + boolean flags leave SAC.

The projection is a pure function over assets/flows. It never reads free-text columns
(project name, owner_team, selectors, notes, raw evidence, YAML/annotations) and maps every
value through a strict allowlist so unknown/adversarial values collapse to safe enums.
"""
from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass
from typing import Any, Mapping, Sequence

from app.engines.k8s_analyzer import EXPOSURE_FLAG_KEYS

SCHEMA_VERSION = "sac_ai_outbound_v1"

ROLE_ENUM_BY_ZONE = {
    "INTERNET": "EXTERNAL_USER",
    "EXTERNAL": "EXTERNAL_USER",
    "EDGE": "EDGE_INGRESS",
    "DMZ": "EDGE_INGRESS",
    "INGRESS": "EDGE_INGRESS",
    "APP": "APP_SERVICE",
    "SERVICE": "APP_SERVICE",
    "INTERNAL": "APP_SERVICE",
    "DATA": "DATA_STORE",
    "DB": "DATA_STORE",
    "STORAGE": "DATA_STORE",
}
ZONE_ENUM_BY_ZONE = {
    "INTERNET": "EXTERNAL",
    "EXTERNAL": "EXTERNAL",
    "EDGE": "EDGE",
    "DMZ": "EDGE",
    "INGRESS": "EDGE",
    "APP": "APP",
    "SERVICE": "APP",
    "INTERNAL": "APP",
    "DATA": "DATA",
    "DB": "DATA",
    "STORAGE": "DATA",
}
DATA_CLASS_ENUM = ("PII", "FINANCIAL_TX", "AUTH_TOKEN", "PUBLIC", "INTERNAL")
AUTH_MODE_ENUM = ("JWT", "MTLS", "API_KEY", "OAUTH2", "PUBLIC_AUTH_ENDPOINT", "WEBHOOK_SIGNATURE", "NONE", "OTHER")
OP_TYPE_ENUM = ("MONEY_MUTATION", "PRIVILEGE_CHANGE", "WRITE", "READ_ONLY", "OTHER")
VERIFY_STATE_ENUM = ("UNKNOWN", "VERIFIED_TRUE", "VERIFIED_FALSE")
VERIFY_FIELDS = (
    "idempotency_implemented",
    "object_level_authz_verified",
    "sensitive_logging_masked",
    "rate_limit_and_lockout_verified",
    "webhook_hmac_and_replay_verified",
)


@dataclass(frozen=True)
class ProjectionResult:
    payload: dict[str, Any]
    node_mapping: dict[str, str]
    flow_mapping: dict[str, str]
    payload_sha256: str

    def canonical_json(self) -> str:
        return canonical_payload_json(self.payload)


def _get(obj: Any, key: str, default: Any = None) -> Any:
    if isinstance(obj, Mapping):
        return obj.get(key, default)
    return getattr(obj, key, default)


def _enum(value: Any, allowed: Sequence[str], fallback: str) -> str:
    if isinstance(value, str):
        candidate = value.strip().upper()
        if candidate in allowed:
            return candidate
    return fallback


def _zone_enum(value: Any) -> str:
    if isinstance(value, str):
        return ZONE_ENUM_BY_ZONE.get(value.strip().upper(), "OTHER")
    return "OTHER"


def _role_enum(value: Any) -> str:
    if isinstance(value, str):
        return ROLE_ENUM_BY_ZONE.get(value.strip().upper(), "OTHER")
    return "OTHER"


def _bool(value: Any) -> bool:
    return value is True


def _exposure_flags(raw: Any) -> dict[str, bool]:
    source = raw if isinstance(raw, Mapping) else {}
    return {key: source.get(key) is True for key in EXPOSURE_FLAG_KEYS}


def _data_class(raw: Any) -> list[str]:
    if not isinstance(raw, (list, tuple, set)):
        return []
    values = {item.strip().upper() for item in raw if isinstance(item, str)}
    return sorted(v for v in values if v in DATA_CLASS_ENUM)


def canonical_payload_json(payload: Mapping[str, Any]) -> str:
    return json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


def payload_sha256(payload: Mapping[str, Any]) -> str:
    return hashlib.sha256(canonical_payload_json(payload).encode("utf-8")).hexdigest()


def build_outbound_projection(assets: Sequence[Any], flows: Sequence[Any]) -> ProjectionResult:
    """Deterministically project assets/flows into the outbound allowlist payload.

    Ordering is deterministic by asset_key / flow_key so the payload_sha256 is stable for
    the same project state (required for the pre-flight confirm token).
    """
    sorted_assets = sorted(assets, key=lambda a: str(_get(a, "asset_key", "")))
    node_mapping: dict[str, str] = {}
    asset_key_to_node: dict[str, str] = {}
    nodes: list[dict[str, Any]] = []
    for index, asset in enumerate(sorted_assets, start=1):
        node_id = f"NODE_{index:02d}"
        asset_key = str(_get(asset, "asset_key", ""))
        node_mapping[node_id] = asset_key
        asset_key_to_node[asset_key] = node_id
        nodes.append(
            {
                "node_id": node_id,
                "role_enum": _role_enum(_get(asset, "zone")),
                "zone_enum": _zone_enum(_get(asset, "zone")),
                "exposure_flags": _exposure_flags(_get(asset, "exposure_flags")),
            }
        )

    sorted_flows = sorted(flows, key=lambda f: str(_get(f, "flow_key", "")))
    flow_mapping: dict[str, str] = {}
    projected_flows: list[dict[str, Any]] = []
    for flow in sorted_flows:
        source_key = str(_get(flow, "source_asset_key", ""))
        target_key = str(_get(flow, "target_asset_key", ""))
        if source_key not in asset_key_to_node or target_key not in asset_key_to_node:
            continue
        flow_id = f"FLOW_{len(projected_flows) + 1:02d}"
        flow_mapping[flow_id] = str(_get(flow, "flow_key", ""))
        verification = {
            field: _enum(_get(flow, field), VERIFY_STATE_ENUM, "UNKNOWN") for field in VERIFY_FIELDS
        }
        projected_flows.append(
            {
                "flow_id": flow_id,
                "source_node": asset_key_to_node[source_key],
                "target_node": asset_key_to_node[target_key],
                "data_class": _data_class(_get(flow, "data_class")),
                "auth_mode": _enum(_get(flow, "auth_mode"), AUTH_MODE_ENUM, "OTHER"),
                "op_type": _enum(_get(flow, "op_type"), OP_TYPE_ENUM, "OTHER"),
                "has_object_id_param": _bool(_get(flow, "has_object_id_param")),
                "crosses_trust_boundary": _bool(_get(flow, "crosses_trust_boundary")),
                "verification_states": verification,
            }
        )

    payload: dict[str, Any] = {
        "schema": SCHEMA_VERSION,
        "nodes": nodes,
        "flows": projected_flows,
    }
    return ProjectionResult(
        payload=payload,
        node_mapping=node_mapping,
        flow_mapping=flow_mapping,
        payload_sha256=payload_sha256(payload),
    )
