"""Backend component catalog + immutable 4-tier privilege model for People nodes."""
from __future__ import annotations

from typing import Any, Mapping

PEOPLE_COMPONENT_TYPE = "people_actor"
COMPONENT_TYPES = (
    "people_actor",
    "external_user",
    "client_app",
    "external_saas",
    "firewall",
    "waf_proxy",
    "load_balancer",
    "ingress_gateway",
    "bastion_vpn",
    "web_app",
    "service_api",
    "k8s_workload",
    "sidecar_worker",
    "vm_host",
    "database",
    "cache",
    "message_queue",
    "storage_nas",
    "identity_sso",
    "vault_kms",
    "siem_logging",
)

PRIVILEGE_TIERS = ("ANONYMOUS", "STANDARD_USER", "OPERATOR", "PRIVILEGED_ADMIN")
PRIVILEGE_RANK = {tier: index for index, tier in enumerate(PRIVILEGE_TIERS)}
IDENTITY_CONTROL_FLAGS = ("has_mfa", "has_pam_jit", "endpoint_edr")
ACTOR_MODES = ("COMPROMISED", "NEGLIGENT", "MALICIOUS_INSIDER")


def normalize_privilege_tier(value: Any, default: str = "STANDARD_USER") -> str:
    if isinstance(value, str):
        candidate = value.strip().upper()
        if candidate in PRIVILEGE_RANK:
            return candidate
    return default


def privilege_rank(value: Any) -> int:
    return PRIVILEGE_RANK.get(normalize_privilege_tier(value, "ANONYMOUS"), 0)


def max_privilege(left: str, right: str) -> str:
    return left if privilege_rank(left) >= privilege_rank(right) else normalize_privilege_tier(right, left)


def _selectors(asset: Any) -> Mapping[str, Any]:
    raw = asset.get("selectors") if isinstance(asset, Mapping) else getattr(asset, "selectors", None)
    return raw if isinstance(raw, Mapping) else {}


def _flags(asset: Any) -> Mapping[str, Any]:
    raw = asset.get("exposure_flags") if isinstance(asset, Mapping) else getattr(asset, "exposure_flags", None)
    return raw if isinstance(raw, Mapping) else {}


def _zone(asset: Any) -> str:
    raw = asset.get("zone") if isinstance(asset, Mapping) else getattr(asset, "zone", None)
    return str(raw or "APP").strip().upper()


def asset_component_type(asset: Any) -> str | None:
    selectors = _selectors(asset)
    explicit = selectors.get("component_type")
    if isinstance(explicit, str) and explicit.strip():
        return explicit.strip()
    if selectors.get("privilege_tier") is not None or selectors.get("actor_label") is not None:
        return PEOPLE_COMPONENT_TYPE
    return None


def asset_privilege_tier(asset: Any) -> str:
    selectors = _selectors(asset)
    if selectors.get("privilege_tier") is not None:
        return normalize_privilege_tier(selectors.get("privilege_tier"))
    if asset_component_type(asset) == PEOPLE_COMPONENT_TYPE:
        return "STANDARD_USER"
    if _zone(asset) == "EXTERNAL":
        return "ANONYMOUS"
    return "STANDARD_USER"


def asset_actor_label(asset: Any) -> str:
    selectors = _selectors(asset)
    label = selectors.get("actor_label")
    if isinstance(label, str) and label.strip():
        return label.strip()
    key = asset.get("asset_key") if isinstance(asset, Mapping) else getattr(asset, "asset_key", "")
    return str(key or "")


def asset_identity_controls(asset: Any) -> dict[str, bool]:
    flags = _flags(asset)
    return {key: flags.get(key) is True for key in IDENTITY_CONTROL_FLAGS}


def is_people_asset(asset: Any) -> bool:
    return asset_component_type(asset) == PEOPLE_COMPONENT_TYPE
