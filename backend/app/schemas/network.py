from __future__ import annotations

from pydantic import BaseModel, ConfigDict, Field, field_validator

NETWORK_CONTROL_NAMES = {
    "BLOCK_ANY_ANY_RULES",
    "RESTRICT_WAN_MGMT_PORTS",
    "ENFORCE_INTER_VLAN_SEGMENTATION",
    "ISOLATE_MGMT_OOB_VLAN",
    "DISABLE_LEGACY_MGMT_PROTO",
    "ENFORCE_VPN_IKEV2_MFA",
    "NETFLOW_SIEM",
}


class NetworkSimulateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    entry_keys: list[str] = Field(default_factory=list, max_length=500)
    entry_nodes: list[str] = Field(default_factory=list, max_length=500)
    what_if_overrides: dict[str, bool] = Field(default_factory=dict)

    @field_validator("entry_keys", "entry_nodes")
    @classmethod
    def _entries_nonempty(cls, value: list[str]) -> list[str]:
        cleaned: list[str] = []
        for item in value:
            text = str(item).strip()
            if not text:
                raise ValueError("entry keys must not contain empty values")
            if len(text) > 512:
                raise ValueError("entry keys must be at most 512 characters")
            cleaned.append(text)
        return cleaned

    @field_validator("what_if_overrides")
    @classmethod
    def _controls_are_known(cls, value: dict[str, bool]) -> dict[str, bool]:
        normalized: dict[str, bool] = {}
        for key, enabled in value.items():
            name = str(key).strip().upper()
            if name not in NETWORK_CONTROL_NAMES:
                raise ValueError(f"Unknown Network control: {key}")
            normalized[name] = bool(enabled)
        return normalized
