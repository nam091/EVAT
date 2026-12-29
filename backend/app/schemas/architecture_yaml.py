from __future__ import annotations

from typing import Any, Literal

from pydantic import BaseModel, Field, field_validator, model_validator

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
COMPONENT_TYPE_ALIASES = {
    "people": "people_actor",
    "actor": "people_actor",
    "user_account": "people_actor",
    "external_entity": "external_user",
    "firewall_waf": "firewall",
    "service_workload": "service_api",
    "data_store": "database",
    "identity_auth": "identity_sso",
}
ZONES = ("EXTERNAL", "DMZ", "APP", "DATA")
LIFECYCLES = ("ACTIVE", "PENDING_DECOMMISSION", "OBSOLETE")
PRIVILEGE_TIERS = ("ANONYMOUS", "STANDARD_USER", "OPERATOR", "PRIVILEGED_ADMIN")
AUTH_MODES = ("JWT", "MTLS", "API_KEY", "OAUTH2", "PUBLIC_AUTH_ENDPOINT", "WEBHOOK_SIGNATURE", "NONE")
DATA_CLASSES = ("PII", "FINANCIAL_TX", "AUTH_TOKEN", "PUBLIC", "INTERNAL")
OP_TYPES = ("MONEY_MUTATION", "PRIVILEGE_CHANGE", "WRITE", "READ_ONLY")

Zone = Literal["EXTERNAL", "DMZ", "APP", "DATA"]
Lifecycle = Literal["ACTIVE", "PENDING_DECOMMISSION", "OBSOLETE"]
PrivilegeTier = Literal["ANONYMOUS", "STANDARD_USER", "OPERATOR", "PRIVILEGED_ADMIN"]
AuthMode = Literal["JWT", "MTLS", "API_KEY", "OAUTH2", "PUBLIC_AUTH_ENDPOINT", "WEBHOOK_SIGNATURE", "NONE"]
DataClass = Literal["PII", "FINANCIAL_TX", "AUTH_TOKEN", "PUBLIC", "INTERNAL"]
OpType = Literal["MONEY_MUTATION", "PRIVILEGE_CHANGE", "WRITE", "READ_ONLY"]


def _upper(value: Any) -> Any:
    return value.strip().upper() if isinstance(value, str) else value


class ArchitectureAsset(BaseModel):
    asset_key: str = Field(pattern=r"^[a-z0-9-]+$", max_length=100)
    name: str | None = Field(default=None, max_length=120)
    zone: Zone
    component_type: str
    owner_team: str = Field(min_length=1, max_length=120)
    lifecycle: Lifecycle = "ACTIVE"
    privilege_tier: PrivilegeTier | None = None
    actor_label: str | None = Field(default=None, max_length=120)
    exposure_flags: dict[str, bool] = Field(default_factory=dict)
    selectors: dict[str, Any] = Field(default_factory=dict)

    @field_validator("zone", mode="before")
    @classmethod
    def _normalize_zone(cls, value: Any) -> Any:
        return _upper(value)

    @field_validator("lifecycle", mode="before")
    @classmethod
    def _normalize_lifecycle(cls, value: Any) -> Any:
        return _upper(value)

    @field_validator("privilege_tier", mode="before")
    @classmethod
    def _normalize_privilege(cls, value: Any) -> Any:
        return _upper(value) if value is not None else None

    @field_validator("component_type", mode="before")
    @classmethod
    def _normalize_component_type(cls, value: Any) -> Any:
        if not isinstance(value, str):
            raise ValueError("component_type must be a string")
        normalized = value.strip().lower()
        normalized = COMPONENT_TYPE_ALIASES.get(normalized, normalized)
        if normalized not in COMPONENT_TYPES:
            raise ValueError(f"component_type must be one of: {', '.join(COMPONENT_TYPES)}")
        return normalized

    @field_validator("exposure_flags")
    @classmethod
    def _validate_flags(cls, value: dict[str, bool]) -> dict[str, bool]:
        if len(value) > 50:
            raise ValueError("exposure_flags supports at most 50 flags")
        for key in value:
            if not isinstance(key, str) or not key or len(key) > 80 or not all(ch.islower() or ch.isdigit() or ch == "_" for ch in key):
                raise ValueError(f"invalid exposure flag key: {key!r}")
            if key == "_flag_sources":
                raise ValueError("_flag_sources is server-owned and cannot be supplied in YAML")
        return value

    @field_validator("selectors")
    @classmethod
    def _validate_selectors(cls, value: dict[str, Any]) -> dict[str, Any]:
        if len(value) > 100:
            raise ValueError("selectors supports at most 100 keys")
        return value

    @model_validator(mode="after")
    def _validate_people_fields(self) -> "ArchitectureAsset":
        if self.component_type != "people_actor" and (self.privilege_tier is not None or self.actor_label is not None):
            raise ValueError("privilege_tier and actor_label are only valid for component_type people_actor")
        if self.component_type == "people_actor" and self.privilege_tier is None:
            self.privilege_tier = "STANDARD_USER"
        return self


class ArchitectureFlow(BaseModel):
    source: str = Field(pattern=r"^[a-z0-9-]+$", max_length=100)
    target: str = Field(pattern=r"^[a-z0-9-]+$", max_length=100)
    protocol: str = Field(pattern=r"^[a-z0-9-]+$", max_length=40)
    port: int | None = Field(default=None, ge=1, le=65535)
    auth_mode: AuthMode
    data_classification: list[DataClass] = Field(default_factory=list)
    verified: bool | None = None
    op_type: OpType | None = None
    has_object_id_param: bool | None = None

    @field_validator("source", "target", "protocol", mode="before")
    @classmethod
    def _normalize_key(cls, value: Any) -> Any:
        return value.strip().lower() if isinstance(value, str) else value

    @field_validator("auth_mode", mode="before")
    @classmethod
    def _normalize_auth_mode(cls, value: Any) -> Any:
        return _upper(value)

    @field_validator("op_type", mode="before")
    @classmethod
    def _normalize_op_type(cls, value: Any) -> Any:
        return _upper(value) if value is not None else None

    @field_validator("data_classification", mode="before")
    @classmethod
    def _normalize_data_class(cls, value: Any) -> Any:
        if value is None:
            return []
        if isinstance(value, str):
            value = [value]
        if not isinstance(value, list):
            raise ValueError("data_classification must be a list or string")
        return [_upper(item) for item in value]

    @field_validator("verified", mode="before")
    @classmethod
    def _normalize_verified(cls, value: Any) -> Any:
        if value is None:
            return None
        if isinstance(value, bool):
            return value
        if isinstance(value, str):
            normalized = value.strip().upper()
            if normalized in ("TRUE", "YES", "VERIFIED_TRUE"):
                return True
            if normalized in ("FALSE", "NO", "VERIFIED_FALSE"):
                return False
            if normalized in ("", "UNKNOWN"):
                return None
        raise ValueError("verified must be a boolean or VERIFIED_TRUE/VERIFIED_FALSE/UNKNOWN")

    @property
    def flow_key(self) -> str:
        return f"{self.source}->{self.target}:{self.protocol}"


class ArchitectureYaml(BaseModel):
    version: str
    assets: list[ArchitectureAsset] = Field(default_factory=list, max_length=500)
    flows: list[ArchitectureFlow] = Field(default_factory=list, max_length=2000)

    @field_validator("version", mode="before")
    @classmethod
    def _validate_version(cls, value: Any) -> str:
        if isinstance(value, int):
            value = str(value)
        if not isinstance(value, str) or value.strip() != "1":
            raise ValueError('version must be "1"')
        return "1"

    @model_validator(mode="after")
    def _validate_unique_keys(self) -> "ArchitectureYaml":
        asset_keys: set[str] = set()
        for asset in self.assets:
            if asset.asset_key in asset_keys:
                raise ValueError(f"duplicate asset_key in YAML: {asset.asset_key}")
            asset_keys.add(asset.asset_key)
        flow_keys: set[str] = set()
        for flow in self.flows:
            key = flow.flow_key
            if key in flow_keys:
                raise ValueError(f"duplicate flow_key in YAML: {key}")
            flow_keys.add(key)
        return self
