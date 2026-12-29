from __future__ import annotations

from pydantic import BaseModel, ConfigDict, Field, field_validator


class CloudSimulateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    entry_addresses: list[str] = Field(default_factory=list, max_length=500)
    what_if_overrides: dict[str, bool] = Field(default_factory=dict)

    @field_validator("entry_addresses")
    @classmethod
    def _entry_addresses_nonempty(cls, value: list[str]) -> list[str]:
        cleaned: list[str] = []
        for item in value:
            text = str(item).strip()
            if not text:
                raise ValueError("entry_addresses must not contain empty values")
            if len(text) > 512:
                raise ValueError("entry_addresses entries must be at most 512 characters")
            cleaned.append(text)
        return cleaned

    @field_validator("what_if_overrides")
    @classmethod
    def _controls_are_known(cls, value: dict[str, bool]) -> dict[str, bool]:
        allowed = {
            "RESTRICT_PUBLIC_INGRESS",
            "BLOCK_PUBLIC_STORAGE",
            "LEAST_PRIVILEGE_IAM",
            "ENFORCE_IMDSV2",
            "PRIVATE_SUBNET_ISOLATION",
            "ENFORCE_ENCRYPTION",
            "CLOUD_SIEM_GUARDDUTY",
        }
        normalized: dict[str, bool] = {}
        for key, enabled in value.items():
            name = str(key).strip().upper()
            if name not in allowed:
                raise ValueError(f"Unknown Cloud control: {key}")
            normalized[name] = bool(enabled)
        return normalized
