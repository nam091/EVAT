from __future__ import annotations

from pydantic import BaseModel, ConfigDict, Field, field_validator


class AdSimulateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    entry_object_ids: list[str] = Field(default_factory=list, max_length=500)
    what_if_overrides: dict[str, bool] = Field(default_factory=dict)

    @field_validator("entry_object_ids")
    @classmethod
    def _entry_ids_nonempty(cls, value: list[str]) -> list[str]:
        cleaned: list[str] = []
        for item in value:
            text = str(item).strip()
            if not text:
                raise ValueError("entry_object_ids must not contain empty values")
            if len(text) > 512:
                raise ValueError("entry_object_ids entries must be at most 512 characters")
            cleaned.append(text)
        return cleaned

    @field_validator("what_if_overrides")
    @classmethod
    def _controls_are_known(cls, value: dict[str, bool]) -> dict[str, bool]:
        allowed = {
            "LAPS",
            "PAM_TIERING",
            "MFA",
            "EDR",
            "PROTECTED_USERS",
            "REVOKE_RISKY_ACL",
            "SIEM",
        }
        normalized: dict[str, bool] = {}
        for key, enabled in value.items():
            name = str(key).strip().upper()
            if name not in allowed:
                raise ValueError(f"Unknown AD control: {key}")
            normalized[name] = bool(enabled)
        return normalized
