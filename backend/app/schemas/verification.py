from __future__ import annotations

from datetime import datetime
from typing import Any, Literal
from uuid import UUID

from pydantic import BaseModel, Field, field_validator, model_validator

from app.engines.verification_engine import validate_verification_payload
from app.schemas.common import ORMModel

VerificationSourceDomain = Literal["VA", "NETWORK", "AD", "CLOUD", "K8S"]
VerificationStatus = Literal[
    "UNVERIFIED",
    "CONFIRMED",
    "MITIGATED_BY_CONTROL",
    "FALSE_POSITIVE",
    "NOT_APPLICABLE",
]
CompensatingControlType = Literal[
    "PERIMETER_FIREWALL",
    "WAF",
    "K8S_NETWORK_POLICY",
    "MTLS_AUTH",
    "INTERNAL_ONLY",
    "SEGMENTATION",
    "OTHER",
]
VerificationSeverity = Literal["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]
EffectiveExposure = Literal["PUBLIC", "FILTERED_INTERNAL", "INTERNAL", "ISOLATED", "NOT_APPLICABLE"]


class VerificationUpsert(BaseModel):
    source_domain: VerificationSourceDomain
    finding_ref_id: str = Field(min_length=1, max_length=500)
    original_severity: VerificationSeverity
    verification_status: VerificationStatus = "UNVERIFIED"
    compensating_control_type: CompensatingControlType | None = None
    evidence_note: str = Field(default="", max_length=4000)
    evidence_ref: str | None = Field(default=None, max_length=2000)
    finding_context: dict[str, Any] = Field(default_factory=dict)

    @field_validator(
        "source_domain",
        "original_severity",
        "verification_status",
        "compensating_control_type",
        mode="before",
    )
    @classmethod
    def uppercase_enums(cls, value: Any) -> Any:
        if value is None:
            return None
        if isinstance(value, str):
            cleaned = value.strip().upper()
            return cleaned or None
        return value

    @field_validator("finding_ref_id")
    @classmethod
    def strip_ref(cls, value: str) -> str:
        cleaned = value.strip()
        if not cleaned:
            raise ValueError("finding_ref_id must not be blank")
        return cleaned

    @field_validator("evidence_note")
    @classmethod
    def strip_note(cls, value: str) -> str:
        return (value or "").strip()

    @field_validator("evidence_ref")
    @classmethod
    def strip_evidence_ref(cls, value: str | None) -> str | None:
        if value is None:
            return None
        cleaned = value.strip()
        return cleaned or None

    @model_validator(mode="after")
    def validate_business_rules(self) -> "VerificationUpsert":
        validate_verification_payload(
            source_domain=self.source_domain,
            finding_ref_id=self.finding_ref_id,
            original_severity=self.original_severity,
            verification_status=self.verification_status,
            compensating_control_type=self.compensating_control_type,
            evidence_note=self.evidence_note,
            evidence_ref=self.evidence_ref,
        )
        return self


class VerificationUpdate(BaseModel):
    source_domain: VerificationSourceDomain | None = None
    finding_ref_id: str | None = Field(default=None, min_length=1, max_length=500)
    original_severity: VerificationSeverity | None = None
    verification_status: VerificationStatus | None = None
    compensating_control_type: CompensatingControlType | None = None
    evidence_note: str | None = Field(default=None, max_length=4000)
    evidence_ref: str | None = Field(default=None, max_length=2000)
    finding_context: dict[str, Any] | None = None

    @field_validator(
        "source_domain",
        "original_severity",
        "verification_status",
        "compensating_control_type",
        mode="before",
    )
    @classmethod
    def uppercase_enums(cls, value: Any) -> Any:
        if value is None:
            return None
        if isinstance(value, str):
            cleaned = value.strip().upper()
            return cleaned or None
        return value

    @field_validator("finding_ref_id")
    @classmethod
    def strip_ref(cls, value: str | None) -> str | None:
        if value is None:
            return None
        cleaned = value.strip()
        if not cleaned:
            raise ValueError("finding_ref_id must not be blank")
        return cleaned

    @field_validator("evidence_note")
    @classmethod
    def strip_note(cls, value: str | None) -> str | None:
        if value is None:
            return None
        return value.strip()

    @field_validator("evidence_ref")
    @classmethod
    def strip_evidence_ref(cls, value: str | None) -> str | None:
        if value is None:
            return None
        cleaned = value.strip()
        return cleaned or None


class VerificationOut(ORMModel):
    id: UUID
    verification_id: UUID
    tenant_id: str
    project_id: UUID
    source_domain: str
    finding_ref_id: str
    original_severity: str
    verification_status: str
    compensating_control_type: str | None
    evidence_note: str
    evidence_ref: str | None
    residual_severity: str
    effective_exposure: str
    lateral_movement_warning: bool
    verified_by: str | None
    verified_at: datetime | None
    created_at: datetime
    updated_at: datetime


class VerificationSummaryOut(BaseModel):
    total: int = 0
    by_status: dict[str, int] = Field(default_factory=dict)
    by_source_domain: dict[str, int] = Field(default_factory=dict)
    by_residual_severity: dict[str, int] = Field(default_factory=dict)
    by_effective_exposure: dict[str, int] = Field(default_factory=dict)
    lateral_movement_warnings: int = 0
