from __future__ import annotations

from datetime import date, datetime
from typing import Any, Literal
from uuid import UUID

from pydantic import BaseModel, Field, field_validator, model_validator

from app.schemas.common import ORMModel

Severity = Literal["Critical", "High", "Medium", "Low"]
FindingStatus = Literal[
    "OPEN",
    "IN_PROGRESS",
    "READY_FOR_RETEST",
    "NEEDS_CHECK",
    "CLOSED",
    "SUPPRESSED_BY_VEX",
    "PENDING_DECOMMISSION",
    "OBSOLETE",
]
Disposition = Literal["MITIGATE", "ELIMINATE", "TRANSFER", "ACCEPT"]
SacDisposition = Literal["MITIGATE", "ELIMINATE", "TRANSFER"]


class FindingCreate(BaseModel):
    fingerprint: str = Field(pattern=r"^[0-9a-f]{64}$")
    jira_tag: Literal["TM-Design", "VA-CVE", "COMPLIANCE"]
    owner_type: Literal["APP", "INFRA_SIDECAR", "SHARED_BASE"]
    owner_team: str = Field(min_length=1, max_length=120)
    severity: Severity
    title: str = Field(min_length=1, max_length=500)
    rule_id: str | None = Field(default=None, max_length=80)
    target_key: str | None = Field(default=None, max_length=200)
    evidence_summary: str | None = Field(default=None, max_length=4000)
    recommendation: str | None = Field(default=None, max_length=4000)
    va_metadata: dict[str, Any] = Field(default_factory=dict)
    vex_status: str = Field(default="AFFECTED", max_length=40)
    status: FindingStatus = "OPEN"
    disposition: SacDisposition = "MITIGATE"
    affected_asset_keys: list[str] = Field(default_factory=list, max_length=200)
    sac_exploit_notes: str | None = Field(default=None, max_length=20000)
    va_raw_evidence: str | None = Field(default=None, max_length=200000)


class FindingOut(ORMModel):
    finding_id: UUID
    project_id: UUID
    fingerprint: str
    jira_tag: str
    owner_type: str
    owner_team: str
    severity: str
    vex_status: str
    status: str
    disposition: str
    risk_acceptance_review_date: date | None
    external_approver_name: str | None = None
    approval_reference: str | None = None
    jira_issue_key: str | None
    jira_pushed_at: datetime | None
    rule_id: str | None
    target_key: str | None
    title: str
    evidence_summary: str | None
    recommendation: str | None
    va_metadata: dict[str, Any] = Field(default_factory=dict)
    affected_asset_keys: list[str] = Field(default_factory=list)
    sac_exploit_notes: str | None = None
    va_raw_evidence: str | None = None
    created_at: datetime
    updated_at: datetime


class FindingStatusUpdate(BaseModel):
    status: FindingStatus
    note: str | None = Field(default=None, max_length=500)


class FindingDispositionUpdate(BaseModel):
    disposition: SacDisposition


class SacNotesUpdate(BaseModel):
    sac_exploit_notes: str | None = Field(default=None, max_length=20000)
    va_raw_evidence: str | None = Field(default=None, max_length=200000)

    @model_validator(mode="after")
    def at_least_one_field(self) -> "SacNotesUpdate":
        if not self.model_fields_set:
            raise ValueError("Provide sac_exploit_notes and/or va_raw_evidence")
        return self


class RiskAcceptanceRequest(BaseModel):
    review_date: date
    external_approver_name: str = Field(min_length=1, max_length=200)
    approval_reference: str = Field(min_length=1, max_length=500)
    justification: str = Field(min_length=10, max_length=2000)

    @field_validator("external_approver_name", "approval_reference")
    @classmethod
    def not_blank(cls, value: str) -> str:
        cleaned = value.strip()
        if not cleaned:
            raise ValueError("must not be blank")
        return cleaned


class SnapshotOut(ORMModel):
    snapshot_id: UUID
    project_id: UUID
    approved_by: str
    recorded_by: str | None = None
    external_approver_name: str | None = None
    approval_reference: str | None = None
    approved_at: datetime
    review_date: date
    frozen_payload_hash: str
    finding_id: UUID | None


class SnapshotDetailOut(SnapshotOut):
    bundle: dict[str, Any]
    hash_verified: bool
