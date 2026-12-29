from __future__ import annotations

from datetime import datetime
from typing import Any, Literal
from uuid import UUID

from pydantic import BaseModel, Field, field_validator

from app.knowledge.loader import KnowledgePackError, validate_condition_tree
from app.schemas.common import ORMModel

PrivilegeTier = Literal["ANONYMOUS", "STANDARD_USER", "OPERATOR", "PRIVILEGED_ADMIN"]
RiskSeverity = Literal["Critical", "High", "Medium", "Low"]
RiskConfidence = Literal["VERIFIED", "INFERRED", "NEEDS_CHECK"]
RiskReviewStatus = Literal["PENDING", "CONFIRMED", "MITIGATED", "DISMISSED"]
RiskSourceOrigin = Literal["AUTO_RULE", "AI_ADVISORY", "MANUAL"]
RiskTargetType = Literal["NODE", "FLOW"]
ActorMode = Literal["COMPROMISED", "NEGLIGENT", "MALICIOUS_INSIDER"]


def _validate_tree(value: dict[str, Any]) -> dict[str, Any]:
    try:
        validate_condition_tree(value)
    except KnowledgePackError as exc:
        raise ValueError(str(exc)) from exc
    return value


class RiskCreate(BaseModel):
    target_type: RiskTargetType
    asset_id: UUID | None = None
    flow_id: UUID | None = None
    rule_id: str = Field(min_length=1, max_length=120)
    source_origin: RiskSourceOrigin = "MANUAL"
    sources: list[str] = Field(default_factory=list)
    mitre_tactic: str | None = Field(default=None, max_length=200)
    mitre_technique: str | None = Field(default=None, max_length=120)
    title: str = Field(min_length=1, max_length=300)
    severity: RiskSeverity = "Medium"
    confidence: RiskConfidence = "INFERRED"
    review_status: RiskReviewStatus = "PENDING"
    required_privilege: PrivilegeTier = "ANONYMOUS"
    granted_privilege: PrivilegeTier = "STANDARD_USER"
    condition_tree: dict[str, Any]
    compensating_control: str | None = Field(default=None, max_length=500)
    exploit_action_template: str | None = Field(default=None, max_length=2000)

    @field_validator("condition_tree")
    @classmethod
    def validate_tree(cls, value: dict[str, Any]) -> dict[str, Any]:
        return _validate_tree(value)


class RiskUpdate(BaseModel):
    title: str | None = Field(default=None, min_length=1, max_length=300)
    severity: RiskSeverity | None = None
    confidence: RiskConfidence | None = None
    review_status: RiskReviewStatus | None = None
    required_privilege: PrivilegeTier | None = None
    granted_privilege: PrivilegeTier | None = None
    condition_tree: dict[str, Any] | None = None
    compensating_control: str | None = Field(default=None, max_length=500)
    exploit_action_template: str | None = Field(default=None, max_length=2000)
    sources: list[str] | None = None
    mitre_tactic: str | None = Field(default=None, max_length=200)
    mitre_technique: str | None = Field(default=None, max_length=120)

    @field_validator("condition_tree")
    @classmethod
    def validate_tree(cls, value: dict[str, Any] | None) -> dict[str, Any] | None:
        if value is None:
            return value
        return _validate_tree(value)


class RiskOut(ORMModel):
    risk_id: UUID
    project_id: UUID
    target_type: str
    asset_id: UUID | None
    flow_id: UUID | None
    asset_key: str | None = None
    flow_key: str | None = None
    rule_id: str
    source_origin: str
    sources: list[Any]
    mitre_tactic: str | None
    mitre_technique: str | None
    title: str
    severity: str
    confidence: str
    review_status: str
    required_privilege: str
    granted_privilege: str
    condition_tree: dict[str, Any]
    compensating_control: str | None
    exploit_action_template: str | None
    created_at: datetime
    updated_at: datetime


class RiskAutoGenerateOut(BaseModel):
    created: int
    updated: int
    preserved: int
    skipped: int
    total: int
    risks: list[RiskOut]


class AiEnrichOut(BaseModel):
    created: int
    skipped: int
    dropped: int
    risks: list[RiskOut]


class ScenarioCreate(BaseModel):
    name: str = Field(min_length=1, max_length=160)
    entry_asset_id: UUID
    target_asset_id: UUID | None = None
    actor_mode: ActorMode | None = None
    description: str | None = Field(default=None, max_length=1000)


class ScenarioOut(ORMModel):
    scenario_id: UUID
    project_id: UUID
    name: str
    entry_asset_id: UUID
    entry_asset_key: str | None = None
    target_asset_id: UUID | None
    target_asset_key: str | None = None
    actor_mode: str | None
    description: str | None
    created_by: str
    created_at: datetime
    updated_at: datetime


class WhatIfOverrides(BaseModel):
    exposure_flags: dict[str, dict[str, bool]] = Field(default_factory=dict)
    controls: dict[str, bool] = Field(default_factory=dict)
    patched_finding_ids: list[UUID] = Field(default_factory=list)
    mitigated_risk_ids: list[UUID] = Field(default_factory=list)


class SimulationRunRequest(BaseModel):
    entry_asset_id: UUID
    target_asset_id: UUID | None = None
    actor_mode: ActorMode | None = None
    initial_privilege: PrivilegeTier | None = None
    what_if_overrides: WhatIfOverrides | None = None


class SimulationStepOut(BaseModel):
    step_no: int
    phase: str
    asset_id: str | None
    asset_key: str | None
    flow_id: str | None
    flow_key: str | None
    risk_id: str | None
    mitre_technique: str | None
    status: str
    privilege_before: str
    privilege_after: str
    condition_trace: list[str]
    log_message: str


class SimulationSummaryOut(BaseModel):
    total_steps: int
    exploited_nodes: int
    blocked_nodes: int
    conditional_nodes: int
    peak_privilege: str
    affected_crown_jewels: list[str]
    target_reached: bool | None


class SimulationRunOut(BaseModel):
    entry_asset_id: str
    entry_asset_key: str
    target_asset_id: str | None
    target_asset_key: str | None
    actor_mode: str | None
    initial_privilege: str
    summary: SimulationSummaryOut
    steps: list[SimulationStepOut]
