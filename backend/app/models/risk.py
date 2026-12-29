from __future__ import annotations

import uuid
from datetime import datetime
from typing import Any

from sqlalchemy import CheckConstraint, ForeignKeyConstraint, Text, UniqueConstraint, func, text
from sqlalchemy.dialects.postgresql import JSONB, UUID
from sqlalchemy.orm import Mapped, mapped_column

from app.models.base import Base, TimestampMixin

PRIVILEGE_TIERS = ("ANONYMOUS", "STANDARD_USER", "OPERATOR", "PRIVILEGED_ADMIN")
RISK_TARGET_TYPES = ("NODE", "FLOW")
RISK_SOURCE_ORIGINS = ("AUTO_RULE", "AI_ADVISORY", "MANUAL")
RISK_CONFIDENCES = ("VERIFIED", "INFERRED", "NEEDS_CHECK")
RISK_REVIEW_STATUSES = ("PENDING", "CONFIRMED", "MITIGATED", "DISMISSED")
ACTOR_MODES = ("COMPROMISED", "NEGLIGENT", "MALICIOUS_INSIDER")


class DiagramRisk(TimestampMixin, Base):
    __tablename__ = "diagram_risks"
    __table_args__ = (
        ForeignKeyConstraint(
            ["tenant_id", "project_id"],
            ["projects.tenant_id", "projects.project_id"],
            name="fk_diagram_risks_project",
            ondelete="CASCADE",
        ),
        ForeignKeyConstraint(
            ["project_id", "asset_id"],
            ["assets.project_id", "assets.asset_id"],
            name="fk_diagram_risks_asset",
            ondelete="CASCADE",
        ),
        ForeignKeyConstraint(
            ["project_id", "flow_id"],
            ["flows.project_id", "flows.flow_id"],
            name="fk_diagram_risks_flow",
            ondelete="CASCADE",
        ),
        CheckConstraint("target_type IN ('NODE','FLOW')", name="target_type_valid"),
        CheckConstraint(
            "(target_type = 'NODE' AND asset_id IS NOT NULL AND flow_id IS NULL) "
            "OR (target_type = 'FLOW' AND flow_id IS NOT NULL AND asset_id IS NULL)",
            name="target_exclusive",
        ),
        CheckConstraint("source_origin IN ('AUTO_RULE','AI_ADVISORY','MANUAL')", name="source_origin_valid"),
        CheckConstraint("severity IN ('Critical','High','Medium','Low')", name="severity_valid"),
        CheckConstraint("confidence IN ('VERIFIED','INFERRED','NEEDS_CHECK')", name="confidence_valid"),
        CheckConstraint("review_status IN ('PENDING','CONFIRMED','MITIGATED','DISMISSED')", name="review_status_valid"),
        CheckConstraint(
            "required_privilege IN ('ANONYMOUS','STANDARD_USER','OPERATOR','PRIVILEGED_ADMIN')",
            name="required_privilege_valid",
        ),
        CheckConstraint(
            "granted_privilege IN ('ANONYMOUS','STANDARD_USER','OPERATOR','PRIVILEGED_ADMIN')",
            name="granted_privilege_valid",
        ),
        CheckConstraint("jsonb_typeof(sources) = 'array'", name="sources_array"),
        CheckConstraint("jsonb_typeof(condition_tree) = 'object'", name="condition_object"),
    )

    risk_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), primary_key=True, server_default=text("gen_random_uuid()")
    )
    tenant_id: Mapped[str] = mapped_column(Text, nullable=False)
    project_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), nullable=False)
    target_type: Mapped[str] = mapped_column(Text, nullable=False)
    asset_id: Mapped[uuid.UUID | None] = mapped_column(UUID(as_uuid=True), nullable=True)
    flow_id: Mapped[uuid.UUID | None] = mapped_column(UUID(as_uuid=True), nullable=True)
    rule_id: Mapped[str] = mapped_column(Text, nullable=False)
    source_origin: Mapped[str] = mapped_column(Text, nullable=False, server_default=text("'AUTO_RULE'"))
    sources: Mapped[list[Any]] = mapped_column(JSONB, nullable=False, server_default=text("'[]'::jsonb"))
    mitre_tactic: Mapped[str | None] = mapped_column(Text, nullable=True)
    mitre_technique: Mapped[str | None] = mapped_column(Text, nullable=True)
    title: Mapped[str] = mapped_column(Text, nullable=False)
    severity: Mapped[str] = mapped_column(Text, nullable=False)
    confidence: Mapped[str] = mapped_column(Text, nullable=False, server_default=text("'INFERRED'"))
    review_status: Mapped[str] = mapped_column(Text, nullable=False, server_default=text("'PENDING'"))
    required_privilege: Mapped[str] = mapped_column(Text, nullable=False, server_default=text("'ANONYMOUS'"))
    granted_privilege: Mapped[str] = mapped_column(Text, nullable=False, server_default=text("'STANDARD_USER'"))
    condition_tree: Mapped[dict[str, Any]] = mapped_column(
        JSONB, nullable=False, server_default=text("'{\"op\":\"AND\",\"children\":[]}'::jsonb")
    )
    compensating_control: Mapped[str | None] = mapped_column(Text, nullable=True)
    exploit_action_template: Mapped[str | None] = mapped_column(Text, nullable=True)


class AttackScenario(TimestampMixin, Base):
    __tablename__ = "attack_scenarios"
    __table_args__ = (
        ForeignKeyConstraint(
            ["tenant_id", "project_id"],
            ["projects.tenant_id", "projects.project_id"],
            name="fk_attack_scenarios_project",
            ondelete="CASCADE",
        ),
        ForeignKeyConstraint(
            ["project_id", "entry_asset_id"],
            ["assets.project_id", "assets.asset_id"],
            name="fk_attack_scenarios_entry",
            ondelete="CASCADE",
        ),
        ForeignKeyConstraint(
            ["project_id", "target_asset_id"],
            ["assets.project_id", "assets.asset_id"],
            name="fk_attack_scenarios_target",
            ondelete="CASCADE",
        ),
        UniqueConstraint("project_id", "name", name="uq_attack_scenarios_project_name"),
        CheckConstraint(
            "actor_mode IS NULL OR actor_mode IN ('COMPROMISED','NEGLIGENT','MALICIOUS_INSIDER')",
            name="actor_mode_valid",
        ),
    )

    scenario_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), primary_key=True, server_default=text("gen_random_uuid()")
    )
    tenant_id: Mapped[str] = mapped_column(Text, nullable=False)
    project_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), nullable=False)
    name: Mapped[str] = mapped_column(Text, nullable=False)
    entry_asset_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), nullable=False)
    target_asset_id: Mapped[uuid.UUID | None] = mapped_column(UUID(as_uuid=True), nullable=True)
    actor_mode: Mapped[str | None] = mapped_column(Text, nullable=True)
    description: Mapped[str | None] = mapped_column(Text, nullable=True)
    created_by: Mapped[str] = mapped_column(Text, nullable=False)
    created_at: Mapped[datetime] = mapped_column(server_default=func.now(), nullable=False)
    updated_at: Mapped[datetime] = mapped_column(server_default=func.now(), nullable=False)
