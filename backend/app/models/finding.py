from __future__ import annotations

import uuid
from datetime import date, datetime

from typing import Any

from sqlalchemy import CheckConstraint, Date, ForeignKey, ForeignKeyConstraint, LargeBinary, Text, UniqueConstraint, func, text
from sqlalchemy.dialects.postgresql import JSONB, UUID
from sqlalchemy.orm import Mapped, mapped_column

from app.models.base import Base, TimestampMixin

FINDING_STATUSES = (
    "OPEN",
    "IN_PROGRESS",
    "READY_FOR_RETEST",
    "NEEDS_CHECK",
    "CLOSED",
    "SUPPRESSED_BY_VEX",
    "PENDING_DECOMMISSION",
    "OBSOLETE",
)
DISPOSITIONS = ("MITIGATE", "ELIMINATE", "TRANSFER", "ACCEPT")
DEV_ALLOWED_STATUSES = ("OPEN", "IN_PROGRESS", "READY_FOR_RETEST")


class Finding(TimestampMixin, Base):
    __tablename__ = "findings"
    __table_args__ = (
        UniqueConstraint("project_id", "fingerprint", name="uq_findings_project_fingerprint"),
        UniqueConstraint("project_id", "finding_id", name="uq_findings_project_finding_id"),
        ForeignKeyConstraint(
            ["tenant_id", "project_id"],
            ["projects.tenant_id", "projects.project_id"],
            name="fk_findings_project",
            ondelete="CASCADE",
        ),
        CheckConstraint("fingerprint ~ '^[0-9a-f]{64}$'", name="fingerprint_sha256_hex"),
        CheckConstraint("jira_tag IN ('TM-Design','VA-CVE','COMPLIANCE')", name="jira_tag_valid"),
        CheckConstraint("owner_type IN ('APP','INFRA_SIDECAR','SHARED_BASE')", name="owner_type_valid"),
        CheckConstraint("severity IN ('Critical','High','Medium','Low')", name="severity_valid"),
        CheckConstraint(
            "status IN ('OPEN','IN_PROGRESS','READY_FOR_RETEST','NEEDS_CHECK','CLOSED','SUPPRESSED_BY_VEX','PENDING_DECOMMISSION','OBSOLETE')",
            name="status_valid",
        ),
        CheckConstraint("jsonb_typeof(va_metadata) = 'object'", name="va_metadata_object"),
        CheckConstraint("disposition IN ('MITIGATE','ELIMINATE','TRANSFER','ACCEPT')", name="disposition_valid"),
        CheckConstraint(
            "disposition <> 'ACCEPT' OR (risk_acceptance_review_date IS NOT NULL "
            "AND external_approver_name IS NOT NULL AND length(trim(external_approver_name)) > 0 "
            "AND approval_reference IS NOT NULL AND length(trim(approval_reference)) > 0)",
            name="accept_requires_approval_fields",
        ),
    )

    finding_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True)
    tenant_id: Mapped[str] = mapped_column(Text, nullable=False)
    project_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), nullable=False)
    fingerprint: Mapped[str] = mapped_column(Text, nullable=False)
    jira_tag: Mapped[str] = mapped_column(Text, nullable=False)
    owner_type: Mapped[str] = mapped_column(Text, nullable=False)
    owner_team: Mapped[str] = mapped_column(Text, nullable=False)
    severity: Mapped[str] = mapped_column(Text, nullable=False)
    vex_status: Mapped[str] = mapped_column(Text, nullable=False, server_default=text("'AFFECTED'"))
    status: Mapped[str] = mapped_column(Text, nullable=False, server_default=text("'OPEN'"))
    disposition: Mapped[str] = mapped_column(Text, nullable=False, server_default=text("'MITIGATE'"))
    risk_acceptance_review_date: Mapped[date | None] = mapped_column(Date, nullable=True)
    external_approver_name: Mapped[str | None] = mapped_column(Text, nullable=True)
    approval_reference: Mapped[str | None] = mapped_column(Text, nullable=True)
    jira_issue_key: Mapped[str | None] = mapped_column(Text, nullable=True)
    sac_exploit_notes_enc: Mapped[bytes | None] = mapped_column(LargeBinary, nullable=True)
    va_raw_evidence_enc: Mapped[bytes | None] = mapped_column(LargeBinary, nullable=True)
    dek_wrapped: Mapped[bytes | None] = mapped_column(LargeBinary, nullable=True)
    rule_id: Mapped[str | None] = mapped_column(Text, nullable=True)
    target_key: Mapped[str | None] = mapped_column(Text, nullable=True)
    title: Mapped[str] = mapped_column(Text, nullable=False)
    evidence_summary: Mapped[str | None] = mapped_column(Text, nullable=True)
    recommendation: Mapped[str | None] = mapped_column(Text, nullable=True)
    va_metadata: Mapped[dict[str, Any]] = mapped_column(JSONB, nullable=False, server_default=text("'{}'::jsonb"))
    jira_pushed_at: Mapped[datetime | None] = mapped_column(nullable=True)
    created_at: Mapped[datetime] = mapped_column(server_default=func.now(), nullable=False)
    updated_at: Mapped[datetime] = mapped_column(server_default=func.now(), nullable=False)


class FindingAffectedAsset(Base):
    __tablename__ = "finding_affected_assets"
    __table_args__ = (
        ForeignKeyConstraint(
            ["tenant_id", "project_id"],
            ["projects.tenant_id", "projects.project_id"],
            name="fk_faa_project",
            ondelete="CASCADE",
        ),
        ForeignKeyConstraint(
            ["project_id", "finding_id"],
            ["findings.project_id", "findings.finding_id"],
            name="fk_faa_finding",
            ondelete="CASCADE",
        ),
        ForeignKeyConstraint(
            ["project_id", "asset_id"],
            ["assets.project_id", "assets.asset_id"],
            name="fk_faa_asset",
            ondelete="CASCADE",
        ),
    )

    finding_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True)
    asset_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True)
    tenant_id: Mapped[str] = mapped_column(Text, nullable=False)
    project_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), nullable=False)
