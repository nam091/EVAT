from __future__ import annotations

import uuid
from datetime import datetime
from typing import Any

from sqlalchemy import Boolean, CheckConstraint, DateTime, ForeignKeyConstraint, Index, Text, UniqueConstraint, text
from sqlalchemy.dialects.postgresql import UUID
from sqlalchemy.orm import Mapped, mapped_column

from app.models.base import Base, TimestampMixin

VERIFICATION_SOURCE_DOMAINS = ("VA", "NETWORK", "AD", "CLOUD", "K8S")
VERIFICATION_STATUSES = (
    "UNVERIFIED",
    "CONFIRMED",
    "MITIGATED_BY_CONTROL",
    "FALSE_POSITIVE",
    "NOT_APPLICABLE",
)
COMPENSATING_CONTROL_TYPES = (
    "PERIMETER_FIREWALL",
    "WAF",
    "K8S_NETWORK_POLICY",
    "MTLS_AUTH",
    "INTERNAL_ONLY",
    "SEGMENTATION",
    "OTHER",
)
VERIFICATION_SEVERITIES = ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO")
EFFECTIVE_EXPOSURES = ("PUBLIC", "FILTERED_INTERNAL", "INTERNAL", "ISOLATED", "NOT_APPLICABLE")


class FindingVerification(TimestampMixin, Base):
    __tablename__ = "finding_verifications"
    __table_args__ = (
        ForeignKeyConstraint(
            ["tenant_id", "project_id"],
            ["projects.tenant_id", "projects.project_id"],
            name="fk_finding_verifications_project",
            ondelete="CASCADE",
        ),
        UniqueConstraint(
            "project_id",
            "source_domain",
            "finding_ref_id",
            name="uq_finding_verifications_project_ref",
        ),
        CheckConstraint(
            "source_domain IN ('VA','NETWORK','AD','CLOUD','K8S')",
            name="source_domain_valid",
        ),
        CheckConstraint(
            "verification_status IN ('UNVERIFIED','CONFIRMED','MITIGATED_BY_CONTROL','FALSE_POSITIVE','NOT_APPLICABLE')",
            name="verification_status_valid",
        ),
        CheckConstraint(
            "compensating_control_type IS NULL OR compensating_control_type IN "
            "('PERIMETER_FIREWALL','WAF','K8S_NETWORK_POLICY','MTLS_AUTH','INTERNAL_ONLY','SEGMENTATION','OTHER')",
            name="compensating_control_type_valid",
        ),
        CheckConstraint(
            "original_severity IN ('CRITICAL','HIGH','MEDIUM','LOW','INFO')",
            name="original_severity_valid",
        ),
        CheckConstraint(
            "residual_severity IN ('CRITICAL','HIGH','MEDIUM','LOW','INFO')",
            name="residual_severity_valid",
        ),
        CheckConstraint(
            "effective_exposure IN ('PUBLIC','FILTERED_INTERNAL','INTERNAL','ISOLATED','NOT_APPLICABLE')",
            name="effective_exposure_valid",
        ),
        CheckConstraint("length(trim(finding_ref_id)) > 0", name="finding_ref_nonempty"),
        CheckConstraint(
            "verification_status NOT IN ('MITIGATED_BY_CONTROL','FALSE_POSITIVE') OR length(trim(evidence_note)) > 0",
            name="evidence_required_for_verified_claim",
        ),
        CheckConstraint(
            "verification_status <> 'MITIGATED_BY_CONTROL' OR compensating_control_type IS NOT NULL",
            name="control_required_for_mitigation",
        ),
        Index("ix_finding_verifications_tenant_project", "tenant_id", "project_id"),
        Index("ix_finding_verifications_project_domain", "project_id", "source_domain"),
        Index("ix_finding_verifications_project_status", "project_id", "verification_status"),
        Index("ix_finding_verifications_project_residual", "project_id", "residual_severity"),
    )

    id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), primary_key=True, server_default=text("gen_random_uuid()")
    )
    tenant_id: Mapped[str] = mapped_column(Text, nullable=False)
    project_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), nullable=False)
    source_domain: Mapped[str] = mapped_column(Text, nullable=False)
    finding_ref_id: Mapped[str] = mapped_column(Text, nullable=False)
    original_severity: Mapped[str] = mapped_column(Text, nullable=False)
    verification_status: Mapped[str] = mapped_column(Text, nullable=False, server_default=text("'UNVERIFIED'"))
    compensating_control_type: Mapped[str | None] = mapped_column(Text, nullable=True)
    evidence_note: Mapped[str] = mapped_column(Text, nullable=False, server_default=text("''"))
    evidence_ref: Mapped[str | None] = mapped_column(Text, nullable=True)
    residual_severity: Mapped[str] = mapped_column(Text, nullable=False)
    effective_exposure: Mapped[str] = mapped_column(Text, nullable=False)
    lateral_movement_warning: Mapped[bool] = mapped_column(Boolean, nullable=False, server_default=text("false"))
    verified_by: Mapped[str | None] = mapped_column(Text, nullable=True)
    verified_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
