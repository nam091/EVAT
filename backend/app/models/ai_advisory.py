from __future__ import annotations

import uuid
from datetime import datetime

from sqlalchemy import CheckConstraint, ForeignKeyConstraint, Text, UniqueConstraint, func, text
from sqlalchemy.dialects.postgresql import UUID
from sqlalchemy.orm import Mapped, mapped_column

from app.models.base import Base

AI_PROPOSAL_STATUSES = ("PENDING_REVIEW", "ACCEPTED", "DISMISSED")
AI_TARGET_KINDS = ("ASSET", "FLOW")
AI_SEVERITIES = ("Critical", "High", "Medium", "Low")


class AiAdvisoryProposal(Base):
    __tablename__ = "ai_advisory_proposals"
    __table_args__ = (
        ForeignKeyConstraint(
            ["tenant_id", "project_id"],
            ["projects.tenant_id", "projects.project_id"],
            name="fk_ai_advisory_proposals_project",
            ondelete="CASCADE",
        ),
        UniqueConstraint("project_id", "payload_sha256", "target_id", "title", name="uq_ai_advisory_dedup"),
        CheckConstraint("target_kind IN ('ASSET','FLOW')", name="target_kind_valid"),
        CheckConstraint("severity IN ('Critical','High','Medium','Low')", name="severity_valid"),
        CheckConstraint("status IN ('PENDING_REVIEW','ACCEPTED','DISMISSED')", name="status_valid"),
        CheckConstraint("payload_sha256 ~ '^[0-9a-f]{64}$'", name="payload_sha256_hex"),
    )

    proposal_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), primary_key=True, server_default=text("gen_random_uuid()")
    )
    tenant_id: Mapped[str] = mapped_column(Text, nullable=False)
    project_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), nullable=False)
    target_id: Mapped[str] = mapped_column(Text, nullable=False)
    target_kind: Mapped[str] = mapped_column(Text, nullable=False)
    title: Mapped[str] = mapped_column(Text, nullable=False)
    severity: Mapped[str] = mapped_column(Text, nullable=False)
    evidence_flag: Mapped[str] = mapped_column(Text, nullable=False)
    rationale: Mapped[str] = mapped_column(Text, nullable=False)
    recommendation: Mapped[str] = mapped_column(Text, nullable=False)
    status: Mapped[str] = mapped_column(Text, nullable=False, server_default=text("'PENDING_REVIEW'"))
    payload_sha256: Mapped[str] = mapped_column(Text, nullable=False)
    model: Mapped[str | None] = mapped_column(Text, nullable=True)
    created_by: Mapped[str] = mapped_column(Text, nullable=False)
    created_at: Mapped[datetime] = mapped_column(server_default=func.now(), nullable=False)
    reviewed_by: Mapped[str | None] = mapped_column(Text, nullable=True)
    reviewed_at: Mapped[datetime | None] = mapped_column(nullable=True)
    dismiss_reason: Mapped[str | None] = mapped_column(Text, nullable=True)
    finding_id: Mapped[uuid.UUID | None] = mapped_column(UUID(as_uuid=True), nullable=True)
