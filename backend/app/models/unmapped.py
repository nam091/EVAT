from __future__ import annotations

import uuid
from datetime import datetime
from typing import Any

from sqlalchemy import CheckConstraint, ForeignKeyConstraint, Integer, Text, UniqueConstraint, func, text
from sqlalchemy.dialects.postgresql import JSONB, UUID
from sqlalchemy.orm import Mapped, mapped_column

from app.models.base import Base, TimestampMixin


class UnmappedVaQueue(TimestampMixin, Base):
    __tablename__ = "unmapped_va_queue"
    __table_args__ = (
        ForeignKeyConstraint(
            ["tenant_id", "project_id"],
            ["projects.tenant_id", "projects.project_id"],
            name="fk_unmapped_va_queue_project",
            ondelete="CASCADE",
        ),
        UniqueConstraint("project_id", "unmapped_target", name="uq_unmapped_va_queue_project_target"),
        CheckConstraint("target_kind IN ('IMAGE','HOST')", name="target_kind_valid"),
        CheckConstraint("status IN ('OPEN','BOUND','IGNORED')", name="status_valid"),
        CheckConstraint(
            "bound_owner_type IS NULL OR bound_owner_type IN ('APP','INFRA_SIDECAR','SHARED_BASE')",
            name="owner_type_valid",
        ),
    )

    unmapped_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), primary_key=True, server_default=text("gen_random_uuid()")
    )
    tenant_id: Mapped[str] = mapped_column(Text, nullable=False)
    project_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), nullable=False)
    unmapped_target: Mapped[str] = mapped_column(Text, nullable=False)
    target_kind: Mapped[str] = mapped_column(Text, nullable=False)
    total_findings: Mapped[int] = mapped_column(Integer, nullable=False, server_default=text("0"))
    severity_breakdown: Mapped[dict[str, Any]] = mapped_column(JSONB, nullable=False, server_default=text("'{}'::jsonb"))
    sample_cves: Mapped[list[Any]] = mapped_column(JSONB, nullable=False, server_default=text("'[]'::jsonb"))
    records: Mapped[list[Any]] = mapped_column(JSONB, nullable=False, server_default=text("'[]'::jsonb"))
    status: Mapped[str] = mapped_column(Text, nullable=False, server_default=text("'OPEN'"))
    bound_asset_key: Mapped[str | None] = mapped_column(Text, nullable=True)
    bound_owner_type: Mapped[str | None] = mapped_column(Text, nullable=True)
    bound_by: Mapped[str | None] = mapped_column(Text, nullable=True)
    bound_at: Mapped[datetime | None] = mapped_column(nullable=True)
