from __future__ import annotations

import uuid
from datetime import date, datetime

from sqlalchemy import CheckConstraint, Date, ForeignKeyConstraint, Text, func, text
from sqlalchemy.dialects.postgresql import UUID
from sqlalchemy.orm import Mapped, mapped_column

from app.models.base import Base, TimestampMixin


class Assumption(TimestampMixin, Base):
    __tablename__ = "assumptions"
    __table_args__ = (
        ForeignKeyConstraint(
            ["tenant_id", "project_id"],
            ["projects.tenant_id", "projects.project_id"],
            name="fk_assumptions_project",
            ondelete="CASCADE",
        ),
        ForeignKeyConstraint(
            ["project_id", "linked_finding_id"],
            ["findings.project_id", "findings.finding_id"],
            name="fk_assumptions_linked_finding",
            ondelete="SET NULL (linked_finding_id)",
        ),
        CheckConstraint("status IN ('OPEN','VERIFIED','REFUTED','CLOSED')", name="status_valid"),
    )

    assumption_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), primary_key=True, server_default=text("gen_random_uuid()")
    )
    tenant_id: Mapped[str] = mapped_column(Text, nullable=False)
    project_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), nullable=False)
    assumption: Mapped[str] = mapped_column(Text, nullable=False)
    impact_if_wrong: Mapped[str] = mapped_column(Text, nullable=False)
    verifier: Mapped[str] = mapped_column(Text, nullable=False)
    owner: Mapped[str] = mapped_column(Text, nullable=False)
    due_date: Mapped[date | None] = mapped_column(Date, nullable=True)
    linked_finding_id: Mapped[uuid.UUID | None] = mapped_column(UUID(as_uuid=True), nullable=True)
    status: Mapped[str] = mapped_column(Text, nullable=False, server_default=text("'OPEN'"))
    created_at: Mapped[datetime] = mapped_column(server_default=func.now(), nullable=False)
    updated_at: Mapped[datetime] = mapped_column(server_default=func.now(), nullable=False)
