from __future__ import annotations

import uuid
from datetime import datetime
from typing import Any

from sqlalchemy import CheckConstraint, Text, UniqueConstraint, text
from sqlalchemy.dialects.postgresql import JSONB, UUID
from sqlalchemy.orm import Mapped, mapped_column

from app.models.base import Base, TimestampMixin


class Project(TimestampMixin, Base):
    __tablename__ = "projects"
    __table_args__ = (
        CheckConstraint("ai_policy IN ('DISABLED','CLOUD_ZDR')", name="ai_policy_valid"),
        UniqueConstraint("tenant_id", "name", name="uq_projects_tenant_name"),
        UniqueConstraint("tenant_id", "project_id", name="uq_projects_tenant_project"),
    )

    project_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), primary_key=True, server_default=text("gen_random_uuid()")
    )
    tenant_id: Mapped[str] = mapped_column(Text, nullable=False, index=True)
    name: Mapped[str] = mapped_column(Text, nullable=False)
    ai_policy: Mapped[str] = mapped_column(Text, nullable=False, server_default=text("'DISABLED'"))
    glossary_terms: Mapped[list[Any]] = mapped_column(JSONB, nullable=False, server_default=text("'[]'::jsonb"))
    last_k8s_analysis: Mapped[dict[str, Any] | None] = mapped_column(JSONB, nullable=True)
    last_k8s_ingested_at: Mapped[datetime | None] = mapped_column(nullable=True)
