from __future__ import annotations

import uuid
from typing import Any

from sqlalchemy import CheckConstraint, ForeignKeyConstraint, Text, UniqueConstraint, text
from sqlalchemy.dialects.postgresql import JSONB, UUID
from sqlalchemy.orm import Mapped, mapped_column

from app.models.base import Base, TimestampMixin


class Asset(TimestampMixin, Base):
    __tablename__ = "assets"
    __table_args__ = (
        ForeignKeyConstraint(
            ["tenant_id", "project_id"],
            ["projects.tenant_id", "projects.project_id"],
            name="fk_assets_project",
            ondelete="CASCADE",
        ),
        UniqueConstraint("project_id", "asset_key", name="uq_assets_project_asset_key"),
        UniqueConstraint("project_id", "asset_id", name="uq_assets_project_asset_id"),
        CheckConstraint("asset_key ~ '^[a-z0-9-]+$'", name="asset_key_regex"),
        CheckConstraint(
            "lifecycle_status IN ('ACTIVE','PENDING_DECOMMISSION','OBSOLETE')",
            name="lifecycle_status_valid",
        ),
        CheckConstraint(
            "jsonb_typeof(exposure_flags) = 'object' AND sac_jsonb_values_are_boolean(exposure_flags)",
            name="exposure_flags_boolean_only",
        ),
        CheckConstraint("jsonb_typeof(selectors) = 'object'", name="selectors_object"),
    )

    asset_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), primary_key=True, server_default=text("gen_random_uuid()")
    )
    tenant_id: Mapped[str] = mapped_column(Text, nullable=False)
    project_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), nullable=False)
    asset_key: Mapped[str] = mapped_column(Text, nullable=False)
    owner_team: Mapped[str] = mapped_column(Text, nullable=False)
    zone: Mapped[str] = mapped_column(Text, nullable=False)
    selectors: Mapped[dict[str, Any]] = mapped_column(JSONB, nullable=False, server_default=text("'{}'::jsonb"))
    exposure_flags: Mapped[dict[str, bool]] = mapped_column(JSONB, nullable=False, server_default=text("'{}'::jsonb"))
    lifecycle_status: Mapped[str] = mapped_column(Text, nullable=False, server_default=text("'ACTIVE'"))
