from __future__ import annotations

import uuid

from sqlalchemy import CheckConstraint, ForeignKeyConstraint, Text, UniqueConstraint, text
from sqlalchemy.dialects.postgresql import ARRAY, UUID
from sqlalchemy.orm import Mapped, mapped_column

from app.models.base import Base, TimestampMixin

VERIFY_STATES = ("UNKNOWN", "VERIFIED_TRUE", "VERIFIED_FALSE")
VERIFY_COLUMNS = (
    "idempotency_implemented",
    "object_level_authz_verified",
    "sensitive_logging_masked",
    "rate_limit_and_lockout_verified",
    "webhook_hmac_and_replay_verified",
)


class Flow(TimestampMixin, Base):
    __tablename__ = "flows"
    __table_args__ = (
        UniqueConstraint("project_id", "flow_key", name="uq_flows_project_flow_key"),
        ForeignKeyConstraint(
            ["tenant_id", "project_id"],
            ["projects.tenant_id", "projects.project_id"],
            name="fk_flows_project",
            ondelete="CASCADE",
        ),
        ForeignKeyConstraint(
            ["project_id", "source_asset_key"],
            ["assets.project_id", "assets.asset_key"],
            name="fk_flows_source_asset",
            onupdate="CASCADE",
            ondelete="RESTRICT",
        ),
        ForeignKeyConstraint(
            ["project_id", "target_asset_key"],
            ["assets.project_id", "assets.asset_key"],
            name="fk_flows_target_asset",
            onupdate="CASCADE",
            ondelete="RESTRICT",
        ),
        CheckConstraint("flow_key ~ '^[a-z0-9-]+->[a-z0-9-]+:[a-z0-9-]+$'", name="flow_key_regex"),
        CheckConstraint(
            "split_part(flow_key, '->', 1) = source_asset_key "
            "AND split_part(split_part(flow_key, '->', 2), ':', 1) = target_asset_key",
            name="flow_key_endpoints_match",
        ),
        CheckConstraint(
            "data_class <@ ARRAY['PII','FINANCIAL_TX','AUTH_TOKEN','PUBLIC','INTERNAL']::text[]",
            name="data_class_valid",
        ),
        CheckConstraint(
            "auth_mode IN ('JWT','MTLS','API_KEY','OAUTH2','PUBLIC_AUTH_ENDPOINT','WEBHOOK_SIGNATURE','NONE')",
            name="auth_mode_valid",
        ),
        CheckConstraint(
            "op_type IN ('MONEY_MUTATION','PRIVILEGE_CHANGE','WRITE','READ_ONLY')",
            name="op_type_valid",
        ),
        *[
            CheckConstraint(f"{col} IN ('UNKNOWN','VERIFIED_TRUE','VERIFIED_FALSE')", name=f"{col}_valid")
            for col in VERIFY_COLUMNS
        ],
    )

    flow_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), primary_key=True, server_default=text("gen_random_uuid()")
    )
    tenant_id: Mapped[str] = mapped_column(Text, nullable=False)
    project_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), nullable=False)
    flow_key: Mapped[str] = mapped_column(Text, nullable=False)
    source_asset_key: Mapped[str] = mapped_column(Text, nullable=False)
    target_asset_key: Mapped[str] = mapped_column(Text, nullable=False)
    crosses_trust_boundary: Mapped[bool] = mapped_column(nullable=False, server_default=text("false"))
    data_class: Mapped[list[str]] = mapped_column(ARRAY(Text), nullable=False, server_default=text("'{}'::text[]"))
    auth_mode: Mapped[str] = mapped_column(Text, nullable=False)
    op_type: Mapped[str] = mapped_column(Text, nullable=False)
    has_object_id_param: Mapped[bool] = mapped_column(nullable=False, server_default=text("false"))
    idempotency_implemented: Mapped[str] = mapped_column(Text, nullable=False, server_default=text("'UNKNOWN'"))
    object_level_authz_verified: Mapped[str] = mapped_column(Text, nullable=False, server_default=text("'UNKNOWN'"))
    sensitive_logging_masked: Mapped[str] = mapped_column(Text, nullable=False, server_default=text("'UNKNOWN'"))
    rate_limit_and_lockout_verified: Mapped[str] = mapped_column(Text, nullable=False, server_default=text("'UNKNOWN'"))
    webhook_hmac_and_replay_verified: Mapped[str] = mapped_column(Text, nullable=False, server_default=text("'UNKNOWN'"))
