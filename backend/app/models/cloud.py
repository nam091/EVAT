from __future__ import annotations

import uuid
from typing import Any

from sqlalchemy import Boolean, CheckConstraint, ForeignKeyConstraint, Text, UniqueConstraint, text
from sqlalchemy.dialects.postgresql import JSONB, UUID
from sqlalchemy.orm import Mapped, mapped_column

from app.models.base import Base, TimestampMixin

CLOUD_PROVIDERS = ("AWS", "AZURE", "GCP", "OTHER")
CLOUD_CATEGORIES = (
    "INTERNET",
    "COMPUTE",
    "STORAGE",
    "DATABASE",
    "NETWORK",
    "SECURITY",
    "IAM",
    "LOGGING",
    "CONTAINER",
    "SERVERLESS",
    "SECRET",
    "KEY",
    "OTHER",
)
CLOUD_EDGE_TYPES = (
    "EXPOSES",
    "REFERENCES",
    "ALLOWS_INGRESS",
    "ATTACHED_TO",
    "CONTAINS",
    "ASSUMES",
    "MEMBER_OF",
    "TRUSTS",
    "USES_KEY",
    "USES_SECRET",
    "LOGS_TO",
    "ENCRYPTS_WITH",
    "PROTECTS",
    "ROUTES_TO",
)


class CloudResource(TimestampMixin, Base):
    __tablename__ = "cloud_resources"
    __table_args__ = (
        ForeignKeyConstraint(
            ["tenant_id", "project_id"],
            ["projects.tenant_id", "projects.project_id"],
            name="fk_cloud_resources_project",
            ondelete="CASCADE",
        ),
        ForeignKeyConstraint(
            ["project_id", "linked_asset_id"],
            ["assets.project_id", "assets.asset_id"],
            name="fk_cloud_resources_linked_asset",
            ondelete="SET NULL (linked_asset_id)",
        ),
        UniqueConstraint("project_id", "address", name="uq_cloud_resources_project_address"),
        CheckConstraint(
            "provider IN ('AWS','AZURE','GCP','OTHER')",
            name="provider_valid",
        ),
        CheckConstraint(
            "category IN ('INTERNET','COMPUTE','STORAGE','DATABASE','NETWORK','SECURITY','IAM',"
            "'LOGGING','CONTAINER','SERVERLESS','SECRET','KEY','OTHER')",
            name="category_valid",
        ),
        CheckConstraint("length(trim(address)) > 0", name="address_nonempty"),
        CheckConstraint("length(trim(resource_type)) > 0", name="resource_type_nonempty"),
        CheckConstraint("length(trim(name)) > 0", name="name_nonempty"),
        CheckConstraint("jsonb_typeof(properties) = 'object'", name="properties_object"),
    )

    id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), primary_key=True, server_default=text("gen_random_uuid()")
    )
    tenant_id: Mapped[str] = mapped_column(Text, nullable=False)
    project_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), nullable=False)
    address: Mapped[str] = mapped_column(Text, nullable=False)
    provider: Mapped[str] = mapped_column(Text, nullable=False)
    resource_type: Mapped[str] = mapped_column(Text, nullable=False)
    name: Mapped[str] = mapped_column(Text, nullable=False)
    category: Mapped[str] = mapped_column(Text, nullable=False)
    is_public: Mapped[bool] = mapped_column(Boolean, nullable=False, server_default=text("false"))
    is_crown_jewel: Mapped[bool] = mapped_column(Boolean, nullable=False, server_default=text("false"))
    properties: Mapped[dict[str, Any]] = mapped_column(JSONB, nullable=False, server_default=text("'{}'::jsonb"))
    linked_asset_id: Mapped[uuid.UUID | None] = mapped_column(UUID(as_uuid=True), nullable=True)


class CloudRelation(TimestampMixin, Base):
    __tablename__ = "cloud_relations"
    __table_args__ = (
        ForeignKeyConstraint(
            ["tenant_id", "project_id"],
            ["projects.tenant_id", "projects.project_id"],
            name="fk_cloud_relations_project",
            ondelete="CASCADE",
        ),
        ForeignKeyConstraint(
            ["project_id", "source_address"],
            ["cloud_resources.project_id", "cloud_resources.address"],
            name="fk_cloud_relations_source",
            ondelete="CASCADE",
        ),
        ForeignKeyConstraint(
            ["project_id", "target_address"],
            ["cloud_resources.project_id", "cloud_resources.address"],
            name="fk_cloud_relations_target",
            ondelete="CASCADE",
        ),
        UniqueConstraint(
            "project_id",
            "source_address",
            "target_address",
            "edge_type",
            name="uq_cloud_relations_project_edge",
        ),
        CheckConstraint(
            "edge_type IN ('EXPOSES','REFERENCES','ALLOWS_INGRESS','ATTACHED_TO','CONTAINS','ASSUMES',"
            "'MEMBER_OF','TRUSTS','USES_KEY','USES_SECRET','LOGS_TO','ENCRYPTS_WITH','PROTECTS','ROUTES_TO')",
            name="edge_type_valid",
        ),
        CheckConstraint("jsonb_typeof(properties) = 'object'", name="properties_object"),
    )

    id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), primary_key=True, server_default=text("gen_random_uuid()")
    )
    tenant_id: Mapped[str] = mapped_column(Text, nullable=False)
    project_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), nullable=False)
    source_address: Mapped[str] = mapped_column(Text, nullable=False)
    target_address: Mapped[str] = mapped_column(Text, nullable=False)
    edge_type: Mapped[str] = mapped_column(Text, nullable=False)
    properties: Mapped[dict[str, Any]] = mapped_column(JSONB, nullable=False, server_default=text("'{}'::jsonb"))
