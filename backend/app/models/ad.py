from __future__ import annotations

import uuid
from typing import Any

from sqlalchemy import Boolean, CheckConstraint, ForeignKeyConstraint, Text, UniqueConstraint, text
from sqlalchemy.dialects.postgresql import JSONB, UUID
from sqlalchemy.orm import Mapped, mapped_column

from app.models.base import Base, TimestampMixin

AD_PRINCIPAL_KINDS = ("USER", "GROUP", "COMPUTER", "GPO", "OU", "DOMAIN")
AD_EDGE_TYPES = (
    "MemberOf",
    "AdminTo",
    "HasSession",
    "CanRDP",
    "CanPSRemote",
    "ExecuteDCOM",
    "GenericAll",
    "WriteDacl",
    "WriteOwner",
    "GenericWrite",
    "AddMember",
    "ForceChangePassword",
    "AllExtendedRights",
    "GetChanges",
    "GetChangesAll",
    "AllowedToDelegate",
    "AllowedToAct",
    "GpLink",
    "Contains",
    "Owns",
    "TrustedBy",
)
AD_ACL_EDGE_TYPES = frozenset(
    {
        "GenericAll",
        "WriteDacl",
        "WriteOwner",
        "GenericWrite",
        "AddMember",
        "ForceChangePassword",
        "AllExtendedRights",
        "GetChanges",
        "GetChangesAll",
        "AllowedToDelegate",
        "AllowedToAct",
        "Owns",
    }
)


class ADPrincipal(TimestampMixin, Base):
    __tablename__ = "ad_principals"
    __table_args__ = (
        ForeignKeyConstraint(
            ["tenant_id", "project_id"],
            ["projects.tenant_id", "projects.project_id"],
            name="fk_ad_principals_project",
            ondelete="CASCADE",
        ),
        ForeignKeyConstraint(
            ["project_id", "linked_asset_id"],
            ["assets.project_id", "assets.asset_id"],
            name="fk_ad_principals_linked_asset",
            ondelete="SET NULL (linked_asset_id)",
        ),
        UniqueConstraint("project_id", "object_id", name="uq_ad_principals_project_object"),
        CheckConstraint(
            "kind IN ('USER','GROUP','COMPUTER','GPO','OU','DOMAIN')",
            name="kind_valid",
        ),
        CheckConstraint("length(trim(object_id)) > 0", name="object_id_nonempty"),
        CheckConstraint("length(trim(name)) > 0", name="name_nonempty"),
        CheckConstraint("jsonb_typeof(properties) = 'object'", name="properties_object"),
    )

    id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), primary_key=True, server_default=text("gen_random_uuid()")
    )
    tenant_id: Mapped[str] = mapped_column(Text, nullable=False)
    project_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), nullable=False)
    object_id: Mapped[str] = mapped_column(Text, nullable=False)
    kind: Mapped[str] = mapped_column(Text, nullable=False)
    name: Mapped[str] = mapped_column(Text, nullable=False)
    domain: Mapped[str] = mapped_column(Text, nullable=False, server_default=text("''"))
    enabled: Mapped[bool] = mapped_column(Boolean, nullable=False, server_default=text("true"))
    is_tier0: Mapped[bool] = mapped_column(Boolean, nullable=False, server_default=text("false"))
    properties: Mapped[dict[str, Any]] = mapped_column(JSONB, nullable=False, server_default=text("'{}'::jsonb"))
    linked_asset_id: Mapped[uuid.UUID | None] = mapped_column(UUID(as_uuid=True), nullable=True)


class ADRelation(TimestampMixin, Base):
    __tablename__ = "ad_relations"
    __table_args__ = (
        ForeignKeyConstraint(
            ["tenant_id", "project_id"],
            ["projects.tenant_id", "projects.project_id"],
            name="fk_ad_relations_project",
            ondelete="CASCADE",
        ),
        ForeignKeyConstraint(
            ["project_id", "source_object_id"],
            ["ad_principals.project_id", "ad_principals.object_id"],
            name="fk_ad_relations_source",
            ondelete="CASCADE",
        ),
        ForeignKeyConstraint(
            ["project_id", "target_object_id"],
            ["ad_principals.project_id", "ad_principals.object_id"],
            name="fk_ad_relations_target",
            ondelete="CASCADE",
        ),
        UniqueConstraint(
            "project_id",
            "source_object_id",
            "target_object_id",
            "edge_type",
            name="uq_ad_relations_project_edge",
        ),
        CheckConstraint(
            "edge_type IN ('MemberOf','AdminTo','HasSession','CanRDP','CanPSRemote','ExecuteDCOM',"
            "'GenericAll','WriteDacl','WriteOwner','GenericWrite','AddMember','ForceChangePassword',"
            "'AllExtendedRights','GetChanges','GetChangesAll','AllowedToDelegate','AllowedToAct',"
            "'GpLink','Contains','Owns','TrustedBy')",
            name="edge_type_valid",
        ),
        CheckConstraint("jsonb_typeof(properties) = 'object'", name="properties_object"),
    )

    id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), primary_key=True, server_default=text("gen_random_uuid()")
    )
    tenant_id: Mapped[str] = mapped_column(Text, nullable=False)
    project_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), nullable=False)
    source_object_id: Mapped[str] = mapped_column(Text, nullable=False)
    target_object_id: Mapped[str] = mapped_column(Text, nullable=False)
    edge_type: Mapped[str] = mapped_column(Text, nullable=False)
    is_acl: Mapped[bool] = mapped_column(Boolean, nullable=False, server_default=text("false"))
    properties: Mapped[dict[str, Any]] = mapped_column(JSONB, nullable=False, server_default=text("'{}'::jsonb"))
