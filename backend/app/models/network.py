from __future__ import annotations

import uuid
from typing import Any

from sqlalchemy import Boolean, CheckConstraint, ForeignKeyConstraint, Integer, Text, UniqueConstraint, text
from sqlalchemy.dialects.postgresql import JSONB, UUID
from sqlalchemy.orm import Mapped, mapped_column

from app.models.base import Base, TimestampMixin

NETWORK_VENDORS = ("CISCO", "FORTINET", "PALOALTO", "JUNIPER", "GENERIC")
NETWORK_NODE_TYPES = (
    "WAN_INTERNET",
    "FIREWALL",
    "ROUTER",
    "CORE_SWITCH",
    "ACCESS_SWITCH",
    "VPN_GATEWAY",
    "VLAN_SEGMENT",
    "SUBNET",
    "MGMT_ZONE",
    "SERVER_ZONE",
    "USER_ZONE",
    "DMZ_ZONE",
)
NETWORK_ZONE_TIERS = ("WAN", "DMZ", "USER_LAN", "SERVER_LAN", "MGMT_OOB", "BRANCH_WAN")
NETWORK_EDGE_TYPES = (
    "EXPOSES_WAN",
    "ROUTES_TO",
    "PERMITS_TRAFFIC",
    "INTER_VLAN",
    "VPN_TUNNEL",
    "TRUNK_LINK",
    "MGMT_ACCESS",
)


class NetNode(TimestampMixin, Base):
    __tablename__ = "net_nodes"
    __table_args__ = (
        ForeignKeyConstraint(
            ["tenant_id", "project_id"],
            ["projects.tenant_id", "projects.project_id"],
            name="fk_net_nodes_project",
            ondelete="CASCADE",
        ),
        ForeignKeyConstraint(
            ["project_id", "linked_asset_id"],
            ["assets.project_id", "assets.asset_id"],
            name="fk_net_nodes_linked_asset",
            ondelete="SET NULL (linked_asset_id)",
        ),
        UniqueConstraint("project_id", "node_key", name="uq_net_nodes_project_key"),
        CheckConstraint(
            "vendor IN ('CISCO','FORTINET','PALOALTO','JUNIPER','GENERIC')",
            name="vendor_valid",
        ),
        CheckConstraint(
            "node_type IN ('WAN_INTERNET','FIREWALL','ROUTER','CORE_SWITCH','ACCESS_SWITCH',"
            "'VPN_GATEWAY','VLAN_SEGMENT','SUBNET','MGMT_ZONE','SERVER_ZONE','USER_ZONE','DMZ_ZONE')",
            name="node_type_valid",
        ),
        CheckConstraint(
            "zone_tier IN ('WAN','DMZ','USER_LAN','SERVER_LAN','MGMT_OOB','BRANCH_WAN')",
            name="zone_tier_valid",
        ),
        CheckConstraint("length(trim(node_key)) > 0", name="key_nonempty"),
        CheckConstraint("length(trim(name)) > 0", name="name_nonempty"),
        CheckConstraint("vlan_id IS NULL OR (vlan_id >= 0 AND vlan_id <= 4094)", name="vlan_range"),
        CheckConstraint("jsonb_typeof(properties) = 'object'", name="properties_object"),
    )

    id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), primary_key=True, server_default=text("gen_random_uuid()")
    )
    tenant_id: Mapped[str] = mapped_column(Text, nullable=False)
    project_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), nullable=False)
    node_key: Mapped[str] = mapped_column(Text, nullable=False)
    vendor: Mapped[str] = mapped_column(Text, nullable=False)
    node_type: Mapped[str] = mapped_column(Text, nullable=False)
    zone_tier: Mapped[str] = mapped_column(Text, nullable=False)
    name: Mapped[str] = mapped_column(Text, nullable=False)
    cidr: Mapped[str | None] = mapped_column(Text, nullable=True)
    vlan_id: Mapped[int | None] = mapped_column(Integer, nullable=True)
    is_entry: Mapped[bool] = mapped_column(Boolean, nullable=False, server_default=text("false"))
    is_crown_jewel: Mapped[bool] = mapped_column(Boolean, nullable=False, server_default=text("false"))
    properties: Mapped[dict[str, Any]] = mapped_column(JSONB, nullable=False, server_default=text("'{}'::jsonb"))
    linked_asset_id: Mapped[uuid.UUID | None] = mapped_column(UUID(as_uuid=True), nullable=True)


class NetLink(TimestampMixin, Base):
    __tablename__ = "net_links"
    __table_args__ = (
        ForeignKeyConstraint(
            ["tenant_id", "project_id"],
            ["projects.tenant_id", "projects.project_id"],
            name="fk_net_links_project",
            ondelete="CASCADE",
        ),
        ForeignKeyConstraint(
            ["project_id", "source_key"],
            ["net_nodes.project_id", "net_nodes.node_key"],
            name="fk_net_links_source",
            ondelete="CASCADE",
        ),
        ForeignKeyConstraint(
            ["project_id", "target_key"],
            ["net_nodes.project_id", "net_nodes.node_key"],
            name="fk_net_links_target",
            ondelete="CASCADE",
        ),
        UniqueConstraint(
            "project_id",
            "source_key",
            "target_key",
            "edge_type",
            name="uq_net_links_project_edge",
        ),
        CheckConstraint(
            "edge_type IN ('EXPOSES_WAN','ROUTES_TO','PERMITS_TRAFFIC','INTER_VLAN',"
            "'VPN_TUNNEL','TRUNK_LINK','MGMT_ACCESS')",
            name="edge_type_valid",
        ),
        CheckConstraint("length(trim(source_key)) > 0", name="source_nonempty"),
        CheckConstraint("length(trim(target_key)) > 0", name="target_nonempty"),
        CheckConstraint("jsonb_typeof(properties) = 'object'", name="properties_object"),
    )

    id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), primary_key=True, server_default=text("gen_random_uuid()")
    )
    tenant_id: Mapped[str] = mapped_column(Text, nullable=False)
    project_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), nullable=False)
    source_key: Mapped[str] = mapped_column(Text, nullable=False)
    target_key: Mapped[str] = mapped_column(Text, nullable=False)
    edge_type: Mapped[str] = mapped_column(Text, nullable=False)
    properties: Mapped[dict[str, Any]] = mapped_column(JSONB, nullable=False, server_default=text("'{}'::jsonb"))
