"""milestone 7: Network LAN/WAN graph (net_nodes + net_links) with RLS

Revision ID: 0010_network_lan_wan_graph
Revises: 0009_cloud_iac_graph
Create Date: 2026-12-29

- net_nodes: normalized LAN/WAN devices, zones, VLANs and subnets with vendor,
  node type, zone tier, optional CIDR/VLAN, entry/crown-jewel flags, sanitized
  properties JSONB and optional soft bridge to assets.
- net_links: directed network edges with unique (project, source, target, edge_type).
- ENABLE + FORCE RLS on both tables: VA_LEAD/VA_ENGINEER read/write within tenant +
  project allowlist; DEV_INFRA read-only; PLATFORM_ADMIN has no policy (0 rows,
  writes rejected). RLS coverage becomes 20/20 project tables.
"""
from __future__ import annotations

from alembic import op

revision = "0010_network_lan_wan_graph"
down_revision = "0009_cloud_iac_graph"
branch_labels = None
depends_on = None

READ_ROLES = "('VA_LEAD','VA_ENGINEER','DEV_INFRA')"
WRITE_ROLES = "('VA_LEAD','VA_ENGINEER')"


def _exec(sql: str) -> None:
    op.execute(sql)


def upgrade() -> None:
    _exec(
        """
        CREATE TABLE net_nodes (
            id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
            tenant_id text NOT NULL,
            project_id uuid NOT NULL,
            node_key text NOT NULL,
            vendor text NOT NULL,
            node_type text NOT NULL,
            zone_tier text NOT NULL,
            name text NOT NULL,
            cidr text,
            vlan_id integer,
            is_entry boolean NOT NULL DEFAULT false,
            is_crown_jewel boolean NOT NULL DEFAULT false,
            properties jsonb NOT NULL DEFAULT '{}'::jsonb,
            linked_asset_id uuid,
            created_at timestamptz NOT NULL DEFAULT now(),
            updated_at timestamptz NOT NULL DEFAULT now(),
            CONSTRAINT fk_net_nodes_project FOREIGN KEY (tenant_id, project_id)
                REFERENCES projects(tenant_id, project_id) ON DELETE CASCADE,
            CONSTRAINT fk_net_nodes_linked_asset FOREIGN KEY (project_id, linked_asset_id)
                REFERENCES assets(project_id, asset_id) ON DELETE SET NULL (linked_asset_id),
            CONSTRAINT uq_net_nodes_project_key UNIQUE (project_id, node_key),
            CONSTRAINT ck_net_nodes_vendor_valid CHECK (
                vendor IN ('CISCO','FORTINET','PALOALTO','JUNIPER','GENERIC')
            ),
            CONSTRAINT ck_net_nodes_node_type_valid CHECK (
                node_type IN (
                    'WAN_INTERNET','FIREWALL','ROUTER','CORE_SWITCH','ACCESS_SWITCH',
                    'VPN_GATEWAY','VLAN_SEGMENT','SUBNET','MGMT_ZONE','SERVER_ZONE',
                    'USER_ZONE','DMZ_ZONE'
                )
            ),
            CONSTRAINT ck_net_nodes_zone_tier_valid CHECK (
                zone_tier IN ('WAN','DMZ','USER_LAN','SERVER_LAN','MGMT_OOB','BRANCH_WAN')
            ),
            CONSTRAINT ck_net_nodes_key_nonempty CHECK (length(trim(node_key)) > 0),
            CONSTRAINT ck_net_nodes_name_nonempty CHECK (length(trim(name)) > 0),
            CONSTRAINT ck_net_nodes_vlan_range CHECK (vlan_id IS NULL OR (vlan_id >= 0 AND vlan_id <= 4094)),
            CONSTRAINT ck_net_nodes_properties_object CHECK (jsonb_typeof(properties) = 'object')
        );
        CREATE INDEX ix_net_nodes_tenant_project ON net_nodes (tenant_id, project_id);
        CREATE INDEX ix_net_nodes_project_type ON net_nodes (project_id, node_type);
        CREATE INDEX ix_net_nodes_project_zone ON net_nodes (project_id, zone_tier);
        CREATE INDEX ix_net_nodes_project_entry ON net_nodes (project_id, is_entry);
        CREATE INDEX ix_net_nodes_project_crown ON net_nodes (project_id, is_crown_jewel);
        CREATE INDEX ix_net_nodes_project_linked_asset ON net_nodes (project_id, linked_asset_id);

        CREATE TABLE net_links (
            id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
            tenant_id text NOT NULL,
            project_id uuid NOT NULL,
            source_key text NOT NULL,
            target_key text NOT NULL,
            edge_type text NOT NULL,
            properties jsonb NOT NULL DEFAULT '{}'::jsonb,
            created_at timestamptz NOT NULL DEFAULT now(),
            updated_at timestamptz NOT NULL DEFAULT now(),
            CONSTRAINT fk_net_links_project FOREIGN KEY (tenant_id, project_id)
                REFERENCES projects(tenant_id, project_id) ON DELETE CASCADE,
            CONSTRAINT fk_net_links_source FOREIGN KEY (project_id, source_key)
                REFERENCES net_nodes(project_id, node_key) ON DELETE CASCADE,
            CONSTRAINT fk_net_links_target FOREIGN KEY (project_id, target_key)
                REFERENCES net_nodes(project_id, node_key) ON DELETE CASCADE,
            CONSTRAINT uq_net_links_project_edge UNIQUE (project_id, source_key, target_key, edge_type),
            CONSTRAINT ck_net_links_edge_type_valid CHECK (
                edge_type IN (
                    'EXPOSES_WAN','ROUTES_TO','PERMITS_TRAFFIC','INTER_VLAN',
                    'VPN_TUNNEL','TRUNK_LINK','MGMT_ACCESS'
                )
            ),
            CONSTRAINT ck_net_links_source_nonempty CHECK (length(trim(source_key)) > 0),
            CONSTRAINT ck_net_links_target_nonempty CHECK (length(trim(target_key)) > 0),
            CONSTRAINT ck_net_links_properties_object CHECK (jsonb_typeof(properties) = 'object')
        );
        CREATE INDEX ix_net_links_tenant_project ON net_links (tenant_id, project_id);
        CREATE INDEX ix_net_links_source ON net_links (project_id, source_key);
        CREATE INDEX ix_net_links_target ON net_links (project_id, target_key);
        CREATE INDEX ix_net_links_type ON net_links (project_id, edge_type);

        CREATE TRIGGER trg_net_nodes_touch BEFORE UPDATE ON net_nodes
            FOR EACH ROW EXECUTE FUNCTION sac_touch_updated_at();
        CREATE TRIGGER trg_net_links_touch BEFORE UPDATE ON net_links
            FOR EACH ROW EXECUTE FUNCTION sac_touch_updated_at();

        ALTER TABLE net_nodes ENABLE ROW LEVEL SECURITY;
        ALTER TABLE net_nodes FORCE ROW LEVEL SECURITY;
        ALTER TABLE net_links ENABLE ROW LEVEL SECURITY;
        ALTER TABLE net_links FORCE ROW LEVEL SECURITY;
        """
    )

    read_pred = f"tenant_id = sac_current_tenant() AND sac_current_role() IN {READ_ROLES} AND sac_project_allowed(project_id)"
    write_pred = f"tenant_id = sac_current_tenant() AND sac_current_role() IN {WRITE_ROLES} AND sac_project_allowed(project_id)"
    for table in ("net_nodes", "net_links"):
        _exec(
            f"""
            CREATE POLICY {table}_select ON {table} FOR SELECT TO sac_app_user USING ({read_pred});
            CREATE POLICY {table}_insert ON {table} FOR INSERT TO sac_app_user WITH CHECK ({write_pred});
            CREATE POLICY {table}_update ON {table} FOR UPDATE TO sac_app_user USING ({write_pred}) WITH CHECK ({write_pred});
            CREATE POLICY {table}_delete ON {table} FOR DELETE TO sac_app_user USING ({write_pred});
            """
        )
    _exec("GRANT SELECT, INSERT, UPDATE, DELETE ON net_nodes, net_links TO sac_app_user;")


def downgrade() -> None:
    _exec(
        """
        DROP TABLE IF EXISTS net_links CASCADE;
        DROP TABLE IF EXISTS net_nodes CASCADE;
        """
    )
