"""milestone 6: Cloud & IaC graph (cloud_resources + cloud_relations) with RLS

Revision ID: 0009_cloud_iac_graph
Revises: 0008_ad_identity_graph
Create Date: 2026-12-29

- cloud_resources: normalized Terraform resources (AWS/Azure/GCP/OTHER), public and
  crown-jewel flags, sanitized properties JSONB and optional soft bridge to assets.
- cloud_relations: directed cloud edges with unique (project, source, target, edge_type).
- ENABLE + FORCE RLS on both tables: VA_LEAD/VA_ENGINEER read/write within tenant + project
  allowlist; DEV_INFRA read-only; PLATFORM_ADMIN has no policy (0 rows, writes rejected).
"""
from __future__ import annotations

from alembic import op

revision = "0009_cloud_iac_graph"
down_revision = "0008_ad_identity_graph"
branch_labels = None
depends_on = None

READ_ROLES = "('VA_LEAD','VA_ENGINEER','DEV_INFRA')"
WRITE_ROLES = "('VA_LEAD','VA_ENGINEER')"


def _exec(sql: str) -> None:
    op.execute(sql)


def upgrade() -> None:
    _exec(
        """
        CREATE TABLE cloud_resources (
            id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
            tenant_id text NOT NULL,
            project_id uuid NOT NULL,
            address text NOT NULL,
            provider text NOT NULL,
            resource_type text NOT NULL,
            name text NOT NULL,
            category text NOT NULL,
            is_public boolean NOT NULL DEFAULT false,
            is_crown_jewel boolean NOT NULL DEFAULT false,
            properties jsonb NOT NULL DEFAULT '{}'::jsonb,
            linked_asset_id uuid,
            created_at timestamptz NOT NULL DEFAULT now(),
            updated_at timestamptz NOT NULL DEFAULT now(),
            CONSTRAINT fk_cloud_resources_project FOREIGN KEY (tenant_id, project_id)
                REFERENCES projects(tenant_id, project_id) ON DELETE CASCADE,
            CONSTRAINT fk_cloud_resources_linked_asset FOREIGN KEY (project_id, linked_asset_id)
                REFERENCES assets(project_id, asset_id) ON DELETE SET NULL (linked_asset_id),
            CONSTRAINT uq_cloud_resources_project_address UNIQUE (project_id, address),
            CONSTRAINT ck_cloud_resources_provider_valid CHECK (provider IN ('AWS','AZURE','GCP','OTHER')),
            CONSTRAINT ck_cloud_resources_category_valid CHECK (
                category IN (
                    'INTERNET','COMPUTE','STORAGE','DATABASE','NETWORK','SECURITY','IAM',
                    'LOGGING','CONTAINER','SERVERLESS','SECRET','KEY','OTHER'
                )
            ),
            CONSTRAINT ck_cloud_resources_address_nonempty CHECK (length(trim(address)) > 0),
            CONSTRAINT ck_cloud_resources_type_nonempty CHECK (length(trim(resource_type)) > 0),
            CONSTRAINT ck_cloud_resources_name_nonempty CHECK (length(trim(name)) > 0),
            CONSTRAINT ck_cloud_resources_properties_object CHECK (jsonb_typeof(properties) = 'object')
        );
        CREATE INDEX ix_cloud_resources_tenant_project ON cloud_resources (tenant_id, project_id);
        CREATE INDEX ix_cloud_resources_project_provider ON cloud_resources (project_id, provider);
        CREATE INDEX ix_cloud_resources_project_category ON cloud_resources (project_id, category);
        CREATE INDEX ix_cloud_resources_project_public ON cloud_resources (project_id, is_public);
        CREATE INDEX ix_cloud_resources_project_crown ON cloud_resources (project_id, is_crown_jewel);
        CREATE INDEX ix_cloud_resources_linked_asset ON cloud_resources (linked_asset_id);

        CREATE TABLE cloud_relations (
            id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
            tenant_id text NOT NULL,
            project_id uuid NOT NULL,
            source_address text NOT NULL,
            target_address text NOT NULL,
            edge_type text NOT NULL,
            properties jsonb NOT NULL DEFAULT '{}'::jsonb,
            created_at timestamptz NOT NULL DEFAULT now(),
            updated_at timestamptz NOT NULL DEFAULT now(),
            CONSTRAINT fk_cloud_relations_project FOREIGN KEY (tenant_id, project_id)
                REFERENCES projects(tenant_id, project_id) ON DELETE CASCADE,
            CONSTRAINT fk_cloud_relations_source FOREIGN KEY (project_id, source_address)
                REFERENCES cloud_resources(project_id, address) ON DELETE CASCADE,
            CONSTRAINT fk_cloud_relations_target FOREIGN KEY (project_id, target_address)
                REFERENCES cloud_resources(project_id, address) ON DELETE CASCADE,
            CONSTRAINT uq_cloud_relations_project_edge UNIQUE (project_id, source_address, target_address, edge_type),
            CONSTRAINT ck_cloud_relations_edge_type_valid CHECK (
                edge_type IN (
                    'EXPOSES','REFERENCES','ALLOWS_INGRESS','ATTACHED_TO','CONTAINS','ASSUMES',
                    'MEMBER_OF','TRUSTS','USES_KEY','USES_SECRET','LOGS_TO','ENCRYPTS_WITH',
                    'PROTECTS','ROUTES_TO'
                )
            ),
            CONSTRAINT ck_cloud_relations_properties_object CHECK (jsonb_typeof(properties) = 'object')
        );
        CREATE INDEX ix_cloud_relations_tenant_project ON cloud_relations (tenant_id, project_id);
        CREATE INDEX ix_cloud_relations_source ON cloud_relations (project_id, source_address);
        CREATE INDEX ix_cloud_relations_target ON cloud_relations (project_id, target_address);
        CREATE INDEX ix_cloud_relations_type ON cloud_relations (project_id, edge_type);

        CREATE TRIGGER trg_cloud_resources_touch BEFORE UPDATE ON cloud_resources
            FOR EACH ROW EXECUTE FUNCTION sac_touch_updated_at();
        CREATE TRIGGER trg_cloud_relations_touch BEFORE UPDATE ON cloud_relations
            FOR EACH ROW EXECUTE FUNCTION sac_touch_updated_at();

        ALTER TABLE cloud_resources ENABLE ROW LEVEL SECURITY;
        ALTER TABLE cloud_resources FORCE ROW LEVEL SECURITY;
        ALTER TABLE cloud_relations ENABLE ROW LEVEL SECURITY;
        ALTER TABLE cloud_relations FORCE ROW LEVEL SECURITY;
        """
    )

    read_pred = f"tenant_id = sac_current_tenant() AND sac_current_role() IN {READ_ROLES} AND sac_project_allowed(project_id)"
    write_pred = f"tenant_id = sac_current_tenant() AND sac_current_role() IN {WRITE_ROLES} AND sac_project_allowed(project_id)"
    for table in ("cloud_resources", "cloud_relations"):
        _exec(
            f"""
            CREATE POLICY {table}_select ON {table} FOR SELECT TO sac_app_user USING ({read_pred});
            CREATE POLICY {table}_insert ON {table} FOR INSERT TO sac_app_user WITH CHECK ({write_pred});
            CREATE POLICY {table}_update ON {table} FOR UPDATE TO sac_app_user USING ({write_pred}) WITH CHECK ({write_pred});
            CREATE POLICY {table}_delete ON {table} FOR DELETE TO sac_app_user USING ({write_pred});
            """
        )
    _exec("GRANT SELECT, INSERT, UPDATE, DELETE ON cloud_resources, cloud_relations TO sac_app_user;")


def downgrade() -> None:
    _exec(
        """
        DROP TABLE IF EXISTS cloud_relations CASCADE;
        DROP TABLE IF EXISTS cloud_resources CASCADE;
        """
    )
