"""milestone 5: Active Directory identity graph (ad_principals + ad_relations) with RLS

Revision ID: 0008_ad_identity_graph
Revises: 0007_ingest_jobs
Create Date: 2026-12-28

- ad_principals: normalized BloodHound principals (USER/GROUP/COMPUTER/GPO/OU/DOMAIN),
  tier-0 flag, normalized security properties and optional soft bridge to assets.
- ad_relations: directed AD edges (BloodHound core edge types), ACL flag and properties.
- ENABLE + FORCE RLS on both tables: VA_LEAD/VA_ENGINEER read/write within tenant + project
  allowlist; DEV_INFRA read-only; PLATFORM_ADMIN has no policy (0 rows, writes rejected).
"""
from __future__ import annotations

from alembic import op

revision = "0008_ad_identity_graph"
down_revision = "0007_ingest_jobs"
branch_labels = None
depends_on = None

READ_ROLES = "('VA_LEAD','VA_ENGINEER','DEV_INFRA')"
WRITE_ROLES = "('VA_LEAD','VA_ENGINEER')"


def _exec(sql: str) -> None:
    op.execute(sql)


def upgrade() -> None:
    _exec(
        """
        CREATE TABLE ad_principals (
            id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
            tenant_id text NOT NULL,
            project_id uuid NOT NULL,
            object_id text NOT NULL,
            kind text NOT NULL,
            name text NOT NULL,
            domain text NOT NULL DEFAULT '',
            enabled boolean NOT NULL DEFAULT true,
            is_tier0 boolean NOT NULL DEFAULT false,
            properties jsonb NOT NULL DEFAULT '{}'::jsonb,
            linked_asset_id uuid,
            created_at timestamptz NOT NULL DEFAULT now(),
            updated_at timestamptz NOT NULL DEFAULT now(),
            CONSTRAINT fk_ad_principals_project FOREIGN KEY (tenant_id, project_id)
                REFERENCES projects(tenant_id, project_id) ON DELETE CASCADE,
            CONSTRAINT fk_ad_principals_linked_asset FOREIGN KEY (project_id, linked_asset_id)
                REFERENCES assets(project_id, asset_id) ON DELETE SET NULL (linked_asset_id),
            CONSTRAINT uq_ad_principals_project_object UNIQUE (project_id, object_id),
            CONSTRAINT ck_ad_principals_kind_valid CHECK (kind IN ('USER','GROUP','COMPUTER','GPO','OU','DOMAIN')),
            CONSTRAINT ck_ad_principals_object_id_nonempty CHECK (length(trim(object_id)) > 0),
            CONSTRAINT ck_ad_principals_name_nonempty CHECK (length(trim(name)) > 0),
            CONSTRAINT ck_ad_principals_properties_object CHECK (jsonb_typeof(properties) = 'object')
        );
        CREATE INDEX ix_ad_principals_tenant_project ON ad_principals (tenant_id, project_id);
        CREATE INDEX ix_ad_principals_project_kind ON ad_principals (project_id, kind);
        CREATE INDEX ix_ad_principals_project_tier0 ON ad_principals (project_id, is_tier0);
        CREATE INDEX ix_ad_principals_linked_asset ON ad_principals (linked_asset_id);

        CREATE TABLE ad_relations (
            id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
            tenant_id text NOT NULL,
            project_id uuid NOT NULL,
            source_object_id text NOT NULL,
            target_object_id text NOT NULL,
            edge_type text NOT NULL,
            is_acl boolean NOT NULL DEFAULT false,
            properties jsonb NOT NULL DEFAULT '{}'::jsonb,
            created_at timestamptz NOT NULL DEFAULT now(),
            updated_at timestamptz NOT NULL DEFAULT now(),
            CONSTRAINT fk_ad_relations_project FOREIGN KEY (tenant_id, project_id)
                REFERENCES projects(tenant_id, project_id) ON DELETE CASCADE,
            CONSTRAINT fk_ad_relations_source FOREIGN KEY (project_id, source_object_id)
                REFERENCES ad_principals(project_id, object_id) ON DELETE CASCADE,
            CONSTRAINT fk_ad_relations_target FOREIGN KEY (project_id, target_object_id)
                REFERENCES ad_principals(project_id, object_id) ON DELETE CASCADE,
            CONSTRAINT uq_ad_relations_project_edge UNIQUE (project_id, source_object_id, target_object_id, edge_type),
            CONSTRAINT ck_ad_relations_edge_type_valid CHECK (
                edge_type IN (
                    'MemberOf','AdminTo','HasSession','CanRDP','CanPSRemote','ExecuteDCOM',
                    'GenericAll','WriteDacl','WriteOwner','GenericWrite','AddMember',
                    'ForceChangePassword','AllExtendedRights','GetChanges','GetChangesAll',
                    'AllowedToDelegate','AllowedToAct','GpLink','Contains','Owns','TrustedBy'
                )
            ),
            CONSTRAINT ck_ad_relations_properties_object CHECK (jsonb_typeof(properties) = 'object')
        );
        CREATE INDEX ix_ad_relations_tenant_project ON ad_relations (tenant_id, project_id);
        CREATE INDEX ix_ad_relations_source ON ad_relations (project_id, source_object_id);
        CREATE INDEX ix_ad_relations_target ON ad_relations (project_id, target_object_id);
        CREATE INDEX ix_ad_relations_type ON ad_relations (project_id, edge_type);

        CREATE TRIGGER trg_ad_principals_touch BEFORE UPDATE ON ad_principals
            FOR EACH ROW EXECUTE FUNCTION sac_touch_updated_at();
        CREATE TRIGGER trg_ad_relations_touch BEFORE UPDATE ON ad_relations
            FOR EACH ROW EXECUTE FUNCTION sac_touch_updated_at();

        ALTER TABLE ad_principals ENABLE ROW LEVEL SECURITY;
        ALTER TABLE ad_principals FORCE ROW LEVEL SECURITY;
        ALTER TABLE ad_relations ENABLE ROW LEVEL SECURITY;
        ALTER TABLE ad_relations FORCE ROW LEVEL SECURITY;
        """
    )

    read_pred = f"tenant_id = sac_current_tenant() AND sac_current_role() IN {READ_ROLES} AND sac_project_allowed(project_id)"
    write_pred = f"tenant_id = sac_current_tenant() AND sac_current_role() IN {WRITE_ROLES} AND sac_project_allowed(project_id)"
    for table in ("ad_principals", "ad_relations"):
        _exec(
            f"""
            CREATE POLICY {table}_select ON {table} FOR SELECT TO sac_app_user USING ({read_pred});
            CREATE POLICY {table}_insert ON {table} FOR INSERT TO sac_app_user WITH CHECK ({write_pred});
            CREATE POLICY {table}_update ON {table} FOR UPDATE TO sac_app_user USING ({write_pred}) WITH CHECK ({write_pred});
            CREATE POLICY {table}_delete ON {table} FOR DELETE TO sac_app_user USING ({write_pred});
            """
        )
    _exec("GRANT SELECT, INSERT, UPDATE, DELETE ON ad_principals, ad_relations TO sac_app_user;")


def downgrade() -> None:
    _exec(
        """
        DROP TABLE IF EXISTS ad_relations CASCADE;
        DROP TABLE IF EXISTS ad_principals CASCADE;
        """
    )
