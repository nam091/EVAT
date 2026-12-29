"""EVAT v2.1.0 big update: layers, manual override persistence, evidence attachments, knowledge overrides.

Revision ID: 0002_evat_v21_big_update
Revises: 0001_initial_evat_core
Create Date: 2026-12-29
"""
from __future__ import annotations

from alembic import op

from app.models import PROJECT_DATA_TABLES, Base

revision = "0002_evat_v21_big_update"
down_revision = "0001_initial_evat_core"
branch_labels = None
depends_on = None

TENANT_RLS_TABLES = ("knowledge_overrides",)


def _enable_rls(table: str) -> None:
    op.execute(f"ALTER TABLE {table} ENABLE ROW LEVEL SECURITY")
    op.execute(f"ALTER TABLE {table} FORCE ROW LEVEL SECURITY")
    op.execute(f"DROP POLICY IF EXISTS tenant_isolation ON {table}")
    op.execute(
        f"CREATE POLICY tenant_isolation ON {table} "
        "USING (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid) "
        "WITH CHECK (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid)"
    )


def upgrade() -> None:
    bind = op.get_bind()
    op.execute("CREATE EXTENSION IF NOT EXISTS pgcrypto")
    op.execute("ALTER TABLE graph_nodes ADD COLUMN IF NOT EXISTS layers JSONB")
    op.execute("UPDATE graph_nodes SET layers = jsonb_build_array(layer) WHERE layers IS NULL OR layers = '[]'::jsonb")
    op.execute("ALTER TABLE graph_nodes ALTER COLUMN layers SET DEFAULT '[]'::jsonb")
    op.execute("ALTER TABLE graph_nodes ALTER COLUMN layers SET NOT NULL")
    op.execute("ALTER TABLE graph_nodes ADD COLUMN IF NOT EXISTS manual_overrides JSONB")
    op.execute("ALTER TABLE graph_nodes ADD COLUMN IF NOT EXISTS merged_from_keys JSONB")
    op.execute("UPDATE graph_nodes SET manual_overrides = '[]'::jsonb WHERE manual_overrides IS NULL")
    op.execute("UPDATE graph_nodes SET merged_from_keys = '[]'::jsonb WHERE merged_from_keys IS NULL")
    op.execute("ALTER TABLE graph_nodes ALTER COLUMN manual_overrides SET DEFAULT '[]'::jsonb")
    op.execute("ALTER TABLE graph_nodes ALTER COLUMN merged_from_keys SET DEFAULT '[]'::jsonb")
    op.execute("ALTER TABLE graph_nodes ALTER COLUMN manual_overrides SET NOT NULL")
    op.execute("ALTER TABLE graph_nodes ALTER COLUMN merged_from_keys SET NOT NULL")

    Base.metadata.create_all(bind=bind)

    for table in PROJECT_DATA_TABLES:
        _enable_rls(table)
    for table in TENANT_RLS_TABLES:
        _enable_rls(table)

    op.execute(
        """
        CREATE OR REPLACE FUNCTION evat_append_only_guard() RETURNS trigger
        LANGUAGE plpgsql AS $$
        DECLARE
          pid uuid;
          pstatus text;
        BEGIN
          IF TG_TABLE_NAME = 'projects' THEN
            pid := OLD.id;
          ELSE
            pid := OLD.project_id;
          END IF;
          IF pid IS NOT NULL THEN
            SELECT status INTO pstatus FROM projects WHERE id = pid;
            IF pstatus = 'FINALIZED' THEN
              RAISE EXCEPTION 'EVAT_APPEND_ONLY: project % is FINALIZED; delete is blocked', pid USING ERRCODE = 'P0001';
            END IF;
          END IF;
          RETURN OLD;
        END $$;
        """
    )

    for table in PROJECT_DATA_TABLES:
        op.execute(f"DROP TRIGGER IF EXISTS evat_append_only_guard ON {table}")
        op.execute(
            f"CREATE TRIGGER evat_append_only_guard BEFORE DELETE ON {table} "
            "FOR EACH ROW EXECUTE FUNCTION evat_append_only_guard()"
        )

    op.execute(
        """
        DO $$
        BEGIN
          IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'evat_app') THEN
            GRANT USAGE ON SCHEMA public TO evat_app;
            GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO evat_app;
            GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA public TO evat_app;
          END IF;
        END $$;
        """
    )


def downgrade() -> None:
    op.drop_table("knowledge_overrides")
    op.drop_table("evidence_attachments")
    op.execute("ALTER TABLE graph_nodes DROP COLUMN IF EXISTS merged_from_keys")
    op.execute("ALTER TABLE graph_nodes DROP COLUMN IF EXISTS manual_overrides")
    op.execute("ALTER TABLE graph_nodes DROP COLUMN IF EXISTS layers")
