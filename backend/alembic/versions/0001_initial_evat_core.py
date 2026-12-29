"""EVAT v2.0.0 initial unified schema, RLS and append-only guard.

Revision ID: 0001_initial_evat_core
Revises:
Create Date: 2026-12-29
"""
from __future__ import annotations

from alembic import op

from app.models import PROJECT_DATA_TABLES, Base

revision = "0001_initial_evat_core"
down_revision = None
branch_labels = None
depends_on = None


def upgrade() -> None:
    bind = op.get_bind()
    op.execute("CREATE EXTENSION IF NOT EXISTS pgcrypto")
    Base.metadata.create_all(bind=bind)

    tables = ", ".join(f"'{t}'" for t in PROJECT_DATA_TABLES)
    op.execute(
        f"""
        DO $$
        DECLARE t text;
        BEGIN
          FOREACH t IN ARRAY ARRAY[{tables}] LOOP
            EXECUTE format('ALTER TABLE %I ENABLE ROW LEVEL SECURITY', t);
            EXECUTE format('ALTER TABLE %I FORCE ROW LEVEL SECURITY', t);
            EXECUTE format('DROP POLICY IF EXISTS tenant_isolation ON %I', t);
            EXECUTE format(
              'CREATE POLICY tenant_isolation ON %I USING (tenant_id = NULLIF(current_setting(''app.tenant_id'', true), '''')::uuid) WITH CHECK (tenant_id = NULLIF(current_setting(''app.tenant_id'', true), '''')::uuid)',
              t
            );
          END LOOP;
        END $$;
        """
    )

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
    bind = op.get_bind()
    for table in PROJECT_DATA_TABLES:
        op.execute(f"DROP TRIGGER IF EXISTS evat_append_only_guard ON {table}")
    op.execute("DROP FUNCTION IF EXISTS evat_append_only_guard()")
    Base.metadata.drop_all(bind=bind)
