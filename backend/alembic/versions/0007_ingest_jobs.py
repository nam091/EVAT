"""milestone 4.2: background VA multi-file ingest jobs + RLS 14 tables

Revision ID: 0007_ingest_jobs
Revises: 0006_va_compliance_metadata
Create Date: 2026-12-27

- ingest_jobs: durable progress for background multi-file VA ingestion (VA_MULTI),
  tracking files, bytes, records, findings, compliance and unmapped groups.
- ENABLE + FORCE RLS: VA_LEAD/VA_ENGINEER CRUD within tenant + project allowlist;
  DEV_INFRA SELECT only; PLATFORM_ADMIN has no policy (0 rows, writes rejected).
"""
from __future__ import annotations

from alembic import op

revision = "0007_ingest_jobs"
down_revision = "0006_va_compliance_metadata"
branch_labels = None
depends_on = None

READ_ROLES = "('VA_LEAD','VA_ENGINEER','DEV_INFRA')"
WRITE_ROLES = "('VA_LEAD','VA_ENGINEER')"


def _exec(sql: str) -> None:
    op.execute(sql)


def upgrade() -> None:
    _exec(
        """
        CREATE TABLE ingest_jobs (
            job_id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
            tenant_id text NOT NULL,
            project_id uuid NOT NULL,
            created_by text NOT NULL,
            job_type text NOT NULL DEFAULT 'VA_MULTI',
            status text NOT NULL DEFAULT 'QUEUED',
            files_total integer NOT NULL DEFAULT 0,
            files_done integer NOT NULL DEFAULT 0,
            current_file text,
            bytes_total bigint NOT NULL DEFAULT 0,
            records_processed integer NOT NULL DEFAULT 0,
            findings_created integer NOT NULL DEFAULT 0,
            findings_updated integer NOT NULL DEFAULT 0,
            compliance_processed integer NOT NULL DEFAULT 0,
            unmapped_groups integer NOT NULL DEFAULT 0,
            error_message text,
            created_at timestamptz NOT NULL DEFAULT now(),
            updated_at timestamptz NOT NULL DEFAULT now(),
            finished_at timestamptz,
            CONSTRAINT fk_ingest_jobs_project FOREIGN KEY (tenant_id, project_id)
                REFERENCES projects(tenant_id, project_id) ON DELETE CASCADE,
            CONSTRAINT ck_ingest_jobs_job_type CHECK (job_type IN ('VA_MULTI')),
            CONSTRAINT ck_ingest_jobs_status CHECK (
                status IN ('QUEUED','RUNNING','CANCELLING','CANCELLED','COMPLETED','FAILED')
            ),
            CONSTRAINT ck_ingest_jobs_counts CHECK (
                files_total >= 0 AND files_done >= 0 AND bytes_total >= 0
                AND records_processed >= 0 AND findings_created >= 0 AND findings_updated >= 0
                AND compliance_processed >= 0 AND unmapped_groups >= 0
            )
        );
        CREATE INDEX ix_ingest_jobs_tenant_project ON ingest_jobs (tenant_id, project_id);
        CREATE INDEX ix_ingest_jobs_project_created ON ingest_jobs (project_id, created_at DESC);
        CREATE INDEX ix_ingest_jobs_status ON ingest_jobs (status);

        ALTER TABLE ingest_jobs ENABLE ROW LEVEL SECURITY;
        ALTER TABLE ingest_jobs FORCE ROW LEVEL SECURITY;
        """
    )

    read_pred = f"tenant_id = sac_current_tenant() AND sac_current_role() IN {READ_ROLES} AND sac_project_allowed(project_id)"
    write_pred = f"tenant_id = sac_current_tenant() AND sac_current_role() IN {WRITE_ROLES} AND sac_project_allowed(project_id)"
    _exec(
        f"""
        CREATE POLICY ingest_jobs_select ON ingest_jobs FOR SELECT TO sac_app_user USING ({read_pred});
        CREATE POLICY ingest_jobs_insert ON ingest_jobs FOR INSERT TO sac_app_user WITH CHECK ({write_pred});
        CREATE POLICY ingest_jobs_update ON ingest_jobs FOR UPDATE TO sac_app_user USING ({write_pred}) WITH CHECK ({write_pred});
        CREATE POLICY ingest_jobs_delete ON ingest_jobs FOR DELETE TO sac_app_user USING ({write_pred});
        GRANT SELECT, INSERT, UPDATE, DELETE ON ingest_jobs TO sac_app_user;
        """
    )


def downgrade() -> None:
    _exec("DROP TABLE IF EXISTS ingest_jobs CASCADE;")
