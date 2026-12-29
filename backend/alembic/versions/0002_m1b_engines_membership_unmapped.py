"""milestone 1B: findings queryable metadata, project memberships, unmapped VA queue

Revision ID: 0002_m1b_engines
Revises: 0001_initial
Create Date: 2026-12-25

- findings: evidence -> evidence_summary, add target_key + jira_pushed_at (queryable metadata
  visible to DEV_INFRA / RISK_OWNER while encrypted payload columns stay hidden).
- project_memberships: DB-backed project assignment so a SAC creator can operate on a project
  immediately after POST /projects without weakening cross-tenant RLS or granting PLATFORM_ADMIN.
- unmapped_va_queue: bulk-bind queue for unmatched VA findings, with (tenant_id, project_id),
  composite FK to projects and ENABLE + FORCE RLS.
"""
from __future__ import annotations

from alembic import op

revision = "0002_m1b_engines"
down_revision = "0001_initial"
branch_labels = None
depends_on = None

READ_ROLES = "('SECURITY_AUDITOR','RISK_OWNER','SAC_LEAD','SAC_ENGINEER','DEV_INFRA')"
SAC_ROLES = "('SAC_LEAD','SAC_ENGINEER')"


def _exec(sql: str) -> None:
    op.execute(sql)


def upgrade() -> None:
    _exec(
        """
        ALTER TABLE projects ADD COLUMN last_k8s_analysis jsonb;
        ALTER TABLE projects ADD COLUMN last_k8s_ingested_at timestamptz;
        ALTER TABLE findings RENAME COLUMN evidence TO evidence_summary;
        ALTER TABLE findings ADD COLUMN target_key text;
        ALTER TABLE findings ADD COLUMN jira_pushed_at timestamptz;
        CREATE INDEX ix_findings_project_target_key ON findings (project_id, target_key);

        CREATE OR REPLACE FUNCTION sac_findings_guard() RETURNS trigger
        LANGUAGE plpgsql AS $$
        DECLARE
            r text := sac_current_role();
        BEGIN
            IF TG_OP = 'UPDATE' THEN
                IF NEW.fingerprint IS DISTINCT FROM OLD.fingerprint
                   OR NEW.project_id IS DISTINCT FROM OLD.project_id
                   OR NEW.tenant_id IS DISTINCT FROM OLD.tenant_id THEN
                    RAISE EXCEPTION 'findings: fingerprint/project_id/tenant_id are immutable'
                        USING ERRCODE = 'check_violation';
                END IF;
            END IF;

            IF r IN ('SAC_LEAD','SAC_ENGINEER') THEN
                IF NEW.disposition = 'ACCEPT' AND (TG_OP = 'INSERT' OR OLD.disposition IS DISTINCT FROM 'ACCEPT') THEN
                    RAISE EXCEPTION 'SoD violation: role % cannot set disposition=ACCEPT (Risk Owner only)', r
                        USING ERRCODE = 'insufficient_privilege';
                END IF;
            ELSIF r = 'DEV_INFRA' THEN
                IF TG_OP <> 'UPDATE' THEN
                    RAISE EXCEPTION 'SoD violation: DEV_INFRA cannot % findings', lower(TG_OP)
                        USING ERRCODE = 'insufficient_privilege';
                END IF;
                IF NEW.status NOT IN ('OPEN','IN_PROGRESS','READY_FOR_RETEST') THEN
                    RAISE EXCEPTION 'SoD violation: DEV_INFRA cannot set finding status=% (max READY_FOR_RETEST)', NEW.status
                        USING ERRCODE = 'insufficient_privilege';
                END IF;
                IF NEW.disposition IS DISTINCT FROM OLD.disposition
                   OR NEW.risk_acceptance_review_date IS DISTINCT FROM OLD.risk_acceptance_review_date
                   OR NEW.jira_issue_key IS DISTINCT FROM OLD.jira_issue_key
                   OR NEW.jira_pushed_at IS DISTINCT FROM OLD.jira_pushed_at
                   OR NEW.vex_status IS DISTINCT FROM OLD.vex_status
                   OR NEW.severity IS DISTINCT FROM OLD.severity
                   OR NEW.owner_team IS DISTINCT FROM OLD.owner_team
                   OR NEW.owner_type IS DISTINCT FROM OLD.owner_type
                   OR NEW.jira_tag IS DISTINCT FROM OLD.jira_tag
                   OR NEW.title IS DISTINCT FROM OLD.title
                   OR NEW.rule_id IS DISTINCT FROM OLD.rule_id
                   OR NEW.target_key IS DISTINCT FROM OLD.target_key
                   OR NEW.evidence_summary IS DISTINCT FROM OLD.evidence_summary
                   OR NEW.recommendation IS DISTINCT FROM OLD.recommendation
                   OR NEW.sac_exploit_notes_enc IS DISTINCT FROM OLD.sac_exploit_notes_enc
                   OR NEW.va_raw_evidence_enc IS DISTINCT FROM OLD.va_raw_evidence_enc
                   OR NEW.dek_wrapped IS DISTINCT FROM OLD.dek_wrapped THEN
                    RAISE EXCEPTION 'SoD violation: DEV_INFRA may only update finding status'
                        USING ERRCODE = 'insufficient_privilege';
                END IF;
            ELSIF r = 'RISK_OWNER' THEN
                IF TG_OP <> 'UPDATE' THEN
                    RAISE EXCEPTION 'SoD violation: RISK_OWNER cannot % findings', lower(TG_OP)
                        USING ERRCODE = 'insufficient_privilege';
                END IF;
                IF NEW.disposition <> 'ACCEPT' THEN
                    RAISE EXCEPTION 'SoD violation: RISK_OWNER updates must set disposition=ACCEPT'
                        USING ERRCODE = 'insufficient_privilege';
                END IF;
                IF NEW.status IS DISTINCT FROM OLD.status
                   OR NEW.jira_issue_key IS DISTINCT FROM OLD.jira_issue_key
                   OR NEW.jira_pushed_at IS DISTINCT FROM OLD.jira_pushed_at
                   OR NEW.vex_status IS DISTINCT FROM OLD.vex_status
                   OR NEW.severity IS DISTINCT FROM OLD.severity
                   OR NEW.owner_team IS DISTINCT FROM OLD.owner_team
                   OR NEW.owner_type IS DISTINCT FROM OLD.owner_type
                   OR NEW.jira_tag IS DISTINCT FROM OLD.jira_tag
                   OR NEW.title IS DISTINCT FROM OLD.title
                   OR NEW.rule_id IS DISTINCT FROM OLD.rule_id
                   OR NEW.target_key IS DISTINCT FROM OLD.target_key
                   OR NEW.evidence_summary IS DISTINCT FROM OLD.evidence_summary
                   OR NEW.recommendation IS DISTINCT FROM OLD.recommendation
                   OR NEW.sac_exploit_notes_enc IS DISTINCT FROM OLD.sac_exploit_notes_enc
                   OR NEW.va_raw_evidence_enc IS DISTINCT FROM OLD.va_raw_evidence_enc
                   OR NEW.dek_wrapped IS DISTINCT FROM OLD.dek_wrapped THEN
                    RAISE EXCEPTION 'SoD violation: RISK_OWNER may only update disposition and risk_acceptance_review_date'
                        USING ERRCODE = 'insufficient_privilege';
                END IF;
            END IF;
            RETURN NEW;
        END;
        $$;

        CREATE TABLE project_memberships (
            project_id uuid NOT NULL,
            user_subject text NOT NULL,
            tenant_id text NOT NULL,
            role text NOT NULL,
            granted_by text NOT NULL,
            created_at timestamptz NOT NULL DEFAULT now(),
            PRIMARY KEY (project_id, user_subject),
            CONSTRAINT fk_project_memberships_project FOREIGN KEY (tenant_id, project_id)
                REFERENCES projects(tenant_id, project_id) ON DELETE CASCADE,
            CONSTRAINT ck_project_memberships_role_valid CHECK (
                role IN ('SECURITY_AUDITOR','RISK_OWNER','SAC_LEAD','SAC_ENGINEER','DEV_INFRA')
            )
        );
        CREATE INDEX ix_project_memberships_tenant_subject ON project_memberships (tenant_id, user_subject);

        ALTER TABLE project_memberships ENABLE ROW LEVEL SECURITY;
        ALTER TABLE project_memberships FORCE ROW LEVEL SECURITY;

        CREATE POLICY project_memberships_select ON project_memberships FOR SELECT TO sac_app_user
            USING (
                tenant_id = sac_current_tenant()
                AND (
                    (
                        sac_current_role() IN ('SECURITY_AUDITOR','RISK_OWNER','SAC_LEAD','SAC_ENGINEER','DEV_INFRA')
                        AND user_subject = COALESCE(current_setting('app.current_subject', true), '')
                    )
                    OR sac_current_role() = 'SECURITY_AUDITOR'
                    OR (sac_current_role() IN ('SAC_LEAD','SAC_ENGINEER') AND sac_project_allowed(project_id))
                )
            );
        CREATE POLICY project_memberships_insert ON project_memberships FOR INSERT TO sac_app_user
            WITH CHECK (
                tenant_id = sac_current_tenant()
                AND sac_current_role() IN ('SAC_LEAD','SAC_ENGINEER')
                AND (
                    user_subject = COALESCE(current_setting('app.current_subject', true), '')
                    OR sac_project_allowed(project_id)
                )
            );
        CREATE POLICY project_memberships_update ON project_memberships FOR UPDATE TO sac_app_user
            USING (
                tenant_id = sac_current_tenant()
                AND sac_current_role() IN ('SAC_LEAD','SAC_ENGINEER')
                AND sac_project_allowed(project_id)
            )
            WITH CHECK (
                tenant_id = sac_current_tenant()
                AND sac_current_role() IN ('SAC_LEAD','SAC_ENGINEER')
                AND sac_project_allowed(project_id)
            );
        CREATE POLICY project_memberships_delete ON project_memberships FOR DELETE TO sac_app_user
            USING (
                tenant_id = sac_current_tenant()
                AND sac_current_role() IN ('SAC_LEAD','SAC_ENGINEER')
                AND sac_project_allowed(project_id)
            );

        CREATE TABLE unmapped_va_queue (
            unmapped_id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
            tenant_id text NOT NULL,
            project_id uuid NOT NULL,
            unmapped_target text NOT NULL,
            target_kind text NOT NULL,
            total_findings integer NOT NULL DEFAULT 0,
            severity_breakdown jsonb NOT NULL DEFAULT '{}'::jsonb,
            sample_cves jsonb NOT NULL DEFAULT '[]'::jsonb,
            records jsonb NOT NULL DEFAULT '[]'::jsonb,
            status text NOT NULL DEFAULT 'OPEN',
            bound_asset_key text,
            bound_owner_type text,
            bound_by text,
            bound_at timestamptz,
            created_at timestamptz NOT NULL DEFAULT now(),
            updated_at timestamptz NOT NULL DEFAULT now(),
            CONSTRAINT fk_unmapped_va_queue_project FOREIGN KEY (tenant_id, project_id)
                REFERENCES projects(tenant_id, project_id) ON DELETE CASCADE,
            CONSTRAINT uq_unmapped_va_queue_project_target UNIQUE (project_id, unmapped_target),
            CONSTRAINT ck_unmapped_va_queue_target_kind CHECK (target_kind IN ('IMAGE','HOST')),
            CONSTRAINT ck_unmapped_va_queue_status CHECK (status IN ('OPEN','BOUND','IGNORED')),
            CONSTRAINT ck_unmapped_va_queue_owner_type CHECK (
                bound_owner_type IS NULL OR bound_owner_type IN ('APP','INFRA_SIDECAR','SHARED_BASE')
            )
        );
        CREATE INDEX ix_unmapped_va_queue_tenant_project ON unmapped_va_queue (tenant_id, project_id);

        ALTER TABLE unmapped_va_queue ENABLE ROW LEVEL SECURITY;
        ALTER TABLE unmapped_va_queue FORCE ROW LEVEL SECURITY;

        CREATE POLICY unmapped_va_queue_select ON unmapped_va_queue FOR SELECT TO sac_app_user
            USING (
                tenant_id = sac_current_tenant()
                AND sac_current_role() IN ('SECURITY_AUDITOR','RISK_OWNER','SAC_LEAD','SAC_ENGINEER','DEV_INFRA')
                AND sac_project_allowed(project_id)
            );
        CREATE POLICY unmapped_va_queue_insert ON unmapped_va_queue FOR INSERT TO sac_app_user
            WITH CHECK (
                tenant_id = sac_current_tenant()
                AND sac_current_role() IN ('SAC_LEAD','SAC_ENGINEER')
                AND sac_project_allowed(project_id)
            );
        CREATE POLICY unmapped_va_queue_update ON unmapped_va_queue FOR UPDATE TO sac_app_user
            USING (
                tenant_id = sac_current_tenant()
                AND sac_current_role() IN ('SAC_LEAD','SAC_ENGINEER')
                AND sac_project_allowed(project_id)
            )
            WITH CHECK (
                tenant_id = sac_current_tenant()
                AND sac_current_role() IN ('SAC_LEAD','SAC_ENGINEER')
                AND sac_project_allowed(project_id)
            );
        CREATE POLICY unmapped_va_queue_delete ON unmapped_va_queue FOR DELETE TO sac_app_user
            USING (
                tenant_id = sac_current_tenant()
                AND sac_current_role() IN ('SAC_LEAD','SAC_ENGINEER')
                AND sac_project_allowed(project_id)
            );

        CREATE TRIGGER trg_unmapped_va_queue_touch BEFORE UPDATE ON unmapped_va_queue
            FOR EACH ROW EXECUTE FUNCTION sac_touch_updated_at();

        GRANT SELECT, INSERT, UPDATE, DELETE ON project_memberships, unmapped_va_queue TO sac_app_user;
        """
    )


def downgrade() -> None:
    _exec(
        """
        DROP TABLE IF EXISTS unmapped_va_queue CASCADE;
        DROP TABLE IF EXISTS project_memberships CASCADE;
        DROP INDEX IF EXISTS ix_findings_project_target_key;
        ALTER TABLE findings DROP COLUMN IF EXISTS jira_pushed_at;
        ALTER TABLE findings DROP COLUMN IF EXISTS target_key;
        ALTER TABLE findings RENAME COLUMN evidence_summary TO evidence;

        CREATE OR REPLACE FUNCTION sac_findings_guard() RETURNS trigger
        LANGUAGE plpgsql AS $$
        DECLARE
            r text := sac_current_role();
        BEGIN
            IF TG_OP = 'UPDATE' THEN
                IF NEW.fingerprint IS DISTINCT FROM OLD.fingerprint
                   OR NEW.project_id IS DISTINCT FROM OLD.project_id
                   OR NEW.tenant_id IS DISTINCT FROM OLD.tenant_id THEN
                    RAISE EXCEPTION 'findings: fingerprint/project_id/tenant_id are immutable'
                        USING ERRCODE = 'check_violation';
                END IF;
            END IF;

            IF r IN ('SAC_LEAD','SAC_ENGINEER') THEN
                IF NEW.disposition = 'ACCEPT' AND (TG_OP = 'INSERT' OR OLD.disposition IS DISTINCT FROM 'ACCEPT') THEN
                    RAISE EXCEPTION 'SoD violation: role % cannot set disposition=ACCEPT (Risk Owner only)', r
                        USING ERRCODE = 'insufficient_privilege';
                END IF;
            ELSIF r = 'DEV_INFRA' THEN
                IF TG_OP <> 'UPDATE' THEN
                    RAISE EXCEPTION 'SoD violation: DEV_INFRA cannot % findings', lower(TG_OP)
                        USING ERRCODE = 'insufficient_privilege';
                END IF;
                IF NEW.status NOT IN ('OPEN','IN_PROGRESS','READY_FOR_RETEST') THEN
                    RAISE EXCEPTION 'SoD violation: DEV_INFRA cannot set finding status=% (max READY_FOR_RETEST)', NEW.status
                        USING ERRCODE = 'insufficient_privilege';
                END IF;
                IF NEW.disposition IS DISTINCT FROM OLD.disposition
                   OR NEW.risk_acceptance_review_date IS DISTINCT FROM OLD.risk_acceptance_review_date
                   OR NEW.jira_issue_key IS DISTINCT FROM OLD.jira_issue_key
                   OR NEW.vex_status IS DISTINCT FROM OLD.vex_status
                   OR NEW.severity IS DISTINCT FROM OLD.severity
                   OR NEW.owner_team IS DISTINCT FROM OLD.owner_team
                   OR NEW.owner_type IS DISTINCT FROM OLD.owner_type
                   OR NEW.jira_tag IS DISTINCT FROM OLD.jira_tag
                   OR NEW.title IS DISTINCT FROM OLD.title
                   OR NEW.rule_id IS DISTINCT FROM OLD.rule_id
                   NEW.evidence IS DISTINCT FROM OLD.evidence_summary
                   OR NEW.recommendation IS DISTINCT FROM OLD.recommendation
                   OR NEW.sac_exploit_notes_enc IS DISTINCT FROM OLD.sac_exploit_notes_enc
                   OR NEW.va_raw_evidence_enc IS DISTINCT FROM OLD.va_raw_evidence_enc
                   OR NEW.dek_wrapped IS DISTINCT FROM OLD.dek_wrapped THEN
                    RAISE EXCEPTION 'SoD violation: DEV_INFRA may only update finding status'
                        USING ERRCODE = 'insufficient_privilege';
                END IF;
            ELSIF r = 'RISK_OWNER' THEN
                IF TG_OP <> 'UPDATE' THEN
                    RAISE EXCEPTION 'SoD violation: RISK_OWNER cannot % findings', lower(TG_OP)
                        USING ERRCODE = 'insufficient_privilege';
                END IF;
                IF NEW.disposition <> 'ACCEPT' THEN
                    RAISE EXCEPTION 'SoD violation: RISK_OWNER updates must set disposition=ACCEPT'
                        USING ERRCODE = 'insufficient_privilege';
                END IF;
                IF NEW.status IS DISTINCT FROM OLD.status
                   OR NEW.jira_issue_key IS DISTINCT FROM OLD.jira_issue_key
                   OR NEW.vex_status IS DISTINCT FROM OLD.vex_status
                   OR NEW.severity IS DISTINCT FROM OLD.severity
                   OR NEW.owner_team IS DISTINCT FROM OLD.owner_team
                   OR NEW.owner_type IS DISTINCT FROM OLD.owner_type
                   OR NEW.jira_tag IS DISTINCT FROM OLD.jira_tag
                   OR NEW.title IS DISTINCT FROM OLD.title
                   OR NEW.rule_id IS DISTINCT FROM OLD.rule_id
                   NEW.evidence IS DISTINCT FROM OLD.evidence_summary
                   OR NEW.recommendation IS DISTINCT FROM OLD.recommendation
                   OR NEW.sac_exploit_notes_enc IS DISTINCT FROM OLD.sac_exploit_notes_enc
                   OR NEW.va_raw_evidence_enc IS DISTINCT FROM OLD.va_raw_evidence_enc
                   OR NEW.dek_wrapped IS DISTINCT FROM OLD.dek_wrapped THEN
                    RAISE EXCEPTION 'SoD violation: RISK_OWNER may only update disposition and risk_acceptance_review_date'
                        USING ERRCODE = 'insufficient_privilege';
                END IF;
            END IF;
            RETURN NEW;
        END;
        $$;

        ALTER TABLE projects DROP COLUMN IF EXISTS last_k8s_ingested_at;
        ALTER TABLE projects DROP COLUMN IF EXISTS last_k8s_analysis;
        """
    )
