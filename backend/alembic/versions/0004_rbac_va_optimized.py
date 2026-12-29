"""RBAC 4 roles for the VA team + GRC approval fields (external_approver_name, approval_reference, recorded_by)

Revision ID: 0004_rbac_va_optimized
Revises: 0003_m2_ai_advisory
Create Date: 2026-12-25

Roles after this migration:
- VA_LEAD: full technical rights in every project of its own tenant (sac_project_allowed() = true),
  the ONLY role allowed to manage members, update projects.ai_policy/glossary_terms, record
  disposition=ACCEPT + INSERT assessment_snapshots, and read GET /audit/events.
- VA_ENGINEER: creates projects (self-membership), full technical rights on assigned projects,
  Maker-Checker blocked from ACCEPT / snapshots / project policy / members / audit at API + DB.
- DEV_INFRA: assigned projects only, answers 5 verification fields, finding status max
  READY_FOR_RETEST, no exploit notes, no AI, no CLOSED/ACCEPT.
- PLATFORM_ADMIN: /admin/* only, zero rows on all 11 project-data tables, no kms:Decrypt.
"""
from __future__ import annotations

from alembic import op

revision = "0004_rbac_va_optimized"
down_revision = "0003_m2_ai_advisory"
branch_labels = None
depends_on = None

TABLES = (
    "projects",
    "assets",
    "flows",
    "diagrams",
    "findings",
    "finding_affected_assets",
    "assumptions",
    "assessment_snapshots",
    "project_memberships",
    "unmapped_va_queue",
    "ai_advisory_proposals",
)
READ_ROLES = "('VA_LEAD','VA_ENGINEER','DEV_INFRA')"
WRITE_ROLES = "('VA_LEAD','VA_ENGINEER')"


def _exec(sql: str) -> None:
    op.execute(sql)


def _drop_all_policies() -> None:
    _exec(
        """
        DO $$
        DECLARE pol record;
        BEGIN
            FOR pol IN
                SELECT schemaname, tablename, policyname
                  FROM pg_policies
                 WHERE schemaname = 'public'
                   AND tablename = ANY (ARRAY[
                       'projects','assets','flows','diagrams','findings','finding_affected_assets',
                       'assumptions','assessment_snapshots','project_memberships','unmapped_va_queue',
                       'ai_advisory_proposals'
                   ])
            LOOP
                EXECUTE format('DROP POLICY IF EXISTS %I ON %I.%I', pol.policyname, pol.schemaname, pol.tablename);
            END LOOP;
        END $$;
        """
    )


def upgrade() -> None:
    _exec(
        """
        ALTER TABLE findings ADD COLUMN external_approver_name text;
        ALTER TABLE findings ADD COLUMN approval_reference text;
        ALTER TABLE assessment_snapshots ADD COLUMN external_approver_name text;
        ALTER TABLE assessment_snapshots ADD COLUMN approval_reference text;
        ALTER TABLE assessment_snapshots ADD COLUMN recorded_by text;

        -- Backfill runs as sac_owner: temporarily lift FORCE RLS (owner bypasses RLS) and the
        -- append-only trigger so legacy ACCEPT rows/snapshots receive GRC placeholders before CHECK.
        ALTER TABLE findings NO FORCE ROW LEVEL SECURITY;
        ALTER TABLE assessment_snapshots NO FORCE ROW LEVEL SECURITY;
        ALTER TABLE assessment_snapshots DISABLE TRIGGER trg_snapshots_append_only;

        UPDATE findings
           SET external_approver_name = COALESCE(NULLIF(trim(external_approver_name), ''), 'LEGACY_RISK_OWNER'),
               approval_reference = COALESCE(NULLIF(trim(approval_reference), ''), 'LEGACY_APPROVAL')
         WHERE disposition = 'ACCEPT';

        UPDATE assessment_snapshots
           SET external_approver_name = COALESCE(external_approver_name, 'LEGACY_RISK_OWNER'),
               approval_reference = COALESCE(approval_reference, 'LEGACY_APPROVAL'),
               recorded_by = COALESCE(recorded_by, approved_by);

        ALTER TABLE findings DROP CONSTRAINT IF EXISTS ck_findings_accept_requires_review_date;
        ALTER TABLE findings ADD CONSTRAINT ck_findings_accept_requires_approval_fields CHECK (
            disposition <> 'ACCEPT' OR (
                risk_acceptance_review_date IS NOT NULL
                AND external_approver_name IS NOT NULL AND length(trim(external_approver_name)) > 0
                AND approval_reference IS NOT NULL AND length(trim(approval_reference)) > 0
            )
        );
        ALTER TABLE assessment_snapshots ADD CONSTRAINT ck_assessment_snapshots_approval_fields CHECK (
            external_approver_name IS NOT NULL AND length(trim(external_approver_name)) > 0
            AND approval_reference IS NOT NULL AND length(trim(approval_reference)) > 0
            AND recorded_by IS NOT NULL AND length(trim(recorded_by)) > 0
        );

        ALTER TABLE assessment_snapshots ENABLE TRIGGER trg_snapshots_append_only;
        ALTER TABLE findings FORCE ROW LEVEL SECURITY;
        ALTER TABLE assessment_snapshots FORCE ROW LEVEL SECURITY;
        """
    )

    _exec(
        """
        ALTER TABLE project_memberships NO FORCE ROW LEVEL SECURITY;
        ALTER TABLE project_memberships DROP CONSTRAINT IF EXISTS ck_project_memberships_role_valid;
        UPDATE project_memberships
           SET role = CASE role
               WHEN 'SAC_LEAD' THEN 'VA_LEAD'
               WHEN 'SAC_ENGINEER' THEN 'VA_ENGINEER'
               WHEN 'RISK_OWNER' THEN 'VA_LEAD'
               WHEN 'SECURITY_AUDITOR' THEN 'VA_LEAD'
               ELSE role
           END
         WHERE role IN ('SAC_LEAD','SAC_ENGINEER','RISK_OWNER','SECURITY_AUDITOR');
        ALTER TABLE project_memberships ADD CONSTRAINT ck_project_memberships_role_valid CHECK (
            role IN ('VA_LEAD','VA_ENGINEER','DEV_INFRA')
        );
        ALTER TABLE project_memberships FORCE ROW LEVEL SECURITY;
        """
    )

    _exec(
        """
        CREATE OR REPLACE FUNCTION sac_project_allowed(p_project_id uuid) RETURNS boolean
        LANGUAGE sql STABLE AS $$
          SELECT sac_current_role() = 'VA_LEAD'
              OR COALESCE(current_setting('app.allowed_project_ids', true), '') = '*'
              OR p_project_id::text = ANY (
                  string_to_array(COALESCE(current_setting('app.allowed_project_ids', true), ''), ',')
              )
        $$;
        """
    )

    _exec(
        """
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

            IF r = 'VA_LEAD' THEN
                IF NEW.disposition = 'ACCEPT' THEN
                    IF NEW.risk_acceptance_review_date IS NULL
                       OR NEW.external_approver_name IS NULL OR length(trim(NEW.external_approver_name)) = 0
                       OR NEW.approval_reference IS NULL OR length(trim(NEW.approval_reference)) = 0 THEN
                        RAISE EXCEPTION 'SoD violation: VA_LEAD ACCEPT requires risk_acceptance_review_date, external_approver_name and approval_reference'
                            USING ERRCODE = 'insufficient_privilege';
                    END IF;
                END IF;
            ELSIF r = 'VA_ENGINEER' THEN
                IF NEW.disposition = 'ACCEPT' THEN
                    RAISE EXCEPTION 'SoD violation: VA_ENGINEER cannot set disposition=ACCEPT (Maker-Checker: VA_LEAD only)'
                        USING ERRCODE = 'insufficient_privilege';
                END IF;
                IF TG_OP = 'UPDATE' AND OLD.disposition = 'ACCEPT' AND NEW.disposition IS DISTINCT FROM OLD.disposition THEN
                    RAISE EXCEPTION 'SoD violation: VA_ENGINEER cannot change a risk-accepted finding disposition'
                        USING ERRCODE = 'insufficient_privilege';
                END IF;
                IF NEW.risk_acceptance_review_date IS DISTINCT FROM (CASE WHEN TG_OP = 'UPDATE' THEN OLD.risk_acceptance_review_date ELSE NULL END)
                   OR NEW.external_approver_name IS DISTINCT FROM (CASE WHEN TG_OP = 'UPDATE' THEN OLD.external_approver_name ELSE NULL END)
                   OR NEW.approval_reference IS DISTINCT FROM (CASE WHEN TG_OP = 'UPDATE' THEN OLD.approval_reference ELSE NULL END) THEN
                    RAISE EXCEPTION 'SoD violation: VA_ENGINEER cannot set risk acceptance fields'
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
                   OR NEW.external_approver_name IS DISTINCT FROM OLD.external_approver_name
                   OR NEW.approval_reference IS DISTINCT FROM OLD.approval_reference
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
            END IF;
            RETURN NEW;
        END;
        $$;
        """
    )

    _drop_all_policies()

    read_pred = f"tenant_id = sac_current_tenant() AND sac_current_role() IN {READ_ROLES} AND sac_project_allowed(project_id)"
    write_pred = f"tenant_id = sac_current_tenant() AND sac_current_role() IN {WRITE_ROLES} AND sac_project_allowed(project_id)"

    _exec(
        f"""
        CREATE POLICY projects_select ON projects FOR SELECT TO sac_app_user USING ({read_pred});
        CREATE POLICY projects_insert ON projects FOR INSERT TO sac_app_user
            WITH CHECK (tenant_id = sac_current_tenant() AND sac_current_role() IN {WRITE_ROLES});
        CREATE POLICY projects_update ON projects FOR UPDATE TO sac_app_user
            USING (tenant_id = sac_current_tenant() AND sac_current_role() = 'VA_LEAD' AND sac_project_allowed(project_id))
            WITH CHECK (tenant_id = sac_current_tenant() AND sac_current_role() = 'VA_LEAD' AND sac_project_allowed(project_id));
        """
    )

    for table in ("assets", "assumptions", "unmapped_va_queue"):
        _exec(
            f"""
            CREATE POLICY {table}_select ON {table} FOR SELECT TO sac_app_user USING ({read_pred});
            CREATE POLICY {table}_insert ON {table} FOR INSERT TO sac_app_user WITH CHECK ({write_pred});
            CREATE POLICY {table}_update ON {table} FOR UPDATE TO sac_app_user USING ({write_pred}) WITH CHECK ({write_pred});
            CREATE POLICY {table}_delete ON {table} FOR DELETE TO sac_app_user USING ({write_pred});
            """
        )

    _exec(
        f"""
        CREATE POLICY flows_select ON flows FOR SELECT TO sac_app_user USING ({read_pred});
        CREATE POLICY flows_insert ON flows FOR INSERT TO sac_app_user WITH CHECK ({write_pred});
        CREATE POLICY flows_delete ON flows FOR DELETE TO sac_app_user USING ({write_pred});
        CREATE POLICY flows_update ON flows FOR UPDATE TO sac_app_user
            USING (tenant_id = sac_current_tenant() AND sac_current_role() IN ('VA_LEAD','VA_ENGINEER','DEV_INFRA') AND sac_project_allowed(project_id))
            WITH CHECK (tenant_id = sac_current_tenant() AND sac_current_role() IN ('VA_LEAD','VA_ENGINEER','DEV_INFRA') AND sac_project_allowed(project_id));

        CREATE POLICY diagrams_select ON diagrams FOR SELECT TO sac_app_user USING ({read_pred});
        CREATE POLICY diagrams_insert ON diagrams FOR INSERT TO sac_app_user WITH CHECK ({write_pred});

        CREATE POLICY findings_select ON findings FOR SELECT TO sac_app_user USING ({read_pred});
        CREATE POLICY findings_insert ON findings FOR INSERT TO sac_app_user WITH CHECK ({write_pred});
        CREATE POLICY findings_update_va_lead ON findings FOR UPDATE TO sac_app_user
            USING (tenant_id = sac_current_tenant() AND sac_current_role() = 'VA_LEAD' AND sac_project_allowed(project_id))
            WITH CHECK (tenant_id = sac_current_tenant() AND sac_current_role() = 'VA_LEAD' AND sac_project_allowed(project_id));
        CREATE POLICY findings_update_va_engineer ON findings FOR UPDATE TO sac_app_user
            USING (tenant_id = sac_current_tenant() AND sac_current_role() = 'VA_ENGINEER' AND sac_project_allowed(project_id))
            WITH CHECK (tenant_id = sac_current_tenant() AND sac_current_role() = 'VA_ENGINEER' AND sac_project_allowed(project_id) AND disposition <> 'ACCEPT');
        CREATE POLICY findings_update_dev ON findings FOR UPDATE TO sac_app_user
            USING (tenant_id = sac_current_tenant() AND sac_current_role() = 'DEV_INFRA' AND sac_project_allowed(project_id))
            WITH CHECK (tenant_id = sac_current_tenant() AND sac_current_role() = 'DEV_INFRA' AND sac_project_allowed(project_id) AND status IN ('OPEN','IN_PROGRESS','READY_FOR_RETEST') AND disposition <> 'ACCEPT');

        CREATE POLICY finding_affected_assets_select ON finding_affected_assets FOR SELECT TO sac_app_user USING ({read_pred});
        CREATE POLICY finding_affected_assets_insert ON finding_affected_assets FOR INSERT TO sac_app_user WITH CHECK ({write_pred});
        CREATE POLICY finding_affected_assets_delete ON finding_affected_assets FOR DELETE TO sac_app_user USING ({write_pred});

        CREATE POLICY assessment_snapshots_select ON assessment_snapshots FOR SELECT TO sac_app_user USING ({read_pred});
        CREATE POLICY assessment_snapshots_insert ON assessment_snapshots FOR INSERT TO sac_app_user
            WITH CHECK (tenant_id = sac_current_tenant() AND sac_current_role() = 'VA_LEAD' AND sac_project_allowed(project_id));

        CREATE POLICY project_memberships_select ON project_memberships FOR SELECT TO sac_app_user
            USING (
                tenant_id = sac_current_tenant()
                AND (
                    (sac_current_role() IN {READ_ROLES} AND user_subject = COALESCE(current_setting('app.current_subject', true), ''))
                    OR sac_current_role() = 'VA_LEAD'
                    OR (sac_current_role() = 'VA_ENGINEER' AND sac_project_allowed(project_id))
                )
            );
        CREATE POLICY project_memberships_insert ON project_memberships FOR INSERT TO sac_app_user
            WITH CHECK (
                tenant_id = sac_current_tenant()
                AND (
                    (sac_current_role() = 'VA_LEAD' AND sac_project_allowed(project_id))
                    OR (
                        sac_current_role() = 'VA_ENGINEER'
                        AND user_subject = COALESCE(current_setting('app.current_subject', true), '')
                        AND granted_by = COALESCE(current_setting('app.current_subject', true), '')
                        AND role = 'VA_ENGINEER'
                    )
                )
            );
        CREATE POLICY project_memberships_update ON project_memberships FOR UPDATE TO sac_app_user
            USING (tenant_id = sac_current_tenant() AND sac_current_role() = 'VA_LEAD' AND sac_project_allowed(project_id))
            WITH CHECK (tenant_id = sac_current_tenant() AND sac_current_role() = 'VA_LEAD' AND sac_project_allowed(project_id));
        CREATE POLICY project_memberships_delete ON project_memberships FOR DELETE TO sac_app_user
            USING (tenant_id = sac_current_tenant() AND sac_current_role() = 'VA_LEAD' AND sac_project_allowed(project_id));

        CREATE POLICY ai_advisory_proposals_select ON ai_advisory_proposals FOR SELECT TO sac_app_user
            USING (tenant_id = sac_current_tenant() AND sac_current_role() IN ('VA_LEAD','VA_ENGINEER') AND sac_project_allowed(project_id));
        CREATE POLICY ai_advisory_proposals_insert ON ai_advisory_proposals FOR INSERT TO sac_app_user WITH CHECK ({write_pred});
        CREATE POLICY ai_advisory_proposals_update ON ai_advisory_proposals FOR UPDATE TO sac_app_user USING ({write_pred}) WITH CHECK ({write_pred});
        """
    )


def downgrade() -> None:
    _drop_all_policies()

    _exec(
        """
        CREATE OR REPLACE FUNCTION sac_project_allowed(p_project_id uuid) RETURNS boolean
        LANGUAGE sql STABLE AS $$
          SELECT COALESCE(current_setting('app.allowed_project_ids', true), '') = '*'
              OR p_project_id::text = ANY (
                  string_to_array(COALESCE(current_setting('app.allowed_project_ids', true), ''), ',')
              )
        $$;
        """
    )

    old_read = "('SECURITY_AUDITOR','RISK_OWNER','SAC_LEAD','SAC_ENGINEER','DEV_INFRA')"
    old_sac = "('SAC_LEAD','SAC_ENGINEER')"
    read_pred = f"tenant_id = sac_current_tenant() AND sac_current_role() IN {old_read} AND sac_project_allowed(project_id)"
    sac_pred = f"tenant_id = sac_current_tenant() AND sac_current_role() IN {old_sac} AND sac_project_allowed(project_id)"

    _exec(
        f"""
        CREATE POLICY projects_select ON projects FOR SELECT TO sac_app_user USING ({read_pred});
        CREATE POLICY projects_insert ON projects FOR INSERT TO sac_app_user
            WITH CHECK (tenant_id = sac_current_tenant() AND sac_current_role() IN {old_sac});
        CREATE POLICY projects_update ON projects FOR UPDATE TO sac_app_user USING ({sac_pred}) WITH CHECK ({sac_pred});
        """
    )
    for table in ("assets", "assumptions", "unmapped_va_queue"):
        _exec(
            f"""
            CREATE POLICY {table}_select ON {table} FOR SELECT TO sac_app_user USING ({read_pred});
            CREATE POLICY {table}_insert ON {table} FOR INSERT TO sac_app_user WITH CHECK ({sac_pred});
            CREATE POLICY {table}_update ON {table} FOR UPDATE TO sac_app_user USING ({sac_pred}) WITH CHECK ({sac_pred});
            CREATE POLICY {table}_delete ON {table} FOR DELETE TO sac_app_user USING ({sac_pred});
            """
        )
    _exec(
        f"""
        CREATE POLICY flows_select ON flows FOR SELECT TO sac_app_user USING ({read_pred});
        CREATE POLICY flows_insert ON flows FOR INSERT TO sac_app_user WITH CHECK ({sac_pred});
        CREATE POLICY flows_delete ON flows FOR DELETE TO sac_app_user USING ({sac_pred});
        CREATE POLICY flows_update ON flows FOR UPDATE TO sac_app_user
            USING (tenant_id = sac_current_tenant() AND sac_current_role() IN ('SAC_LEAD','SAC_ENGINEER','DEV_INFRA') AND sac_project_allowed(project_id))
            WITH CHECK (tenant_id = sac_current_tenant() AND sac_current_role() IN ('SAC_LEAD','SAC_ENGINEER','DEV_INFRA') AND sac_project_allowed(project_id));
        CREATE POLICY diagrams_select ON diagrams FOR SELECT TO sac_app_user USING ({read_pred});
        CREATE POLICY diagrams_insert ON diagrams FOR INSERT TO sac_app_user WITH CHECK ({sac_pred});
        CREATE POLICY findings_select ON findings FOR SELECT TO sac_app_user USING ({read_pred});
        CREATE POLICY findings_insert ON findings FOR INSERT TO sac_app_user WITH CHECK ({sac_pred});
        CREATE POLICY findings_update_sac ON findings FOR UPDATE TO sac_app_user USING ({sac_pred}) WITH CHECK ({sac_pred});
        CREATE POLICY findings_update_dev ON findings FOR UPDATE TO sac_app_user
            USING (tenant_id = sac_current_tenant() AND sac_current_role() = 'DEV_INFRA' AND sac_project_allowed(project_id))
            WITH CHECK (tenant_id = sac_current_tenant() AND sac_current_role() = 'DEV_INFRA' AND sac_project_allowed(project_id) AND status IN ('OPEN','IN_PROGRESS','READY_FOR_RETEST') AND disposition <> 'ACCEPT');
        CREATE POLICY findings_update_risk_owner ON findings FOR UPDATE TO sac_app_user
            USING (tenant_id = sac_current_tenant() AND sac_current_role() = 'RISK_OWNER' AND sac_project_allowed(project_id))
            WITH CHECK (tenant_id = sac_current_tenant() AND sac_current_role() = 'RISK_OWNER' AND sac_project_allowed(project_id) AND disposition = 'ACCEPT');
        CREATE POLICY finding_affected_assets_select ON finding_affected_assets FOR SELECT TO sac_app_user USING ({read_pred});
        CREATE POLICY finding_affected_assets_insert ON finding_affected_assets FOR INSERT TO sac_app_user WITH CHECK ({sac_pred});
        CREATE POLICY finding_affected_assets_delete ON finding_affected_assets FOR DELETE TO sac_app_user USING ({sac_pred});
        CREATE POLICY assessment_snapshots_select ON assessment_snapshots FOR SELECT TO sac_app_user USING ({read_pred});
        CREATE POLICY assessment_snapshots_insert ON assessment_snapshots FOR INSERT TO sac_app_user
            WITH CHECK (tenant_id = sac_current_tenant() AND sac_current_role() = 'RISK_OWNER' AND sac_project_allowed(project_id));
        CREATE POLICY project_memberships_select ON project_memberships FOR SELECT TO sac_app_user
            USING (
                tenant_id = sac_current_tenant()
                AND (
                    (sac_current_role() IN {old_read} AND user_subject = COALESCE(current_setting('app.current_subject', true), ''))
                    OR sac_current_role() = 'SECURITY_AUDITOR'
                    OR (sac_current_role() IN {old_sac} AND sac_project_allowed(project_id))
                )
            );
        CREATE POLICY project_memberships_insert ON project_memberships FOR INSERT TO sac_app_user
            WITH CHECK (tenant_id = sac_current_tenant() AND sac_current_role() IN {old_sac} AND (user_subject = COALESCE(current_setting('app.current_subject', true), '') OR sac_project_allowed(project_id)));
        CREATE POLICY project_memberships_update ON project_memberships FOR UPDATE TO sac_app_user USING ({sac_pred}) WITH CHECK ({sac_pred});
        CREATE POLICY project_memberships_delete ON project_memberships FOR DELETE TO sac_app_user USING ({sac_pred});
        CREATE POLICY unmapped_va_queue_select ON unmapped_va_queue FOR SELECT TO sac_app_user USING ({read_pred});
        CREATE POLICY unmapped_va_queue_insert ON unmapped_va_queue FOR INSERT TO sac_app_user WITH CHECK ({sac_pred});
        CREATE POLICY unmapped_va_queue_update ON unmapped_va_queue FOR UPDATE TO sac_app_user USING ({sac_pred}) WITH CHECK ({sac_pred});
        CREATE POLICY unmapped_va_queue_delete ON unmapped_va_queue FOR DELETE TO sac_app_user USING ({sac_pred});
        CREATE POLICY ai_advisory_proposals_select ON ai_advisory_proposals FOR SELECT TO sac_app_user USING ({read_pred});
        CREATE POLICY ai_advisory_proposals_insert ON ai_advisory_proposals FOR INSERT TO sac_app_user WITH CHECK ({sac_pred});
        CREATE POLICY ai_advisory_proposals_update ON ai_advisory_proposals FOR UPDATE TO sac_app_user USING ({sac_pred}) WITH CHECK ({sac_pred});
        """
    )

    _exec(
        """
        ALTER TABLE project_memberships NO FORCE ROW LEVEL SECURITY;
        ALTER TABLE project_memberships DROP CONSTRAINT IF EXISTS ck_project_memberships_role_valid;
        UPDATE project_memberships
           SET role = CASE role WHEN 'VA_LEAD' THEN 'SAC_LEAD' WHEN 'VA_ENGINEER' THEN 'SAC_ENGINEER' ELSE role END
         WHERE role IN ('VA_LEAD','VA_ENGINEER');
        ALTER TABLE project_memberships ADD CONSTRAINT ck_project_memberships_role_valid CHECK (
            role IN ('SECURITY_AUDITOR','RISK_OWNER','SAC_LEAD','SAC_ENGINEER','DEV_INFRA')
        );
        ALTER TABLE project_memberships FORCE ROW LEVEL SECURITY;
        ALTER TABLE findings DROP CONSTRAINT IF EXISTS ck_findings_accept_requires_approval_fields;
        ALTER TABLE findings ADD CONSTRAINT ck_findings_accept_requires_review_date CHECK (
            disposition <> 'ACCEPT' OR risk_acceptance_review_date IS NOT NULL
        );
        ALTER TABLE assessment_snapshots DROP CONSTRAINT IF EXISTS ck_assessment_snapshots_approval_fields;
        ALTER TABLE assessment_snapshots DROP COLUMN IF EXISTS recorded_by;
        ALTER TABLE assessment_snapshots DROP COLUMN IF EXISTS approval_reference;
        ALTER TABLE assessment_snapshots DROP COLUMN IF EXISTS external_approver_name;
        ALTER TABLE findings DROP COLUMN IF EXISTS approval_reference;
        ALTER TABLE findings DROP COLUMN IF EXISTS external_approver_name;
        """
    )
