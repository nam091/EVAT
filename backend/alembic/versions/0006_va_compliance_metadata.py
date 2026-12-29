"""milestone 4.2: Nessus compliance separation + CVSS metadata on findings

Revision ID: 0006_va_compliance_metadata
Revises: 0005_attack_simulation
Create Date: 2026-12-27

- findings.jira_tag accepts COMPLIANCE (Nessus compliance FAILED/WARNING separated from VA-CVE).
- findings.status accepts NEEDS_CHECK (compliance WARNING / manual verification).
- findings.va_metadata jsonb stores CVSS vector-derived AV/PR, base score, exploit/CISA signals and
  compliance check metadata; DEV_INFRA remains unable to mutate it.
- RLS policies and 13-table isolation are unchanged.
"""
from __future__ import annotations

from alembic import op

revision = "0006_va_compliance_metadata"
down_revision = "0005_attack_simulation"
branch_labels = None
depends_on = None


def _exec(sql: str) -> None:
    op.execute(sql)


def upgrade() -> None:
    _exec(
        """
        ALTER TABLE findings ADD COLUMN va_metadata jsonb NOT NULL DEFAULT '{}'::jsonb;
        ALTER TABLE findings DROP CONSTRAINT IF EXISTS ck_findings_jira_tag_valid;
        ALTER TABLE findings ADD CONSTRAINT ck_findings_jira_tag_valid
            CHECK (jira_tag IN ('TM-Design','VA-CVE','COMPLIANCE'));
        ALTER TABLE findings DROP CONSTRAINT IF EXISTS ck_findings_status_valid;
        ALTER TABLE findings ADD CONSTRAINT ck_findings_status_valid
            CHECK (status IN ('OPEN','IN_PROGRESS','READY_FOR_RETEST','NEEDS_CHECK','CLOSED','SUPPRESSED_BY_VEX','PENDING_DECOMMISSION','OBSOLETE'));
        ALTER TABLE findings ADD CONSTRAINT ck_findings_va_metadata_object
            CHECK (jsonb_typeof(va_metadata) = 'object');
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
                   OR NEW.va_metadata IS DISTINCT FROM OLD.va_metadata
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


def downgrade() -> None:
    _exec(
        """
        UPDATE findings SET jira_tag = 'VA-CVE' WHERE jira_tag = 'COMPLIANCE';
        UPDATE findings SET status = 'OPEN' WHERE status = 'NEEDS_CHECK';
        ALTER TABLE findings DROP CONSTRAINT IF EXISTS ck_findings_va_metadata_object;
        ALTER TABLE findings DROP CONSTRAINT IF EXISTS ck_findings_jira_tag_valid;
        ALTER TABLE findings ADD CONSTRAINT ck_findings_jira_tag_valid CHECK (jira_tag IN ('TM-Design','VA-CVE'));
        ALTER TABLE findings DROP CONSTRAINT IF EXISTS ck_findings_status_valid;
        ALTER TABLE findings ADD CONSTRAINT ck_findings_status_valid
            CHECK (status IN ('OPEN','IN_PROGRESS','READY_FOR_RETEST','CLOSED','SUPPRESSED_BY_VEX','PENDING_DECOMMISSION','OBSOLETE'));
        ALTER TABLE findings DROP COLUMN IF EXISTS va_metadata;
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
