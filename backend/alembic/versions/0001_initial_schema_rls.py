"""initial canonical schema, PostgreSQL RLS, SoD triggers

Revision ID: 0001_initial
Revises:
Create Date: 2026-12-25

Hard constraints enforced here (not only in the API layer):
- ENABLE + FORCE ROW LEVEL SECURITY on all 8 canonical tables.
- Policies are scoped TO sac_app_user (NOSUPERUSER, NOBYPASSRLS).
- PLATFORM_ADMIN has no policy on any project-data table -> zero rows, writes denied.
- SECURITY_AUDITOR is read-only (SELECT policies only).
- RISK_OWNER is the only role allowed to INSERT assessment_snapshots and to set
  findings.disposition = 'ACCEPT'.
- DEV_INFRA can only move findings up to READY_FOR_RETEST and answer the 5
  verification states on flows.
- assessment_snapshots and diagrams are append-only (immutability triggers).
"""
from __future__ import annotations

from alembic import op

revision = "0001_initial"
down_revision = None
branch_labels = None
depends_on = None

READ_ROLES = "('SECURITY_AUDITOR','RISK_OWNER','SAC_LEAD','SAC_ENGINEER','DEV_INFRA')"
SAC_ROLES = "('SAC_LEAD','SAC_ENGINEER')"
CHILD_TABLES = (
    "assets",
    "flows",
    "diagrams",
    "findings",
    "finding_affected_assets",
    "assumptions",
    "assessment_snapshots",
)
VERIFY_COLUMNS = (
    "idempotency_implemented",
    "object_level_authz_verified",
    "sensitive_logging_masked",
    "rate_limit_and_lockout_verified",
    "webhook_hmac_and_replay_verified",
)


def _exec(sql: str) -> None:
    op.execute(sql)


def upgrade() -> None:
    _exec(
        """
        CREATE OR REPLACE FUNCTION sac_current_tenant() RETURNS text
        LANGUAGE sql STABLE AS $$
          SELECT NULLIF(current_setting('app.current_tenant_id', true), '')
        $$;

        CREATE OR REPLACE FUNCTION sac_current_role() RETURNS text
        LANGUAGE sql STABLE AS $$
          SELECT COALESCE(NULLIF(current_setting('app.current_role', true), ''), 'NONE')
        $$;

        CREATE OR REPLACE FUNCTION sac_project_allowed(p_project_id uuid) RETURNS boolean
        LANGUAGE sql STABLE AS $$
          SELECT COALESCE(current_setting('app.allowed_project_ids', true), '') = '*'
              OR p_project_id::text = ANY (
                  string_to_array(COALESCE(current_setting('app.allowed_project_ids', true), ''), ',')
              )
        $$;

        CREATE OR REPLACE FUNCTION sac_jsonb_values_are_boolean(doc jsonb) RETURNS boolean
        LANGUAGE sql IMMUTABLE AS $$
          SELECT CASE
            WHEN jsonb_typeof(doc) <> 'object' THEN false
            ELSE COALESCE((SELECT bool_and(jsonb_typeof(v) = 'boolean') FROM jsonb_each(doc) AS e(k, v)), true)
          END
        $$;
        """
    )

    # ------------------------------------------------------------------ tables
    _exec(
        """
        CREATE TABLE projects (
            project_id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
            tenant_id text NOT NULL,
            name text NOT NULL,
            ai_policy text NOT NULL DEFAULT 'DISABLED',
            glossary_terms jsonb NOT NULL DEFAULT '[]'::jsonb,
            created_at timestamptz NOT NULL DEFAULT now(),
            updated_at timestamptz NOT NULL DEFAULT now(),
            CONSTRAINT ck_projects_ai_policy_valid CHECK (ai_policy IN ('DISABLED','CLOUD_ZDR')),
            CONSTRAINT ck_projects_glossary_terms_array CHECK (jsonb_typeof(glossary_terms) = 'array'),
            CONSTRAINT uq_projects_tenant_name UNIQUE (tenant_id, name),
            CONSTRAINT uq_projects_tenant_project UNIQUE (tenant_id, project_id)
        );
        CREATE INDEX ix_projects_tenant_id ON projects (tenant_id);

        CREATE TABLE assets (
            asset_id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
            tenant_id text NOT NULL,
            project_id uuid NOT NULL,
            asset_key text NOT NULL,
            owner_team text NOT NULL,
            zone text NOT NULL,
            selectors jsonb NOT NULL DEFAULT '{}'::jsonb,
            exposure_flags jsonb NOT NULL DEFAULT '{}'::jsonb,
            lifecycle_status text NOT NULL DEFAULT 'ACTIVE',
            created_at timestamptz NOT NULL DEFAULT now(),
            updated_at timestamptz NOT NULL DEFAULT now(),
            CONSTRAINT fk_assets_project FOREIGN KEY (tenant_id, project_id)
                REFERENCES projects(tenant_id, project_id) ON DELETE CASCADE,
            CONSTRAINT uq_assets_project_asset_key UNIQUE (project_id, asset_key),
            CONSTRAINT uq_assets_project_asset_id UNIQUE (project_id, asset_id),
            CONSTRAINT ck_assets_asset_key_regex CHECK (asset_key ~ '^[a-z0-9-]+$'),
            CONSTRAINT ck_assets_lifecycle_status_valid CHECK (lifecycle_status IN ('ACTIVE','PENDING_DECOMMISSION','OBSOLETE')),
            CONSTRAINT ck_assets_exposure_flags_boolean_only CHECK (
                jsonb_typeof(exposure_flags) = 'object' AND sac_jsonb_values_are_boolean(exposure_flags)
            ),
            CONSTRAINT ck_assets_selectors_object CHECK (jsonb_typeof(selectors) = 'object')
        );
        CREATE INDEX ix_assets_tenant_project ON assets (tenant_id, project_id);

        CREATE TABLE flows (
            flow_id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
            tenant_id text NOT NULL,
            project_id uuid NOT NULL,
            flow_key text NOT NULL,
            source_asset_key text NOT NULL,
            target_asset_key text NOT NULL,
            crosses_trust_boundary boolean NOT NULL DEFAULT false,
            data_class text[] NOT NULL DEFAULT '{}'::text[],
            auth_mode text NOT NULL,
            op_type text NOT NULL,
            has_object_id_param boolean NOT NULL DEFAULT false,
            idempotency_implemented text NOT NULL DEFAULT 'UNKNOWN',
            object_level_authz_verified text NOT NULL DEFAULT 'UNKNOWN',
            sensitive_logging_masked text NOT NULL DEFAULT 'UNKNOWN',
            rate_limit_and_lockout_verified text NOT NULL DEFAULT 'UNKNOWN',
            webhook_hmac_and_replay_verified text NOT NULL DEFAULT 'UNKNOWN',
            created_at timestamptz NOT NULL DEFAULT now(),
            updated_at timestamptz NOT NULL DEFAULT now(),
            CONSTRAINT fk_flows_project FOREIGN KEY (tenant_id, project_id)
                REFERENCES projects(tenant_id, project_id) ON DELETE CASCADE,
            CONSTRAINT uq_flows_project_flow_key UNIQUE (project_id, flow_key),
            CONSTRAINT fk_flows_source_asset FOREIGN KEY (project_id, source_asset_key)
                REFERENCES assets(project_id, asset_key) ON UPDATE CASCADE ON DELETE RESTRICT,
            CONSTRAINT fk_flows_target_asset FOREIGN KEY (project_id, target_asset_key)
                REFERENCES assets(project_id, asset_key) ON UPDATE CASCADE ON DELETE RESTRICT,
            CONSTRAINT ck_flows_flow_key_regex CHECK (flow_key ~ '^[a-z0-9-]+->[a-z0-9-]+:[a-z0-9-]+$'),
            CONSTRAINT ck_flows_flow_key_endpoints_match CHECK (
                split_part(flow_key, '->', 1) = source_asset_key
                AND split_part(split_part(flow_key, '->', 2), ':', 1) = target_asset_key
            ),
            CONSTRAINT ck_flows_data_class_valid CHECK (
                data_class <@ ARRAY['PII','FINANCIAL_TX','AUTH_TOKEN','PUBLIC','INTERNAL']::text[]
            ),
            CONSTRAINT ck_flows_auth_mode_valid CHECK (
                auth_mode IN ('JWT','MTLS','API_KEY','OAUTH2','PUBLIC_AUTH_ENDPOINT','WEBHOOK_SIGNATURE','NONE')
            ),
            CONSTRAINT ck_flows_op_type_valid CHECK (
                op_type IN ('MONEY_MUTATION','PRIVILEGE_CHANGE','WRITE','READ_ONLY')
            ),
            CONSTRAINT ck_flows_idempotency_implemented_valid CHECK (idempotency_implemented IN ('UNKNOWN','VERIFIED_TRUE','VERIFIED_FALSE')),
            CONSTRAINT ck_flows_object_level_authz_verified_valid CHECK (object_level_authz_verified IN ('UNKNOWN','VERIFIED_TRUE','VERIFIED_FALSE')),
            CONSTRAINT ck_flows_sensitive_logging_masked_valid CHECK (sensitive_logging_masked IN ('UNKNOWN','VERIFIED_TRUE','VERIFIED_FALSE')),
            CONSTRAINT ck_flows_rate_limit_and_lockout_verified_valid CHECK (rate_limit_and_lockout_verified IN ('UNKNOWN','VERIFIED_TRUE','VERIFIED_FALSE')),
            CONSTRAINT ck_flows_webhook_hmac_and_replay_verified_valid CHECK (webhook_hmac_and_replay_verified IN ('UNKNOWN','VERIFIED_TRUE','VERIFIED_FALSE'))
        );
        CREATE INDEX ix_flows_tenant_project ON flows (tenant_id, project_id);

        CREATE TABLE diagrams (
            diagram_id uuid PRIMARY KEY,
            tenant_id text NOT NULL,
            project_id uuid NOT NULL,
            version integer NOT NULL,
            dfd_xml_enc bytea NOT NULL,
            dek_wrapped bytea NOT NULL,
            uploaded_by text NOT NULL,
            created_at timestamptz NOT NULL DEFAULT now(),
            CONSTRAINT fk_diagrams_project FOREIGN KEY (tenant_id, project_id)
                REFERENCES projects(tenant_id, project_id) ON DELETE CASCADE,
            CONSTRAINT uq_diagrams_project_version UNIQUE (project_id, version),
            CONSTRAINT ck_diagrams_version_positive CHECK (version >= 1)
        );
        CREATE INDEX ix_diagrams_tenant_project ON diagrams (tenant_id, project_id);

        CREATE TABLE findings (
            finding_id uuid PRIMARY KEY,
            tenant_id text NOT NULL,
            project_id uuid NOT NULL,
            fingerprint text NOT NULL,
            jira_tag text NOT NULL,
            owner_type text NOT NULL,
            owner_team text NOT NULL,
            severity text NOT NULL,
            vex_status text NOT NULL DEFAULT 'AFFECTED',
            status text NOT NULL DEFAULT 'OPEN',
            disposition text NOT NULL DEFAULT 'MITIGATE',
            risk_acceptance_review_date date,
            jira_issue_key text,
            sac_exploit_notes_enc bytea,
            va_raw_evidence_enc bytea,
            dek_wrapped bytea,
            rule_id text,
            title text NOT NULL,
            evidence text,
            recommendation text,
            created_at timestamptz NOT NULL DEFAULT now(),
            updated_at timestamptz NOT NULL DEFAULT now(),
            CONSTRAINT fk_findings_project FOREIGN KEY (tenant_id, project_id)
                REFERENCES projects(tenant_id, project_id) ON DELETE CASCADE,
            CONSTRAINT uq_findings_project_fingerprint UNIQUE (project_id, fingerprint),
            CONSTRAINT uq_findings_project_finding_id UNIQUE (project_id, finding_id),
            CONSTRAINT ck_findings_fingerprint_sha256_hex CHECK (fingerprint ~ '^[0-9a-f]{64}$'),
            CONSTRAINT ck_findings_jira_tag_valid CHECK (jira_tag IN ('TM-Design','VA-CVE')),
            CONSTRAINT ck_findings_owner_type_valid CHECK (owner_type IN ('APP','INFRA_SIDECAR','SHARED_BASE')),
            CONSTRAINT ck_findings_severity_valid CHECK (severity IN ('Critical','High','Medium','Low')),
            CONSTRAINT ck_findings_status_valid CHECK (status IN ('OPEN','IN_PROGRESS','READY_FOR_RETEST','CLOSED','SUPPRESSED_BY_VEX','PENDING_DECOMMISSION','OBSOLETE')),
            CONSTRAINT ck_findings_disposition_valid CHECK (disposition IN ('MITIGATE','ELIMINATE','TRANSFER','ACCEPT')),
            CONSTRAINT ck_findings_accept_requires_review_date CHECK (disposition <> 'ACCEPT' OR risk_acceptance_review_date IS NOT NULL)
        );
        CREATE INDEX ix_findings_tenant_project ON findings (tenant_id, project_id);
        CREATE INDEX ix_findings_project_status ON findings (project_id, status);

        CREATE TABLE finding_affected_assets (
            finding_id uuid NOT NULL,
            asset_id uuid NOT NULL,
            tenant_id text NOT NULL,
            project_id uuid NOT NULL,
            PRIMARY KEY (finding_id, asset_id),
            CONSTRAINT fk_faa_project FOREIGN KEY (tenant_id, project_id)
                REFERENCES projects(tenant_id, project_id) ON DELETE CASCADE,
            CONSTRAINT fk_faa_finding FOREIGN KEY (project_id, finding_id)
                REFERENCES findings(project_id, finding_id) ON DELETE CASCADE,
            CONSTRAINT fk_faa_asset FOREIGN KEY (project_id, asset_id)
                REFERENCES assets(project_id, asset_id) ON DELETE CASCADE
        );
        CREATE INDEX ix_faa_asset ON finding_affected_assets (asset_id);
        CREATE INDEX ix_faa_tenant_project ON finding_affected_assets (tenant_id, project_id);

        CREATE TABLE assumptions (
            assumption_id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
            tenant_id text NOT NULL,
            project_id uuid NOT NULL,
            assumption text NOT NULL,
            impact_if_wrong text NOT NULL,
            verifier text NOT NULL,
            owner text NOT NULL,
            due_date date,
            linked_finding_id uuid,
            status text NOT NULL DEFAULT 'OPEN',
            created_at timestamptz NOT NULL DEFAULT now(),
            updated_at timestamptz NOT NULL DEFAULT now(),
            CONSTRAINT fk_assumptions_project FOREIGN KEY (tenant_id, project_id)
                REFERENCES projects(tenant_id, project_id) ON DELETE CASCADE,
            CONSTRAINT fk_assumptions_linked_finding FOREIGN KEY (project_id, linked_finding_id)
                REFERENCES findings(project_id, finding_id) ON DELETE SET NULL (linked_finding_id),
            CONSTRAINT ck_assumptions_status_valid CHECK (status IN ('OPEN','VERIFIED','REFUTED','CLOSED'))
        );
        CREATE INDEX ix_assumptions_tenant_project ON assumptions (tenant_id, project_id);

        CREATE TABLE assessment_snapshots (
            snapshot_id uuid PRIMARY KEY,
            tenant_id text NOT NULL,
            project_id uuid NOT NULL,
            approved_by text NOT NULL,
            approved_at timestamptz NOT NULL DEFAULT now(),
            review_date date NOT NULL,
            frozen_payload_hash text NOT NULL,
            frozen_bundle_enc bytea NOT NULL,
            dek_wrapped bytea NOT NULL,
            finding_id uuid REFERENCES findings(finding_id) ON DELETE SET NULL,
            created_at timestamptz NOT NULL DEFAULT now(),
            CONSTRAINT fk_snapshots_project FOREIGN KEY (tenant_id, project_id)
                REFERENCES projects(tenant_id, project_id) ON DELETE CASCADE,
            CONSTRAINT ck_assessment_snapshots_frozen_payload_hash_sha256_hex CHECK (frozen_payload_hash ~ '^[0-9a-f]{64}$')
        );
        CREATE INDEX ix_snapshots_tenant_project ON assessment_snapshots (tenant_id, project_id);
        """
    )

    # ---------------------------------------------------------------- triggers
    _exec(
        """
        CREATE OR REPLACE FUNCTION sac_touch_updated_at() RETURNS trigger
        LANGUAGE plpgsql AS $$
        BEGIN
            NEW.updated_at := now();
            RETURN NEW;
        END;
        $$;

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
                   OR NEW.evidence IS DISTINCT FROM OLD.evidence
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
                   OR NEW.evidence IS DISTINCT FROM OLD.evidence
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

        CREATE OR REPLACE FUNCTION sac_flows_guard() RETURNS trigger
        LANGUAGE plpgsql AS $$
        BEGIN
            IF sac_current_role() = 'DEV_INFRA' THEN
                IF TG_OP <> 'UPDATE' THEN
                    RAISE EXCEPTION 'SoD violation: DEV_INFRA cannot % flows', lower(TG_OP)
                        USING ERRCODE = 'insufficient_privilege';
                END IF;
                IF NEW.flow_key IS DISTINCT FROM OLD.flow_key
                   OR NEW.source_asset_key IS DISTINCT FROM OLD.source_asset_key
                   OR NEW.target_asset_key IS DISTINCT FROM OLD.target_asset_key
                   OR NEW.crosses_trust_boundary IS DISTINCT FROM OLD.crosses_trust_boundary
                   OR NEW.data_class IS DISTINCT FROM OLD.data_class
                   OR NEW.auth_mode IS DISTINCT FROM OLD.auth_mode
                   OR NEW.op_type IS DISTINCT FROM OLD.op_type
                   OR NEW.has_object_id_param IS DISTINCT FROM OLD.has_object_id_param
                   OR NEW.project_id IS DISTINCT FROM OLD.project_id
                   OR NEW.tenant_id IS DISTINCT FROM OLD.tenant_id THEN
                    RAISE EXCEPTION 'SoD violation: DEV_INFRA may only answer the 5 verification states on flows'
                        USING ERRCODE = 'insufficient_privilege';
                END IF;
            END IF;
            RETURN NEW;
        END;
        $$;

        CREATE OR REPLACE FUNCTION sac_append_only_guard() RETURNS trigger
        LANGUAGE plpgsql AS $$
        BEGIN
            RAISE EXCEPTION '% is append-only/immutable; % is not allowed', TG_TABLE_NAME, TG_OP
                USING ERRCODE = 'insufficient_privilege';
        END;
        $$;

        CREATE TRIGGER trg_projects_touch BEFORE UPDATE ON projects
            FOR EACH ROW EXECUTE FUNCTION sac_touch_updated_at();
        CREATE TRIGGER trg_assets_touch BEFORE UPDATE ON assets
            FOR EACH ROW EXECUTE FUNCTION sac_touch_updated_at();
        CREATE TRIGGER trg_flows_touch BEFORE UPDATE ON flows
            FOR EACH ROW EXECUTE FUNCTION sac_touch_updated_at();
        CREATE TRIGGER trg_findings_touch BEFORE UPDATE ON findings
            FOR EACH ROW EXECUTE FUNCTION sac_touch_updated_at();
        CREATE TRIGGER trg_assumptions_touch BEFORE UPDATE ON assumptions
            FOR EACH ROW EXECUTE FUNCTION sac_touch_updated_at();

        CREATE TRIGGER trg_findings_guard BEFORE INSERT OR UPDATE ON findings
            FOR EACH ROW EXECUTE FUNCTION sac_findings_guard();
        CREATE TRIGGER trg_flows_guard BEFORE INSERT OR UPDATE ON flows
            FOR EACH ROW EXECUTE FUNCTION sac_flows_guard();

        CREATE TRIGGER trg_diagrams_append_only BEFORE UPDATE OR DELETE ON diagrams
            FOR EACH ROW EXECUTE FUNCTION sac_append_only_guard();
        CREATE TRIGGER trg_snapshots_append_only BEFORE UPDATE OR DELETE ON assessment_snapshots
            FOR EACH ROW EXECUTE FUNCTION sac_append_only_guard();
        CREATE TRIGGER trg_snapshots_no_truncate BEFORE TRUNCATE ON assessment_snapshots
            FOR EACH STATEMENT EXECUTE FUNCTION sac_append_only_guard();
        """
    )

    # --------------------------------------------------------------------- RLS
    _exec(
        f"""
        ALTER TABLE projects ENABLE ROW LEVEL SECURITY;
        ALTER TABLE projects FORCE ROW LEVEL SECURITY;

        CREATE POLICY projects_select ON projects FOR SELECT TO sac_app_user
            USING (
                tenant_id = sac_current_tenant()
                AND sac_current_role() IN {READ_ROLES}
                AND sac_project_allowed(project_id)
            );
        CREATE POLICY projects_insert ON projects FOR INSERT TO sac_app_user
            WITH CHECK (
                tenant_id = sac_current_tenant()
                AND sac_current_role() IN {SAC_ROLES}
            );
        CREATE POLICY projects_update ON projects FOR UPDATE TO sac_app_user
            USING (
                tenant_id = sac_current_tenant()
                AND sac_current_role() IN {SAC_ROLES}
                AND sac_project_allowed(project_id)
            )
            WITH CHECK (
                tenant_id = sac_current_tenant()
                AND sac_current_role() IN {SAC_ROLES}
                AND sac_project_allowed(project_id)
            );
        """
    )

    for table in CHILD_TABLES:
        _exec(
            f"""
            ALTER TABLE {table} ENABLE ROW LEVEL SECURITY;
            ALTER TABLE {table} FORCE ROW LEVEL SECURITY;

            CREATE POLICY {table}_select ON {table} FOR SELECT TO sac_app_user
                USING (
                    tenant_id = sac_current_tenant()
                    AND sac_current_role() IN {READ_ROLES}
                    AND sac_project_allowed(project_id)
                );
            """
        )

    def sac_write(table: str, cmd: str, policy_suffix: str = "") -> None:
        name = f"{table}_{cmd.lower()}{policy_suffix}"
        predicate = f"""
                    tenant_id = sac_current_tenant()
                    AND sac_current_role() IN {SAC_ROLES}
                    AND sac_project_allowed(project_id)
                """
        clauses = ""
        if cmd in ("UPDATE", "DELETE"):
            clauses += f"USING ({predicate})"
        if cmd in ("INSERT", "UPDATE"):
            clauses += f" WITH CHECK ({predicate})"
        _exec(f"CREATE POLICY {name} ON {table} FOR {cmd} TO sac_app_user {clauses};")

    for table in ("assets", "assumptions"):
        for cmd in ("INSERT", "UPDATE", "DELETE"):
            sac_write(table, cmd)
    for cmd in ("INSERT", "DELETE"):
        sac_write("flows", cmd)
    sac_write("diagrams", "INSERT")
    sac_write("findings", "INSERT")
    for cmd in ("INSERT", "DELETE"):
        sac_write("finding_affected_assets", cmd)

    # flows: SAC + DEV_INFRA may UPDATE (column restrictions enforced by trg_flows_guard)
    _exec(
        f"""
        CREATE POLICY flows_update ON flows FOR UPDATE TO sac_app_user
            USING (
                tenant_id = sac_current_tenant()
                AND sac_current_role() IN ('SAC_LEAD','SAC_ENGINEER','DEV_INFRA')
                AND sac_project_allowed(project_id)
            )
            WITH CHECK (
                tenant_id = sac_current_tenant()
                AND sac_current_role() IN ('SAC_LEAD','SAC_ENGINEER','DEV_INFRA')
                AND sac_project_allowed(project_id)
            );

        CREATE POLICY findings_update_sac ON findings FOR UPDATE TO sac_app_user
            USING (
                tenant_id = sac_current_tenant()
                AND sac_current_role() IN {SAC_ROLES}
                AND sac_project_allowed(project_id)
            )
            WITH CHECK (
                tenant_id = sac_current_tenant()
                AND sac_current_role() IN {SAC_ROLES}
                AND sac_project_allowed(project_id)
            );

        CREATE POLICY findings_update_dev ON findings FOR UPDATE TO sac_app_user
            USING (
                tenant_id = sac_current_tenant()
                AND sac_current_role() = 'DEV_INFRA'
                AND sac_project_allowed(project_id)
            )
            WITH CHECK (
                tenant_id = sac_current_tenant()
                AND sac_current_role() = 'DEV_INFRA'
                AND sac_project_allowed(project_id)
                AND status IN ('OPEN','IN_PROGRESS','READY_FOR_RETEST')
                AND disposition <> 'ACCEPT'
            );

        CREATE POLICY findings_update_risk_owner ON findings FOR UPDATE TO sac_app_user
            USING (
                tenant_id = sac_current_tenant()
                AND sac_current_role() = 'RISK_OWNER'
                AND sac_project_allowed(project_id)
            )
            WITH CHECK (
                tenant_id = sac_current_tenant()
                AND sac_current_role() = 'RISK_OWNER'
                AND sac_project_allowed(project_id)
                AND disposition = 'ACCEPT'
            );

        CREATE POLICY assessment_snapshots_insert ON assessment_snapshots FOR INSERT TO sac_app_user
            WITH CHECK (
                tenant_id = sac_current_tenant()
                AND sac_current_role() = 'RISK_OWNER'
                AND sac_project_allowed(project_id)
            );
        """
    )

    # ------------------------------------------------------------------ grants
    _exec(
        """
        GRANT USAGE ON SCHEMA public TO sac_app_user;
        REVOKE ALL ON ALL TABLES IN SCHEMA public FROM PUBLIC;
        REVOKE ALL ON ALL FUNCTIONS IN SCHEMA public FROM PUBLIC;
        GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO sac_app_user;
        GRANT EXECUTE ON ALL FUNCTIONS IN SCHEMA public TO sac_app_user;
        """
    )


def downgrade() -> None:
    for table in CHILD_TABLES:
        _exec(f"DROP TABLE IF EXISTS {table} CASCADE")
    _exec("DROP TABLE IF EXISTS projects CASCADE")
    _exec(
        """
        DROP FUNCTION IF EXISTS sac_append_only_guard() CASCADE;
        DROP FUNCTION IF EXISTS sac_flows_guard() CASCADE;
        DROP FUNCTION IF EXISTS sac_findings_guard() CASCADE;
        DROP FUNCTION IF EXISTS sac_touch_updated_at() CASCADE;
        DROP FUNCTION IF EXISTS sac_jsonb_values_are_boolean(jsonb) CASCADE;
        DROP FUNCTION IF EXISTS sac_project_allowed(uuid) CASCADE;
        DROP FUNCTION IF EXISTS sac_current_role() CASCADE;
        DROP FUNCTION IF EXISTS sac_current_tenant() CASCADE;
        """
    )
