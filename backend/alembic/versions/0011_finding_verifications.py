"""milestone 8: evidence-based finding verification overlay + residual risk (finding_verifications)

Revision ID: 0011_finding_verifications
Revises: 0010_network_lan_wan_graph
Create Date: 2026-12-29

- finding_verifications: project-scoped overlay shared by VA, Network, AD, Cloud and K8s
  findings. Unique (project_id, source_domain, finding_ref_id).
- Stores original severity, verification status/evidence/compensating control and the
  deterministic residual severity + effective exposure + lateral-movement warning.
- ENABLE + FORCE RLS: VA_LEAD/VA_ENGINEER read/write within tenant + project allowlist;
  DEV_INFRA read-only; PLATFORM_ADMIN has no policy (0 rows, writes rejected).
- RLS coverage becomes 21/21 project tables.
"""
from __future__ import annotations

from alembic import op

revision = "0011_finding_verifications"
down_revision = "0010_network_lan_wan_graph"
branch_labels = None
depends_on = None

READ_ROLES = "('VA_LEAD','VA_ENGINEER','DEV_INFRA')"
WRITE_ROLES = "('VA_LEAD','VA_ENGINEER')"


def _exec(sql: str) -> None:
    op.execute(sql)


def upgrade() -> None:
    _exec(
        """
        CREATE TABLE finding_verifications (
            id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
            tenant_id text NOT NULL,
            project_id uuid NOT NULL,
            source_domain text NOT NULL,
            finding_ref_id text NOT NULL,
            original_severity text NOT NULL,
            verification_status text NOT NULL DEFAULT 'UNVERIFIED',
            compensating_control_type text,
            evidence_note text NOT NULL DEFAULT '',
            evidence_ref text,
            residual_severity text NOT NULL,
            effective_exposure text NOT NULL,
            lateral_movement_warning boolean NOT NULL DEFAULT false,
            verified_by text,
            verified_at timestamptz,
            created_at timestamptz NOT NULL DEFAULT now(),
            updated_at timestamptz NOT NULL DEFAULT now(),
            CONSTRAINT fk_finding_verifications_project FOREIGN KEY (tenant_id, project_id)
                REFERENCES projects(tenant_id, project_id) ON DELETE CASCADE,
            CONSTRAINT uq_finding_verifications_project_ref UNIQUE (project_id, source_domain, finding_ref_id),
            CONSTRAINT ck_finding_verifications_source_domain_valid CHECK (
                source_domain IN ('VA','NETWORK','AD','CLOUD','K8S')
            ),
            CONSTRAINT ck_finding_verifications_verification_status_valid CHECK (
                verification_status IN ('UNVERIFIED','CONFIRMED','MITIGATED_BY_CONTROL','FALSE_POSITIVE','NOT_APPLICABLE')
            ),
            CONSTRAINT ck_finding_verifications_compensating_control_type_valid CHECK (
                compensating_control_type IS NULL OR compensating_control_type IN (
                    'PERIMETER_FIREWALL','WAF','K8S_NETWORK_POLICY','MTLS_AUTH',
                    'INTERNAL_ONLY','SEGMENTATION','OTHER'
                )
            ),
            CONSTRAINT ck_finding_verifications_original_severity_valid CHECK (
                original_severity IN ('CRITICAL','HIGH','MEDIUM','LOW','INFO')
            ),
            CONSTRAINT ck_finding_verifications_residual_severity_valid CHECK (
                residual_severity IN ('CRITICAL','HIGH','MEDIUM','LOW','INFO')
            ),
            CONSTRAINT ck_finding_verifications_effective_exposure_valid CHECK (
                effective_exposure IN ('PUBLIC','FILTERED_INTERNAL','INTERNAL','ISOLATED','NOT_APPLICABLE')
            ),
            CONSTRAINT ck_finding_verifications_finding_ref_nonempty CHECK (length(trim(finding_ref_id)) > 0),
            CONSTRAINT ck_finding_verifications_evidence_required_for_verified_claim CHECK (
                verification_status NOT IN ('MITIGATED_BY_CONTROL','FALSE_POSITIVE')
                OR length(trim(evidence_note)) > 0
            ),
            CONSTRAINT ck_finding_verifications_control_required_for_mitigation CHECK (
                verification_status <> 'MITIGATED_BY_CONTROL'
                OR compensating_control_type IS NOT NULL
            )
        );
        CREATE INDEX ix_finding_verifications_tenant_project ON finding_verifications (tenant_id, project_id);
        CREATE INDEX ix_finding_verifications_project_domain ON finding_verifications (project_id, source_domain);
        CREATE INDEX ix_finding_verifications_project_status ON finding_verifications (project_id, verification_status);
        CREATE INDEX ix_finding_verifications_project_residual ON finding_verifications (project_id, residual_severity);

        CREATE TRIGGER trg_finding_verifications_touch BEFORE UPDATE ON finding_verifications
            FOR EACH ROW EXECUTE FUNCTION sac_touch_updated_at();

        ALTER TABLE finding_verifications ENABLE ROW LEVEL SECURITY;
        ALTER TABLE finding_verifications FORCE ROW LEVEL SECURITY;
        """
    )

    read_pred = f"tenant_id = sac_current_tenant() AND sac_current_role() IN {READ_ROLES} AND sac_project_allowed(project_id)"
    write_pred = f"tenant_id = sac_current_tenant() AND sac_current_role() IN {WRITE_ROLES} AND sac_project_allowed(project_id)"
    _exec(
        f"""
        CREATE POLICY finding_verifications_select ON finding_verifications FOR SELECT TO sac_app_user USING ({read_pred});
        CREATE POLICY finding_verifications_insert ON finding_verifications FOR INSERT TO sac_app_user WITH CHECK ({write_pred});
        CREATE POLICY finding_verifications_update ON finding_verifications FOR UPDATE TO sac_app_user USING ({write_pred}) WITH CHECK ({write_pred});
        CREATE POLICY finding_verifications_delete ON finding_verifications FOR DELETE TO sac_app_user USING ({write_pred});
        GRANT SELECT, INSERT, UPDATE, DELETE ON finding_verifications TO sac_app_user;
        """
    )


def downgrade() -> None:
    _exec("DROP TABLE IF EXISTS finding_verifications CASCADE;")
