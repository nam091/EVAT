"""milestone 2: AI advisory proposals queue (advisory-only, RLS enforced)

Revision ID: 0003_m2_ai_advisory
Revises: 0002_m1b_engines
Create Date: 2026-12-25

- ai_advisory_proposals: stores grounded, de-masked AI proposals for SAC review.
  AI never creates official findings directly; only SAC Accept creates a TM-Design finding.
- ENABLE + FORCE RLS: 5 read roles can SELECT within tenant + project allowlist; only SAC can
  INSERT/UPDATE; PLATFORM_ADMIN has no policy (0 rows, writes rejected).
"""
from __future__ import annotations

from alembic import op

revision = "0003_m2_ai_advisory"
down_revision = "0002_m1b_engines"
branch_labels = None
depends_on = None


def _exec(sql: str) -> None:
    op.execute(sql)


def upgrade() -> None:
    _exec(
        """
        CREATE TABLE ai_advisory_proposals (
            proposal_id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
            tenant_id text NOT NULL,
            project_id uuid NOT NULL,
            target_id text NOT NULL,
            target_kind text NOT NULL,
            title text NOT NULL,
            severity text NOT NULL,
            evidence_flag text NOT NULL,
            rationale text NOT NULL,
            recommendation text NOT NULL,
            status text NOT NULL DEFAULT 'PENDING_REVIEW',
            payload_sha256 text NOT NULL,
            model text,
            created_by text NOT NULL,
            created_at timestamptz NOT NULL DEFAULT now(),
            reviewed_by text,
            reviewed_at timestamptz,
            dismiss_reason text,
            finding_id uuid,
            CONSTRAINT fk_ai_advisory_proposals_project FOREIGN KEY (tenant_id, project_id)
                REFERENCES projects(tenant_id, project_id) ON DELETE CASCADE,
            CONSTRAINT uq_ai_advisory_dedup UNIQUE (project_id, payload_sha256, target_id, title),
            CONSTRAINT ck_ai_advisory_target_kind CHECK (target_kind IN ('ASSET','FLOW')),
            CONSTRAINT ck_ai_advisory_severity CHECK (severity IN ('Critical','High','Medium','Low')),
            CONSTRAINT ck_ai_advisory_status CHECK (status IN ('PENDING_REVIEW','ACCEPTED','DISMISSED')),
            CONSTRAINT ck_ai_advisory_payload_sha256 CHECK (payload_sha256 ~ '^[0-9a-f]{64}$')
        );
        CREATE INDEX ix_ai_advisory_proposals_tenant_project_status
            ON ai_advisory_proposals (tenant_id, project_id, status);
        CREATE INDEX ix_ai_advisory_proposals_finding_id ON ai_advisory_proposals (finding_id);

        ALTER TABLE ai_advisory_proposals ENABLE ROW LEVEL SECURITY;
        ALTER TABLE ai_advisory_proposals FORCE ROW LEVEL SECURITY;

        CREATE POLICY ai_advisory_proposals_select ON ai_advisory_proposals FOR SELECT TO sac_app_user
            USING (
                tenant_id = sac_current_tenant()
                AND sac_current_role() IN ('SECURITY_AUDITOR','RISK_OWNER','SAC_LEAD','SAC_ENGINEER','DEV_INFRA')
                AND sac_project_allowed(project_id)
            );
        CREATE POLICY ai_advisory_proposals_insert ON ai_advisory_proposals FOR INSERT TO sac_app_user
            WITH CHECK (
                tenant_id = sac_current_tenant()
                AND sac_current_role() IN ('SAC_LEAD','SAC_ENGINEER')
                AND sac_project_allowed(project_id)
            );
        CREATE POLICY ai_advisory_proposals_update ON ai_advisory_proposals FOR UPDATE TO sac_app_user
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

        GRANT SELECT, INSERT, UPDATE ON ai_advisory_proposals TO sac_app_user;
        """
    )


def downgrade() -> None:
    _exec("DROP TABLE IF EXISTS ai_advisory_proposals CASCADE;")
