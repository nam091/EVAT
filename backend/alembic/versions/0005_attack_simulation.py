"""milestone 4: attack simulation — diagram_risks + attack_scenarios with RLS

Revision ID: 0005_attack_simulation
Revises: 0004_rbac_va_optimized
Create Date: 2026-12-27

- diagram_risks: auto/manual/AI-advisory risks attached to an asset (NODE) or flow (FLOW),
  with AND/OR condition_tree (max 2 levels), privilege escalation tiers and review state.
- attack_scenarios: saved simulation presets (entry asset, optional target, actor mode).
- ENABLE + FORCE RLS on both tables: VA_LEAD/VA_ENGINEER read/write within tenant + project
  allowlist; DEV_INFRA read-only; PLATFORM_ADMIN has no policy (0 rows, writes rejected).
"""
from __future__ import annotations

from alembic import op

revision = "0005_attack_simulation"
down_revision = "0004_rbac_va_optimized"
branch_labels = None
depends_on = None

READ_ROLES = "('VA_LEAD','VA_ENGINEER','DEV_INFRA')"
WRITE_ROLES = "('VA_LEAD','VA_ENGINEER')"


def _exec(sql: str) -> None:
    op.execute(sql)


def upgrade() -> None:
    _exec(
        """
        ALTER TABLE flows ADD CONSTRAINT uq_flows_project_flow_id UNIQUE (project_id, flow_id);

        CREATE TABLE diagram_risks (
            risk_id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
            tenant_id text NOT NULL,
            project_id uuid NOT NULL,
            target_type text NOT NULL,
            asset_id uuid,
            flow_id uuid,
            rule_id text NOT NULL,
            source_origin text NOT NULL DEFAULT 'AUTO_RULE',
            sources jsonb NOT NULL DEFAULT '[]'::jsonb,
            mitre_tactic text,
            mitre_technique text,
            title text NOT NULL,
            severity text NOT NULL,
            confidence text NOT NULL DEFAULT 'INFERRED',
            review_status text NOT NULL DEFAULT 'PENDING',
            required_privilege text NOT NULL DEFAULT 'ANONYMOUS',
            granted_privilege text NOT NULL DEFAULT 'STANDARD_USER',
            condition_tree jsonb NOT NULL DEFAULT '{"op":"AND","children":[]}'::jsonb,
            compensating_control text,
            exploit_action_template text,
            created_at timestamptz NOT NULL DEFAULT now(),
            updated_at timestamptz NOT NULL DEFAULT now(),
            CONSTRAINT fk_diagram_risks_project FOREIGN KEY (tenant_id, project_id)
                REFERENCES projects(tenant_id, project_id) ON DELETE CASCADE,
            CONSTRAINT fk_diagram_risks_asset FOREIGN KEY (project_id, asset_id)
                REFERENCES assets(project_id, asset_id) ON DELETE CASCADE,
            CONSTRAINT fk_diagram_risks_flow FOREIGN KEY (project_id, flow_id)
                REFERENCES flows(project_id, flow_id) ON DELETE CASCADE,
            CONSTRAINT ck_diagram_risks_target_type CHECK (target_type IN ('NODE','FLOW')),
            CONSTRAINT ck_diagram_risks_target_exclusive CHECK (
                (target_type = 'NODE' AND asset_id IS NOT NULL AND flow_id IS NULL)
                OR (target_type = 'FLOW' AND flow_id IS NOT NULL AND asset_id IS NULL)
            ),
            CONSTRAINT ck_diagram_risks_source_origin CHECK (source_origin IN ('AUTO_RULE','AI_ADVISORY','MANUAL')),
            CONSTRAINT ck_diagram_risks_severity CHECK (severity IN ('Critical','High','Medium','Low')),
            CONSTRAINT ck_diagram_risks_confidence CHECK (confidence IN ('VERIFIED','INFERRED','NEEDS_CHECK')),
            CONSTRAINT ck_diagram_risks_review_status CHECK (review_status IN ('PENDING','CONFIRMED','MITIGATED','DISMISSED')),
            CONSTRAINT ck_diagram_risks_required_privilege CHECK (required_privilege IN ('ANONYMOUS','STANDARD_USER','OPERATOR','PRIVILEGED_ADMIN')),
            CONSTRAINT ck_diagram_risks_granted_privilege CHECK (granted_privilege IN ('ANONYMOUS','STANDARD_USER','OPERATOR','PRIVILEGED_ADMIN')),
            CONSTRAINT ck_diagram_risks_sources_array CHECK (jsonb_typeof(sources) = 'array'),
            CONSTRAINT ck_diagram_risks_condition_object CHECK (jsonb_typeof(condition_tree) = 'object')
        );
        CREATE INDEX ix_diagram_risks_tenant_project ON diagram_risks (tenant_id, project_id);
        CREATE INDEX ix_diagram_risks_asset_id ON diagram_risks (asset_id);
        CREATE INDEX ix_diagram_risks_flow_id ON diagram_risks (flow_id);
        CREATE UNIQUE INDEX uq_diagram_risks_target_rule ON diagram_risks (
            project_id,
            target_type,
            COALESCE(asset_id, '00000000-0000-0000-0000-000000000000'::uuid),
            COALESCE(flow_id, '00000000-0000-0000-0000-000000000000'::uuid),
            rule_id
        );

        CREATE TABLE attack_scenarios (
            scenario_id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
            tenant_id text NOT NULL,
            project_id uuid NOT NULL,
            name text NOT NULL,
            entry_asset_id uuid NOT NULL,
            target_asset_id uuid,
            actor_mode text,
            description text,
            created_by text NOT NULL,
            created_at timestamptz NOT NULL DEFAULT now(),
            updated_at timestamptz NOT NULL DEFAULT now(),
            CONSTRAINT fk_attack_scenarios_project FOREIGN KEY (tenant_id, project_id)
                REFERENCES projects(tenant_id, project_id) ON DELETE CASCADE,
            CONSTRAINT fk_attack_scenarios_entry FOREIGN KEY (project_id, entry_asset_id)
                REFERENCES assets(project_id, asset_id) ON DELETE CASCADE,
            CONSTRAINT fk_attack_scenarios_target FOREIGN KEY (project_id, target_asset_id)
                REFERENCES assets(project_id, asset_id) ON DELETE CASCADE,
            CONSTRAINT uq_attack_scenarios_project_name UNIQUE (project_id, name),
            CONSTRAINT ck_attack_scenarios_actor_mode CHECK (
                actor_mode IS NULL OR actor_mode IN ('COMPROMISED','NEGLIGENT','MALICIOUS_INSIDER')
            )
        );
        CREATE INDEX ix_attack_scenarios_tenant_project ON attack_scenarios (tenant_id, project_id);

        ALTER TABLE diagram_risks ENABLE ROW LEVEL SECURITY;
        ALTER TABLE diagram_risks FORCE ROW LEVEL SECURITY;
        ALTER TABLE attack_scenarios ENABLE ROW LEVEL SECURITY;
        ALTER TABLE attack_scenarios FORCE ROW LEVEL SECURITY;
        """
    )

    read_pred = f"tenant_id = sac_current_tenant() AND sac_current_role() IN {READ_ROLES} AND sac_project_allowed(project_id)"
    write_pred = f"tenant_id = sac_current_tenant() AND sac_current_role() IN {WRITE_ROLES} AND sac_project_allowed(project_id)"
    for table in ("diagram_risks", "attack_scenarios"):
        _exec(
            f"""
            CREATE POLICY {table}_select ON {table} FOR SELECT TO sac_app_user USING ({read_pred});
            CREATE POLICY {table}_insert ON {table} FOR INSERT TO sac_app_user WITH CHECK ({write_pred});
            CREATE POLICY {table}_update ON {table} FOR UPDATE TO sac_app_user USING ({write_pred}) WITH CHECK ({write_pred});
            CREATE POLICY {table}_delete ON {table} FOR DELETE TO sac_app_user USING ({write_pred});
            """
        )
    _exec("GRANT SELECT, INSERT, UPDATE, DELETE ON diagram_risks, attack_scenarios TO sac_app_user;")


def downgrade() -> None:
    _exec(
        """
        DROP TABLE IF EXISTS attack_scenarios CASCADE;
        DROP TABLE IF EXISTS diagram_risks CASCADE;
        ALTER TABLE flows DROP CONSTRAINT IF EXISTS uq_flows_project_flow_id;
        """
    )
