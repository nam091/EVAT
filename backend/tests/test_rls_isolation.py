from __future__ import annotations

import hashlib
from uuid import uuid4

import pytest
from sqlalchemy import text
from sqlalchemy.exc import DBAPIError

from app.core.db import rls_session
from tests.helpers import (
    TENANT_A,
    TENANT_B,
    link_finding_asset,
    seed_asset,
    seed_finding,
    seed_flow,
    seed_project,
)

ALL_TABLES = (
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
    "diagram_risks",
    "attack_scenarios",
    "ingest_jobs",
    "ad_principals",
    "ad_relations",
    "cloud_resources",
    "cloud_relations",
    "net_nodes",
    "net_links",
    "finding_verifications",
)


def _seed_tenant_graph(engine, tenant: str, name: str):
    project_id = seed_project(engine, tenant, name)
    asset_id = seed_asset(engine, tenant, project_id, "svc-payment-gw")
    ext_id = seed_asset(engine, tenant, project_id, "ext-user", owner_team="External", zone="INTERNET")
    flow_id = seed_flow(engine, tenant, project_id, "ext-user->svc-payment-gw:https", source="ext-user", target="svc-payment-gw")
    finding_id = seed_finding(engine, tenant, project_id, title=f"{name} finding")
    link_finding_asset(engine, tenant, project_id, finding_id, asset_id)
    with engine.begin() as conn:
        conn.execute(
            text(
                "INSERT INTO assumptions (tenant_id, project_id, assumption, impact_if_wrong, verifier, owner, linked_finding_id) "
                "VALUES (:t, :p, 'a', 'i', 'v', 'o', :f)"
            ),
            {"t": tenant, "p": project_id, "f": finding_id},
        )
        conn.execute(
            text(
                "INSERT INTO diagrams (diagram_id, tenant_id, project_id, version, dfd_xml_enc, dek_wrapped, uploaded_by) "
                "VALUES (:d, :t, :p, 1, :c, :w, 'seed')"
            ),
            {"d": uuid4(), "t": tenant, "p": project_id, "c": b"cipher", "w": b"wrapped"},
        )
        conn.execute(
            text(
                "INSERT INTO assessment_snapshots (snapshot_id, tenant_id, project_id, approved_by, recorded_by, external_approver_name, approval_reference, review_date, frozen_payload_hash, frozen_bundle_enc, dek_wrapped) "
                "VALUES (:s, :t, :p, 'seed', 'seed', 'CISO', 'BB-SEED', DATE '2027-01-01', :h, :c, :w)"
            ),
            {"s": uuid4(), "t": tenant, "p": project_id, "h": hashlib.sha256(b"bundle").hexdigest(), "c": b"cipher", "w": b"wrapped"},
        )
        conn.execute(
            text(
                "INSERT INTO project_memberships (project_id, user_subject, tenant_id, role, granted_by) "
                "VALUES (:p, 'seed-member', :t, 'VA_ENGINEER', 'seed')"
            ),
            {"p": project_id, "t": tenant},
        )
        conn.execute(
            text(
                "INSERT INTO unmapped_va_queue (tenant_id, project_id, unmapped_target, target_kind, total_findings) "
                "VALUES (:t, :p, 'registry.local/legacy', 'IMAGE', 1)"
            ),
            {"t": tenant, "p": project_id},
        )
        conn.execute(
            text(
                "INSERT INTO ai_advisory_proposals (proposal_id, tenant_id, project_id, target_id, target_kind, title, severity, evidence_flag, rationale, recommendation, payload_sha256, created_by) "
                "VALUES (:pid, :t, :p, 'svc-payment-gw', 'ASSET', 'AI advisory seed', 'High', 'zone_enum=APP', 'rationale', 'recommendation', :h, 'seed')"
            ),
            {"pid": uuid4(), "t": tenant, "p": project_id, "h": hashlib.sha256(b"ai-payload").hexdigest()},
        )
        conn.execute(
            text(
                "INSERT INTO diagram_risks (risk_id, tenant_id, project_id, target_type, asset_id, rule_id, source_origin, sources, title, severity, confidence, review_status, required_privilege, granted_privilege, condition_tree) "
                "VALUES (:rid, :t, :p, 'NODE', :a, 'SEED-RISK', 'AUTO_RULE', CAST(:sources AS jsonb), 'Seed risk', 'High', 'INFERRED', 'PENDING', 'ANONYMOUS', 'STANDARD_USER', CAST(:tree AS jsonb))"
            ),
            {
                "rid": uuid4(),
                "t": tenant,
                "p": project_id,
                "a": asset_id,
                "sources": '["MITRE:T1078"]',
                "tree": '{"op":"AND","children":[{"type":"exposure_flag","flag":"is_public_ingress","value":true}]}',
            },
        )
        conn.execute(
            text(
                "INSERT INTO attack_scenarios (scenario_id, tenant_id, project_id, name, entry_asset_id, actor_mode, created_by) "
                "VALUES (:sid, :t, :p, 'Seed scenario', :a, 'COMPROMISED', 'seed')"
            ),
            {"sid": uuid4(), "t": tenant, "p": project_id, "a": asset_id},
        )
        conn.execute(
            text(
                "INSERT INTO ingest_jobs (job_id, tenant_id, project_id, created_by, job_type, status, files_total, files_done, bytes_total, records_processed) "
                "VALUES (:jid, :t, :p, 'seed', 'VA_MULTI', 'COMPLETED', 1, 1, 1024, 1)"
            ),
            {"jid": uuid4(), "t": tenant, "p": project_id},
        )
        conn.execute(
            text(
                "INSERT INTO ad_principals (tenant_id, project_id, object_id, kind, name, domain, enabled, is_tier0, properties) "
                "VALUES (:t, :p, 'S-1-5-21-SEED-USER', 'USER', 'seed-user', 'seed.local', true, false, CAST(:props AS jsonb))"
            ),
            {"t": tenant, "p": project_id, "props": '{"has_spn": false}'},
        )
        conn.execute(
            text(
                "INSERT INTO ad_principals (tenant_id, project_id, object_id, kind, name, domain, enabled, is_tier0, properties) "
                "VALUES (:t, :p, 'S-1-5-21-SEED-GROUP', 'GROUP', 'seed-group', 'seed.local', true, true, CAST(:props AS jsonb))"
            ),
            {"t": tenant, "p": project_id, "props": '{"admin_count": true}'},
        )
        conn.execute(
            text(
                "INSERT INTO ad_relations (tenant_id, project_id, source_object_id, target_object_id, edge_type, is_acl, properties) "
                "VALUES (:t, :p, 'S-1-5-21-SEED-USER', 'S-1-5-21-SEED-GROUP', 'MemberOf', false, CAST(:props AS jsonb))"
            ),
            {"t": tenant, "p": project_id, "props": '{}'},
        )
        conn.execute(
            text(
                "INSERT INTO cloud_resources (tenant_id, project_id, address, provider, resource_type, name, category, is_public, is_crown_jewel, properties) "
                "VALUES (:t, :p, 'aws_s3_bucket.seed', 'AWS', 'aws_s3_bucket', 'seed-bucket', 'STORAGE', true, true, CAST(:props AS jsonb))"
            ),
            {"t": tenant, "p": project_id, "props": '{"_is_public": true}'},
        )
        conn.execute(
            text(
                "INSERT INTO cloud_resources (tenant_id, project_id, address, provider, resource_type, name, category, is_public, is_crown_jewel, properties) "
                "VALUES (:t, :p, 'INTERNET', 'OTHER', 'INTERNET', 'INTERNET', 'INTERNET', true, false, CAST(:props AS jsonb))"
            ),
            {"t": tenant, "p": project_id, "props": '{"_synthetic": true}'},
        )
        conn.execute(
            text(
                "INSERT INTO cloud_relations (tenant_id, project_id, source_address, target_address, edge_type, properties) "
                "VALUES (:t, :p, 'INTERNET', 'aws_s3_bucket.seed', 'EXPOSES', CAST(:props AS jsonb))"
            ),
            {"t": tenant, "p": project_id, "props": '{}'},
        )
        conn.execute(
            text(
                "INSERT INTO net_nodes (tenant_id, project_id, node_key, vendor, node_type, zone_tier, name, cidr, is_entry, is_crown_jewel, properties) "
                "VALUES (:t, :p, 'wan:seed', 'GENERIC', 'WAN_INTERNET', 'WAN', 'seed-wan', '0.0.0.0/0', true, false, CAST(:props AS jsonb))"
            ),
            {"t": tenant, "p": project_id, "props": '{"zone": "WAN"}'},
        )
        conn.execute(
            text(
                "INSERT INTO net_nodes (tenant_id, project_id, node_key, vendor, node_type, zone_tier, name, cidr, is_entry, is_crown_jewel, properties) "
                "VALUES (:t, :p, 'zone:seed-server', 'GENERIC', 'SERVER_ZONE', 'SERVER_LAN', 'seed-server', '10.0.0.0/24', false, true, CAST(:props AS jsonb))"
            ),
            {"t": tenant, "p": project_id, "props": '{"zone": "SERVER"}'},
        )
        conn.execute(
            text(
                "INSERT INTO net_links (tenant_id, project_id, source_key, target_key, edge_type, properties) "
                "VALUES (:t, :p, 'wan:seed', 'zone:seed-server', 'ROUTES_TO', CAST(:props AS jsonb))"
            ),
            {"t": tenant, "p": project_id, "props": '{}'},
        )
        conn.execute(
            text(
                "INSERT INTO finding_verifications (tenant_id, project_id, source_domain, finding_ref_id, original_severity, "
                "verification_status, evidence_note, residual_severity, effective_exposure, verified_by, verified_at) "
                "VALUES (:t, :p, 'VA', :ref, 'HIGH', 'CONFIRMED', 'seed evidence', 'HIGH', 'PUBLIC', 'seed', now())"
            ),
            {"t": tenant, "p": project_id, "ref": str(finding_id)},
        )
    return {"project": project_id, "asset": asset_id, "ext_asset": ext_id, "flow": flow_id, "finding": finding_id}


def test_app_db_role_is_not_superuser_or_bypassrls(app_engine) -> None:
    with app_engine.connect() as conn:
        row = conn.execute(
            text("SELECT current_user AS role, rolsuper, rolbypassrls FROM pg_roles WHERE rolname = current_user")
        ).one()
        assert row.role == "sac_app_user"
        assert row.rolsuper is False
        assert row.rolbypassrls is False


def test_rls_enabled_and_forced_on_all_twenty_one_tables(app_engine) -> None:
    with app_engine.connect() as conn:
        rows = conn.execute(
            text("SELECT relname, relrowsecurity, relforcerowsecurity FROM pg_class WHERE relname = ANY(:tables) AND relkind = 'r'"),
            {"tables": list(ALL_TABLES)},
        ).all()
    assert {r.relname for r in rows} == set(ALL_TABLES)
    for row in rows:
        assert row.relrowsecurity is True, f"RLS not enabled on {row.relname}"
        assert row.relforcerowsecurity is True, f"RLS not forced on {row.relname}"


def test_every_table_has_policies_and_none_grant_platform_admin(app_engine) -> None:
    with app_engine.connect() as conn:
        rows = conn.execute(
            text("SELECT tablename, policyname, qual, with_check FROM pg_policies WHERE schemaname = 'public'")
        ).all()
    tables_with_policies = {r.tablename for r in rows}
    assert tables_with_policies == set(ALL_TABLES)
    for row in rows:
        assert "PLATFORM_ADMIN" not in (row.qual or "")
        assert "PLATFORM_ADMIN" not in (row.with_check or "")


def test_cross_tenant_select_is_blocked_without_any_api_filter(admin_engine) -> None:
    a = _seed_tenant_graph(admin_engine, TENANT_A, "Tenant A Payments")
    b = _seed_tenant_graph(admin_engine, TENANT_B, "Tenant B Payments")

    with rls_session(tenant_id=TENANT_A, role="VA_ENGINEER", project_scope=str(a["project"]), subject="user-va_engineer") as session:
        assert session.execute(text("SELECT project_id FROM projects")).scalars().all() == [a["project"]]
        assert set(session.execute(text("SELECT project_id FROM assets")).scalars().all()) == {a["project"]}
        assert set(session.execute(text("SELECT project_id FROM flows")).scalars().all()) == {a["project"]}
        assert set(session.execute(text("SELECT project_id FROM findings")).scalars().all()) == {a["project"]}
        assert set(session.execute(text("SELECT project_id FROM finding_affected_assets")).scalars().all()) == {a["project"]}
        assert set(session.execute(text("SELECT project_id FROM assumptions")).scalars().all()) == {a["project"]}
        assert set(session.execute(text("SELECT project_id FROM diagrams")).scalars().all()) == {a["project"]}
        assert set(session.execute(text("SELECT project_id FROM assessment_snapshots")).scalars().all()) == {a["project"]}
        assert set(session.execute(text("SELECT project_id FROM unmapped_va_queue")).scalars().all()) == {a["project"]}
        assert set(session.execute(text("SELECT project_id FROM ai_advisory_proposals")).scalars().all()) == {a["project"]}
        assert set(session.execute(text("SELECT project_id FROM project_memberships")).scalars().all()) == {a["project"]}
        assert set(session.execute(text("SELECT project_id FROM ingest_jobs")).scalars().all()) == {a["project"]}
        assert set(session.execute(text("SELECT project_id FROM ad_principals")).scalars().all()) == {a["project"]}
        assert set(session.execute(text("SELECT project_id FROM ad_relations")).scalars().all()) == {a["project"]}
        assert set(session.execute(text("SELECT project_id FROM cloud_resources")).scalars().all()) == {a["project"]}
        assert set(session.execute(text("SELECT project_id FROM cloud_relations")).scalars().all()) == {a["project"]}
        assert set(session.execute(text("SELECT project_id FROM net_nodes")).scalars().all()) == {a["project"]}
        assert set(session.execute(text("SELECT project_id FROM net_links")).scalars().all()) == {a["project"]}
        assert set(session.execute(text("SELECT project_id FROM finding_verifications")).scalars().all()) == {a["project"]}

        assert session.execute(text("SELECT count(*) FROM assets WHERE project_id = :p"), {"p": b["project"]}).scalar() == 0
        assert session.execute(text("SELECT count(*) FROM findings WHERE finding_id = :f"), {"f": b["finding"]}).scalar() == 0
        assert session.execute(text("SELECT count(*) FROM projects WHERE project_id = :p"), {"p": b["project"]}).scalar() == 0


def test_va_lead_cross_tenant_isolation_on_all_21_tables(admin_engine) -> None:
    a1 = _seed_tenant_graph(admin_engine, TENANT_A, "VA Lead A1")
    a2 = _seed_tenant_graph(admin_engine, TENANT_A, "VA Lead A2")
    b = _seed_tenant_graph(admin_engine, TENANT_B, "VA Lead B")
    tenant_a_projects = {a1["project"], a2["project"]}

    # VA_LEAD sees every project in its own tenant even with an empty project scope.
    with rls_session(tenant_id=TENANT_A, role="VA_LEAD", project_scope="", subject="user-va_lead") as session:
        for table in ALL_TABLES:
            rows = session.execute(text(f"SELECT tenant_id, project_id FROM {table}")).all()
            assert rows, f"VA_LEAD should see tenant A rows in {table}"
            assert all(r.tenant_id == TENANT_A for r in rows), f"cross-tenant row leaked in {table}"
            assert {r.project_id for r in rows} <= tenant_a_projects, f"unexpected project in {table}"
        assert session.execute(text("SELECT count(*) FROM projects")).scalar() == 2
        assert session.execute(text("SELECT count(*) FROM assets WHERE project_id = :p"), {"p": b["project"]}).scalar() == 0
        assert session.execute(text("SELECT count(*) FROM findings WHERE finding_id = :f"), {"f": b["finding"]}).scalar() == 0
        assert session.execute(text("SELECT count(*) FROM ai_advisory_proposals WHERE project_id = :p"), {"p": b["project"]}).scalar() == 0
        assert session.execute(text("SELECT count(*) FROM project_memberships WHERE project_id = :p"), {"p": b["project"]}).scalar() == 0

        # Cross-tenant UPDATE/DELETE affect zero rows even for VA_LEAD.
        updated = session.execute(text("UPDATE assets SET owner_team = 'Pwned' WHERE project_id = :p"), {"p": b["project"]}).rowcount
        deleted = session.execute(text("DELETE FROM findings WHERE project_id = :p"), {"p": b["project"]}).rowcount
        assert updated == 0
        assert deleted == 0

    # Cross-tenant INSERT is rejected by RLS even for VA_LEAD.
    with pytest.raises(DBAPIError):
        with rls_session(tenant_id=TENANT_A, role="VA_LEAD", project_scope="", subject="user-va_lead") as session:
            session.execute(
                text(
                    "INSERT INTO assets (tenant_id, project_id, asset_key, owner_team, zone) "
                    "VALUES (:t, :p, 'evil-asset', 'Attacker', 'APP')"
                ),
                {"t": TENANT_B, "p": b["project"]},
            )
    with admin_engine.connect() as conn:
        assert conn.execute(text("SELECT count(*) FROM assets WHERE asset_key = 'evil-asset'")).scalar() == 0
        assert conn.execute(text("SELECT owner_team FROM assets WHERE asset_id = :a"), {"a": b["asset"]}).scalar() == "Team-Payment"


def test_scope_wildcard_still_isolated_by_tenant(admin_engine) -> None:
    a1 = seed_project(admin_engine, TENANT_A, "A1")
    a2 = seed_project(admin_engine, TENANT_A, "A2")
    b1 = seed_project(admin_engine, TENANT_B, "B1")
    with rls_session(tenant_id=TENANT_A, role="VA_LEAD", project_scope="*") as session:
        visible = set(session.execute(text("SELECT project_id FROM projects")).scalars().all())
    assert visible == {a1, a2}
    assert b1 not in visible


def test_cross_tenant_insert_is_rejected_by_rls(admin_engine) -> None:
    a = seed_project(admin_engine, TENANT_A, "A")
    b = seed_project(admin_engine, TENANT_B, "B")
    with pytest.raises(DBAPIError) as excinfo:
        with rls_session(tenant_id=TENANT_A, role="VA_LEAD", project_scope=f"{a},{b}") as session:
            session.execute(
                text(
                    "INSERT INTO assets (tenant_id, project_id, asset_key, owner_team, zone) "
                    "VALUES (:t, :p, 'evil-asset', 'Attacker', 'APP')"
                ),
                {"t": TENANT_B, "p": b},
            )
    assert "row-level security" in str(excinfo.value).lower()
    with admin_engine.connect() as conn:
        assert conn.execute(text("SELECT count(*) FROM assets WHERE asset_key = 'evil-asset'")).scalar() == 0


def test_cross_tenant_update_and_delete_affect_zero_rows(admin_engine) -> None:
    a = _seed_tenant_graph(admin_engine, TENANT_A, "A")
    b = _seed_tenant_graph(admin_engine, TENANT_B, "B")
    with rls_session(tenant_id=TENANT_A, role="VA_LEAD", project_scope=f"{a['project']},{b['project']}") as session:
        updated = session.execute(
            text("UPDATE assets SET owner_team = 'Pwned' WHERE project_id = :p"), {"p": b["project"]}
        ).rowcount
        deleted = session.execute(text("DELETE FROM findings WHERE project_id = :p"), {"p": b["project"]}).rowcount
    assert updated == 0
    assert deleted == 0
    with admin_engine.connect() as conn:
        assert conn.execute(text("SELECT owner_team FROM assets WHERE asset_id = :a"), {"a": b["asset"]}).scalar() == "Team-Payment"
        assert conn.execute(text("SELECT count(*) FROM findings WHERE finding_id = :f"), {"f": b["finding"]}).scalar() == 1


def test_platform_admin_reads_zero_rows_from_every_table_and_cannot_write(admin_engine) -> None:
    _seed_tenant_graph(admin_engine, TENANT_A, "A")
    _seed_tenant_graph(admin_engine, TENANT_B, "B")
    with rls_session(tenant_id=TENANT_A, role="PLATFORM_ADMIN", project_scope="*") as session:
        for table in ALL_TABLES:
            count = session.execute(text(f"SELECT count(*) FROM {table}")).scalar()
            assert count == 0, f"PLATFORM_ADMIN must not read {table}"
    with pytest.raises(DBAPIError):
        with rls_session(tenant_id=TENANT_A, role="PLATFORM_ADMIN", project_scope="*") as session:
            session.execute(
                text(
                    "INSERT INTO assets (tenant_id, project_id, asset_key, owner_team, zone) "
                    "VALUES (:t, :p, 'admin-asset', 'X', 'APP')"
                ),
                {"t": TENANT_A, "p": seed_project(admin_engine, TENANT_A, "Admin Target")},
            )


def test_va_engineer_is_restricted_at_db_layer(admin_engine) -> None:
    a = _seed_tenant_graph(admin_engine, TENANT_A, "A")
    b = _seed_tenant_graph(admin_engine, TENANT_B, "B")
    snapshot_id = uuid4()
    insert_snapshot = text(
        "INSERT INTO assessment_snapshots (snapshot_id, tenant_id, project_id, approved_by, recorded_by, external_approver_name, approval_reference, review_date, frozen_payload_hash, frozen_bundle_enc, dek_wrapped) "
        "VALUES (:s, :t, :p, 'va-engineer', 'va-engineer', 'CISO', 'BB-1', DATE '2027-02-01', :h, :c, :w)"
    )
    snapshot_params = {"s": snapshot_id, "t": TENANT_A, "p": a["project"], "h": hashlib.sha256(b"x").hexdigest(), "c": b"c", "w": b"w"}

    with rls_session(tenant_id=TENANT_A, role="VA_ENGINEER", project_scope=str(a["project"]), subject="user-va_engineer") as session:
        # Technical writes are allowed on assigned projects.
        session.execute(
            text("INSERT INTO assets (tenant_id, project_id, asset_key, owner_team, zone) VALUES (:t, :p, 'svc-eng', 'Team', 'APP')"),
            {"t": TENANT_A, "p": a["project"]},
        )
        session.execute(text("UPDATE findings SET title = 'Engineer updated title' WHERE finding_id = :f"), {"f": a["finding"]})

        # Maker-Checker: no snapshots, no project policy updates, no member management.
        with pytest.raises(DBAPIError):
            with session.begin_nested():
                session.execute(insert_snapshot, snapshot_params)
        assert session.execute(text("UPDATE projects SET ai_policy = 'CLOUD_ZDR' WHERE project_id = :p"), {"p": a["project"]}).rowcount == 0
        with pytest.raises(DBAPIError):
            with session.begin_nested():
                session.execute(
                    text(
                        "INSERT INTO project_memberships (project_id, user_subject, tenant_id, role, granted_by) "
                        "VALUES (:p, 'user-other', :t, 'DEV_INFRA', 'user-va_engineer')"
                    ),
                    {"p": a["project"], "t": TENANT_A},
                )
        with pytest.raises(DBAPIError):
            with session.begin_nested():
                session.execute(
                    text(
                        "INSERT INTO project_memberships (project_id, user_subject, tenant_id, role, granted_by) "
                        "VALUES (:p, 'user-va_engineer', :t, 'VA_LEAD', 'user-va_engineer')"
                    ),
                    {"p": a["project"], "t": TENANT_A},
                )
        assert session.execute(text("UPDATE project_memberships SET role = 'VA_LEAD' WHERE project_id = :p"), {"p": a["project"]}).rowcount == 0
        assert session.execute(text("DELETE FROM project_memberships WHERE project_id = :p"), {"p": a["project"]}).rowcount == 0

        # Self-membership insert (creator flow) with role VA_ENGINEER is allowed.
        session.execute(
            text(
                "INSERT INTO project_memberships (project_id, user_subject, tenant_id, role, granted_by) "
                "VALUES (:p, 'user-va_engineer', :t, 'VA_ENGINEER', 'user-va_engineer')"
            ),
            {"p": a["project"], "t": TENANT_A},
        )

        # ACCEPT and risk acceptance fields are blocked by trigger/RLS.
        with pytest.raises(DBAPIError):
            with session.begin_nested():
                session.execute(
                    text(
                        "UPDATE findings SET disposition = 'ACCEPT', risk_acceptance_review_date = DATE '2027-01-01', "
                        "external_approver_name = 'CISO', approval_reference = 'BB-1' WHERE finding_id = :f"
                    ),
                    {"f": a["finding"]},
                )
        with pytest.raises(DBAPIError):
            with session.begin_nested():
                session.execute(
                    text("UPDATE findings SET external_approver_name = 'CISO' WHERE finding_id = :f"), {"f": a["finding"]}
                )

    with admin_engine.connect() as conn:
        assert conn.execute(text("SELECT count(*) FROM assessment_snapshots WHERE snapshot_id = :s"), {"s": snapshot_id}).scalar() == 0
        assert conn.execute(text("SELECT ai_policy FROM projects WHERE project_id = :p"), {"p": a["project"]}).scalar() == "DISABLED"
        assert conn.execute(text("SELECT disposition FROM findings WHERE finding_id = :f"), {"f": a["finding"]}).scalar() == "MITIGATE"
        assert conn.execute(text("SELECT title FROM findings WHERE finding_id = :f"), {"f": a["finding"]}).scalar() == "Engineer updated title"


def test_dev_infra_cannot_close_finding_at_db_layer(admin_engine) -> None:
    a = _seed_tenant_graph(admin_engine, TENANT_A, "A")
    with pytest.raises(DBAPIError):
        with rls_session(tenant_id=TENANT_A, role="DEV_INFRA", project_scope=str(a["project"])) as session:
            session.execute(text("UPDATE findings SET status = 'CLOSED' WHERE finding_id = :f"), {"f": a["finding"]})
    with pytest.raises(DBAPIError):
        with rls_session(tenant_id=TENANT_A, role="DEV_INFRA", project_scope=str(a["project"])) as session:
            session.execute(text("UPDATE findings SET title = 'hacked' WHERE finding_id = :f"), {"f": a["finding"]})
    with rls_session(tenant_id=TENANT_A, role="DEV_INFRA", project_scope=str(a["project"])) as session:
        session.execute(text("UPDATE findings SET status = 'READY_FOR_RETEST' WHERE finding_id = :f"), {"f": a["finding"]})
        # DEV_INFRA has no policy on ai_advisory_proposals.
        assert session.execute(text("SELECT count(*) FROM ai_advisory_proposals")).scalar() == 0
    with admin_engine.connect() as conn:
        assert conn.execute(text("SELECT status FROM findings WHERE finding_id = :f"), {"f": a["finding"]}).scalar() == "READY_FOR_RETEST"


def test_va_lead_accept_requires_approval_fields_and_only_va_lead_can_snapshot(admin_engine) -> None:
    a = _seed_tenant_graph(admin_engine, TENANT_A, "A")
    b = _seed_tenant_graph(admin_engine, TENANT_B, "B")
    snapshot_id = uuid4()
    insert_sql = text(
        "INSERT INTO assessment_snapshots (snapshot_id, tenant_id, project_id, approved_by, recorded_by, external_approver_name, approval_reference, review_date, frozen_payload_hash, frozen_bundle_enc, dek_wrapped) "
        "VALUES (:s, :t, :p, 'va-lead', 'va-lead', 'CISO', 'BB-1', DATE '2027-02-01', :h, :c, :w)"
    )
    params = {"s": snapshot_id, "t": TENANT_A, "p": a["project"], "h": hashlib.sha256(b"x").hexdigest(), "c": b"c", "w": b"w"}

    # VA_LEAD ACCEPT without the 3 GRC fields is rejected at DB layer.
    for sql in (
        "UPDATE findings SET disposition = 'ACCEPT', risk_acceptance_review_date = DATE '2027-02-01' WHERE finding_id = :f",
        "UPDATE findings SET disposition = 'ACCEPT', risk_acceptance_review_date = DATE '2027-02-01', external_approver_name = 'CISO' WHERE finding_id = :f",
        "UPDATE findings SET disposition = 'ACCEPT', risk_acceptance_review_date = DATE '2027-02-01', approval_reference = 'BB-1' WHERE finding_id = :f",
    ):
        with pytest.raises(DBAPIError):
            with rls_session(tenant_id=TENANT_A, role="VA_LEAD", project_scope="", subject="user-va_lead") as session:
                session.execute(text(sql), {"f": a["finding"]})

    # VA_ENGINEER and DEV_INFRA cannot insert snapshots.
    for role in ("VA_ENGINEER", "DEV_INFRA"):
        with pytest.raises(DBAPIError):
            with rls_session(tenant_id=TENANT_A, role=role, project_scope=str(a["project"]), subject="user-x") as session:
                session.execute(insert_sql, params)

    # VA_LEAD cannot insert a snapshot for another tenant's project.
    with pytest.raises(DBAPIError):
        with rls_session(tenant_id=TENANT_A, role="VA_LEAD", project_scope="", subject="user-va_lead") as session:
            session.execute(insert_sql, {**params, "p": b["project"]})

    # VA_LEAD with all 3 fields can accept + snapshot on its own tenant project.
    with rls_session(tenant_id=TENANT_A, role="VA_LEAD", project_scope="", subject="user-va_lead") as session:
        session.execute(
            text(
                "UPDATE findings SET disposition = 'ACCEPT', risk_acceptance_review_date = DATE '2027-02-01', "
                "external_approver_name = 'CISO', approval_reference = 'BB-1' WHERE finding_id = :f"
            ),
            {"f": a["finding"]},
        )
        session.execute(insert_sql, params)

    # Once accepted, VA_ENGINEER cannot change disposition or status of the risk-accepted finding.
    with pytest.raises(DBAPIError):
        with rls_session(tenant_id=TENANT_A, role="VA_ENGINEER", project_scope=str(a["project"]), subject="user-va_engineer") as session:
            session.execute(text("UPDATE findings SET disposition = 'MITIGATE' WHERE finding_id = :f"), {"f": a["finding"]})
    with pytest.raises(DBAPIError):
        with rls_session(tenant_id=TENANT_A, role="VA_ENGINEER", project_scope=str(a["project"]), subject="user-va_engineer") as session:
            session.execute(text("UPDATE findings SET status = 'IN_PROGRESS' WHERE finding_id = :f"), {"f": a["finding"]})

    with admin_engine.connect() as conn:
        assert conn.execute(text("SELECT disposition FROM findings WHERE finding_id = :f"), {"f": a["finding"]}).scalar() == "ACCEPT"
        assert conn.execute(text("SELECT count(*) FROM assessment_snapshots WHERE snapshot_id = :s"), {"s": snapshot_id}).scalar() == 1


def test_snapshot_and_diagram_are_immutable_even_for_superuser(admin_engine) -> None:
    a = _seed_tenant_graph(admin_engine, TENANT_A, "A")
    with pytest.raises(DBAPIError) as excinfo:
        with admin_engine.begin() as conn:
            conn.execute(text("UPDATE assessment_snapshots SET approved_by = 'tampered'"))
    assert "immutable" in str(excinfo.value).lower()
    with pytest.raises(DBAPIError):
        with admin_engine.begin() as conn:
            conn.execute(text("DELETE FROM assessment_snapshots"))
    with pytest.raises(DBAPIError):
        with admin_engine.begin() as conn:
            conn.execute(text("UPDATE diagrams SET version = 99"))
    with pytest.raises(DBAPIError):
        with admin_engine.begin() as conn:
            conn.execute(text("DELETE FROM diagrams"))


def test_finding_affected_assets_cross_project_link_is_rejected(admin_engine) -> None:
    a = _seed_tenant_graph(admin_engine, TENANT_A, "A")
    b = _seed_tenant_graph(admin_engine, TENANT_B, "B")
    with pytest.raises(DBAPIError):
        with admin_engine.begin() as conn:
            conn.execute(
                text(
                    "INSERT INTO finding_affected_assets (finding_id, asset_id, tenant_id, project_id) "
                    "VALUES (:f, :a, :t, :p)"
                ),
                {"f": a["finding"], "a": b["asset"], "t": TENANT_A, "p": a["project"]},
            )


def test_row_tenant_must_match_project_tenant_even_for_superuser(admin_engine) -> None:
    a = seed_project(admin_engine, TENANT_A, "A")
    b = seed_project(admin_engine, TENANT_B, "B")
    with pytest.raises(DBAPIError) as excinfo:
        with admin_engine.begin() as conn:
            conn.execute(
                text(
                    "INSERT INTO assets (tenant_id, project_id, asset_key, owner_team, zone) "
                    "VALUES (:t, :p, 'tenant-mismatch', 'Attacker', 'APP')"
                ),
                {"t": TENANT_A, "p": b},
            )
    assert "foreign key" in str(excinfo.value).lower()
    with pytest.raises(DBAPIError):
        with admin_engine.begin() as conn:
            conn.execute(
                text(
                    "INSERT INTO findings (finding_id, tenant_id, project_id, fingerprint, jira_tag, owner_type, owner_team, severity, title) "
                    "VALUES (:f, :t, :p, :fp, 'TM-Design', 'APP', 'Team', 'High', 'mismatch')"
                ),
                {"f": uuid4(), "t": TENANT_B, "p": a, "fp": hashlib.sha256(b"mismatch").hexdigest()},
            )


def test_ai_advisory_proposals_cross_tenant_isolation(admin_engine) -> None:
    a = _seed_tenant_graph(admin_engine, TENANT_A, "AI Tenant A")
    b = _seed_tenant_graph(admin_engine, TENANT_B, "AI Tenant B")
    for role in ("VA_LEAD", "VA_ENGINEER"):
        with rls_session(tenant_id=TENANT_A, role=role, project_scope=f"{a['project']},{b['project']}", subject="user-x") as session:
            assert session.execute(text("SELECT count(*) FROM ai_advisory_proposals WHERE project_id = :p"), {"p": b["project"]}).scalar() == 0
            updated = session.execute(
                text("UPDATE ai_advisory_proposals SET status = 'DISMISSED' WHERE project_id = :p"), {"p": b["project"]}
            ).rowcount
            assert updated == 0
        with pytest.raises(DBAPIError):
            with rls_session(tenant_id=TENANT_A, role=role, project_scope=f"{a['project']},{b['project']}", subject="user-x") as session:
                session.execute(
                    text(
                        "INSERT INTO ai_advisory_proposals (tenant_id, project_id, target_id, target_kind, title, severity, evidence_flag, rationale, recommendation, payload_sha256, created_by) "
                        "VALUES (:t, :p, 'svc-payment-gw', 'ASSET', 'evil', 'High', 'zone_enum=APP', 'r', 'rec', :h, 'attacker')"
                    ),
                    {"t": TENANT_B, "p": b["project"], "h": hashlib.sha256(b"evil").hexdigest()},
                )
    with rls_session(tenant_id=TENANT_A, role="DEV_INFRA", project_scope=str(a["project"]), subject="user-dev") as session:
        assert session.execute(text("SELECT count(*) FROM ai_advisory_proposals")).scalar() == 0
    with admin_engine.connect() as conn:
        assert conn.execute(text("SELECT count(*) FROM ai_advisory_proposals WHERE title = 'evil'")).scalar() == 0


def test_ingest_jobs_rbac_rls(admin_engine) -> None:
    a = _seed_tenant_graph(admin_engine, TENANT_A, "Ingest Jobs RLS A")
    b = _seed_tenant_graph(admin_engine, TENANT_B, "Ingest Jobs RLS B")
    with rls_session(tenant_id=TENANT_A, role="DEV_INFRA", project_scope=str(a["project"]), subject="user-dev") as session:
        assert session.execute(text("SELECT count(*) FROM ingest_jobs WHERE project_id = :p"), {"p": a["project"]}).scalar() == 1
        assert session.execute(text("UPDATE ingest_jobs SET status = 'FAILED' WHERE project_id = :p"), {"p": a["project"]}).rowcount == 0
        assert session.execute(text("DELETE FROM ingest_jobs WHERE project_id = :p"), {"p": a["project"]}).rowcount == 0
        with pytest.raises(DBAPIError):
            with session.begin_nested():
                session.execute(
                    text(
                        "INSERT INTO ingest_jobs (job_id, tenant_id, project_id, created_by, job_type, status, files_total, bytes_total) "
                        "VALUES (:j, :t, :p, 'user-dev', 'VA_MULTI', 'QUEUED', 1, 10)"
                    ),
                    {"j": uuid4(), "t": TENANT_A, "p": a["project"]},
                )
    with rls_session(tenant_id=TENANT_A, role="VA_ENGINEER", project_scope=str(a["project"]), subject="user-eng") as session:
        job_id = uuid4()
        session.execute(
            text(
                "INSERT INTO ingest_jobs (job_id, tenant_id, project_id, created_by, job_type, status, files_total, bytes_total) "
                "VALUES (:j, :t, :p, 'user-eng', 'VA_MULTI', 'QUEUED', 1, 10)"
            ),
            {"j": job_id, "t": TENANT_A, "p": a["project"]},
        )
        assert session.execute(
            text("UPDATE ingest_jobs SET status = 'RUNNING' WHERE job_id = :j"), {"j": job_id}
        ).rowcount == 1
        assert session.execute(text("DELETE FROM ingest_jobs WHERE job_id = :j"), {"j": job_id}).rowcount == 1
        assert session.execute(text("SELECT count(*) FROM ingest_jobs WHERE project_id = :p"), {"p": b["project"]}).scalar() == 0
        with pytest.raises(DBAPIError):
            with session.begin_nested():
                session.execute(
                    text(
                        "INSERT INTO ingest_jobs (job_id, tenant_id, project_id, created_by, job_type, status, files_total, bytes_total) "
                        "VALUES (:j, :t, :p, 'user-eng', 'VA_MULTI', 'QUEUED', 1, 10)"
                    ),
                    {"j": uuid4(), "t": TENANT_B, "p": b["project"]},
                )
    with rls_session(tenant_id=TENANT_A, role="VA_LEAD", project_scope="", subject="user-lead") as session:
        assert session.execute(text("SELECT count(*) FROM ingest_jobs WHERE project_id = :p"), {"p": b["project"]}).scalar() == 0
        assert session.execute(text("UPDATE ingest_jobs SET status = 'FAILED' WHERE project_id = :p"), {"p": b["project"]}).rowcount == 0
        assert session.execute(text("DELETE FROM ingest_jobs WHERE project_id = :p"), {"p": b["project"]}).rowcount == 0
        with pytest.raises(DBAPIError):
            with session.begin_nested():
                session.execute(
                    text(
                        "INSERT INTO ingest_jobs (job_id, tenant_id, project_id, created_by, job_type, status, files_total, bytes_total) "
                        "VALUES (:j, :t, :p, 'user-lead', 'VA_MULTI', 'QUEUED', 1, 10)"
                    ),
                    {"j": uuid4(), "t": TENANT_B, "p": b["project"]},
                )


def test_diagram_risks_and_attack_scenarios_rbac_rls(admin_engine) -> None:
    a = _seed_tenant_graph(admin_engine, TENANT_A, "M4 RLS Tenant A")
    with rls_session(tenant_id=TENANT_A, role="DEV_INFRA", project_scope=str(a["project"]), subject="user-dev") as session:
        assert session.execute(text("SELECT count(*) FROM diagram_risks WHERE project_id = :p"), {"p": a["project"]}).scalar() == 1
        assert session.execute(text("SELECT count(*) FROM attack_scenarios WHERE project_id = :p"), {"p": a["project"]}).scalar() == 1
        assert session.execute(text("UPDATE diagram_risks SET title = 'hacked' WHERE project_id = :p"), {"p": a["project"]}).rowcount == 0
        assert session.execute(text("DELETE FROM diagram_risks WHERE project_id = :p"), {"p": a["project"]}).rowcount == 0
        assert session.execute(text("UPDATE attack_scenarios SET name = 'hacked' WHERE project_id = :p"), {"p": a["project"]}).rowcount == 0
        assert session.execute(text("DELETE FROM attack_scenarios WHERE project_id = :p"), {"p": a["project"]}).rowcount == 0
    with pytest.raises(DBAPIError):
        with rls_session(tenant_id=TENANT_A, role="DEV_INFRA", project_scope=str(a["project"]), subject="user-dev") as session:
            session.execute(
                text(
                    "INSERT INTO diagram_risks (risk_id, tenant_id, project_id, target_type, asset_id, rule_id, source_origin, sources, title, severity, confidence, review_status, required_privilege, granted_privilege, condition_tree) "
                    "VALUES (:rid, :t, :p, 'NODE', :a, 'DEV-RISK', 'AUTO_RULE', CAST(:sources AS jsonb), 'Dev risk', 'High', 'INFERRED', 'PENDING', 'ANONYMOUS', 'STANDARD_USER', CAST(:tree AS jsonb))"
                ),
                {"rid": uuid4(), "t": TENANT_A, "p": a["project"], "a": a["asset"], "sources": '["MITRE:T1078"]', "tree": '{"op":"AND","children":[{"type":"exposure_flag","flag":"is_public_ingress","value":true}]}'},
            )
    with pytest.raises(DBAPIError):
        with rls_session(tenant_id=TENANT_A, role="DEV_INFRA", project_scope=str(a["project"]), subject="user-dev") as session:
            session.execute(
                text(
                    "INSERT INTO attack_scenarios (scenario_id, tenant_id, project_id, name, entry_asset_id, actor_mode, created_by) "
                    "VALUES (:sid, :t, :p, 'Dev scenario', :a, 'COMPROMISED', 'user-dev')"
                ),
                {"sid": uuid4(), "t": TENANT_A, "p": a["project"], "a": a["asset"]},
            )
    with rls_session(tenant_id=TENANT_A, role="VA_ENGINEER", project_scope=str(a["project"]), subject="user-eng") as session:
        session.execute(
            text(
                "INSERT INTO diagram_risks (risk_id, tenant_id, project_id, target_type, asset_id, rule_id, source_origin, sources, title, severity, confidence, review_status, required_privilege, granted_privilege, condition_tree) "
                "VALUES (:rid, :t, :p, 'NODE', :a, 'ENG-RISK', 'AUTO_RULE', CAST(:sources AS jsonb), 'Eng risk', 'High', 'INFERRED', 'PENDING', 'ANONYMOUS', 'STANDARD_USER', CAST(:tree AS jsonb))"
            ),
            {"rid": uuid4(), "t": TENANT_A, "p": a["project"], "a": a["asset"], "sources": '["MITRE:T1078"]', "tree": '{"op":"AND","children":[{"type":"exposure_flag","flag":"is_public_ingress","value":true}]}'},
        )
        session.execute(
            text(
                "INSERT INTO attack_scenarios (scenario_id, tenant_id, project_id, name, entry_asset_id, actor_mode, created_by) "
                "VALUES (:sid, :t, :p, 'Eng scenario', :a, 'COMPROMISED', 'user-eng')"
            ),
            {"sid": uuid4(), "t": TENANT_A, "p": a["project"], "a": a["asset"]},
        )
        assert session.execute(text("UPDATE diagram_risks SET review_status = 'CONFIRMED' WHERE rule_id = 'ENG-RISK'")).rowcount == 1
        assert session.execute(text("DELETE FROM attack_scenarios WHERE name = 'Eng scenario'")).rowcount == 1
