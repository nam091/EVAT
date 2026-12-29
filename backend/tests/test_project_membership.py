from __future__ import annotations

import json

import pytest
from sqlalchemy import text
from sqlalchemy.exc import DBAPIError

from app.core.db import rls_session
from tests.conftest import auth
from tests.helpers import TENANT_A, TENANT_B, seed_project

API = "/api/v1"


def test_creator_can_operate_on_new_project_immediately_without_token_scope(client, make_token, admin_engine) -> None:
    token = make_token("VA_LEAD", TENANT_A, [])
    created = client.post(f"{API}/projects", json={"name": "New Membership Project"}, headers=auth(token))
    assert created.status_code == 201, created.text
    pid = created.json()["project_id"]

    assert client.get(f"{API}/projects/{pid}", headers=auth(token)).status_code == 200
    patched = client.patch(f"{API}/projects/{pid}", json={"name": "Renamed Project"}, headers=auth(token))
    assert patched.status_code == 200
    assert patched.json()["name"] == "Renamed Project"
    asset = client.post(
        f"{API}/projects/{pid}/assets",
        json={"asset_key": "svc-new", "owner_team": "Team-New", "zone": "APP"},
        headers=auth(token),
    )
    assert asset.status_code == 201, asset.text

    members = client.get(f"{API}/projects/{pid}/members", headers=auth(token))
    assert members.status_code == 200
    assert len(members.json()) == 1
    assert members.json()[0]["user_subject"] == "user-va_lead"
    assert members.json()[0]["role"] == "VA_LEAD"

    with admin_engine.connect() as conn:
        row = conn.execute(
            text("SELECT tenant_id, role, granted_by FROM project_memberships WHERE project_id = :p"), {"p": pid}
        ).one()
        assert row.tenant_id == TENANT_A
        assert row.role == "VA_LEAD"
        assert row.granted_by == "user-va_lead"


def test_va_engineer_creator_gets_self_membership_but_cannot_manage_members_or_policy(client, make_token, admin_engine) -> None:
    engineer = make_token("VA_ENGINEER", TENANT_A, [])
    created = client.post(f"{API}/projects", json={"name": "Engineer Created Project"}, headers=auth(engineer))
    assert created.status_code == 201, created.text
    pid = created.json()["project_id"]

    assert client.get(f"{API}/projects/{pid}", headers=auth(engineer)).status_code == 200
    assert client.post(
        f"{API}/projects/{pid}/assets",
        json={"asset_key": "svc-eng", "owner_team": "Team-Eng", "zone": "APP"},
        headers=auth(engineer),
    ).status_code == 201
    members = client.get(f"{API}/projects/{pid}/members", headers=auth(engineer)).json()
    assert len(members) == 1
    assert members[0]["user_subject"] == "user-va_engineer"
    assert members[0]["role"] == "VA_ENGINEER"

    # Maker-Checker: VA_ENGINEER cannot update project policy/name, add/remove members, or read audit.
    assert client.patch(f"{API}/projects/{pid}", json={"ai_policy": "CLOUD_ZDR"}, headers=auth(engineer)).status_code == 403
    assert client.patch(f"{API}/projects/{pid}", json={"glossary_terms": ["X"]}, headers=auth(engineer)).status_code == 403
    assert client.post(
        f"{API}/projects/{pid}/members",
        json={"user_subject": "user-dev_infra", "role": "DEV_INFRA"},
        headers=auth(engineer),
    ).status_code == 403
    assert client.delete(f"{API}/projects/{pid}/members/user-va_engineer", headers=auth(engineer)).status_code == 403
    assert client.get(f"{API}/audit/events", headers=auth(engineer)).status_code == 403

    with admin_engine.connect() as conn:
        row = conn.execute(
            text("SELECT role, granted_by FROM project_memberships WHERE project_id = :p"), {"p": pid}
        ).one()
        assert row.role == "VA_ENGINEER"
        assert row.granted_by == "user-va_engineer"


def test_added_member_gains_access_and_removed_member_loses_it(client, container, make_token, admin_engine) -> None:
    lead = make_token("VA_LEAD", TENANT_A, [])
    pid = client.post(f"{API}/projects", json={"name": "Membership Project"}, headers=auth(lead)).json()["project_id"]

    dev = make_token("DEV_INFRA", TENANT_A, [])
    assert client.get(f"{API}/projects/{pid}", headers=auth(dev)).status_code == 403

    added = client.post(
        f"{API}/projects/{pid}/members",
        json={"user_subject": "user-dev_infra", "role": "DEV_INFRA"},
        headers=auth(lead),
    )
    assert added.status_code == 201, added.text
    assert added.json()["role"] == "DEV_INFRA"

    assert client.get(f"{API}/projects/{pid}", headers=auth(dev)).status_code == 200
    assert client.get(f"{API}/projects/{pid}/findings", headers=auth(dev)).status_code == 200
    assert client.post(
        f"{API}/projects/{pid}/assets",
        json={"asset_key": "svc-dev", "owner_team": "Team-Dev", "zone": "APP"},
        headers=auth(dev),
    ).status_code == 403

    # Re-adding updates the role (UPDATE policy on project_memberships is VA_LEAD only).
    updated = client.post(
        f"{API}/projects/{pid}/members",
        json={"user_subject": "user-dev_infra", "role": "VA_ENGINEER"},
        headers=auth(lead),
    )
    assert updated.status_code == 201
    assert updated.json()["role"] == "VA_ENGINEER"

    removed = client.delete(f"{API}/projects/{pid}/members/user-dev_infra", headers=auth(lead))
    assert removed.status_code == 204
    assert client.get(f"{API}/projects/{pid}", headers=auth(dev)).status_code == 403
    assert client.delete(f"{API}/projects/{pid}/members/user-dev_infra", headers=auth(lead)).status_code == 404

    events = [json.loads(line)["event"] for line in open(container.settings.audit_file_path, encoding="utf-8") if line.strip()]
    types = [e["event_type"] for e in events]
    assert "project.member_added" in types
    assert "project.member_removed" in types


def test_platform_admin_cannot_be_member_and_never_gets_access(client, make_token, admin_engine) -> None:
    lead = make_token("VA_LEAD", TENANT_A, [])
    pid = client.post(f"{API}/projects", json={"name": "Admin Block Project"}, headers=auth(lead)).json()["project_id"]

    bad = client.post(
        f"{API}/projects/{pid}/members",
        json={"user_subject": "user-platform_admin", "role": "PLATFORM_ADMIN"},
        headers=auth(lead),
    )
    assert bad.status_code == 422

    with pytest.raises(DBAPIError):
        with admin_engine.begin() as conn:
            conn.execute(
                text(
                    "INSERT INTO project_memberships (project_id, user_subject, tenant_id, role, granted_by) "
                    "VALUES (:p, 'user-platform_admin', :t, 'PLATFORM_ADMIN', 'x')"
                ),
                {"p": pid, "t": TENANT_A},
            )

    admin = make_token("PLATFORM_ADMIN", TENANT_A, [str(pid)])
    assert client.get(f"{API}/projects/{pid}", headers=auth(admin)).status_code == 403
    assert client.get(f"{API}/projects/{pid}/members", headers=auth(admin)).status_code == 403


def test_cross_tenant_membership_is_invisible_and_rls_scoped(client, make_token, admin_engine) -> None:
    lead = make_token("VA_LEAD", TENANT_A, [])
    pid = client.post(f"{API}/projects", json={"name": "Tenant A Project"}, headers=auth(lead)).json()["project_id"]

    other = make_token("VA_LEAD", TENANT_B, [str(pid)], subject="user-va_lead")
    assert client.get(f"{API}/projects/{pid}", headers=auth(other)).status_code == 404
    assert client.get(f"{API}/projects/{pid}/members", headers=auth(other)).status_code == 404

    with rls_session(tenant_id=TENANT_B, role="VA_LEAD", project_scope="*", subject="user-va_lead") as session:
        assert session.execute(text("SELECT count(*) FROM project_memberships")).scalar() == 0
    with rls_session(tenant_id=TENANT_A, role="VA_LEAD", project_scope="*", subject="user-va_lead") as session:
        assert session.execute(text("SELECT count(*) FROM project_memberships")).scalar() == 1
    with rls_session(tenant_id=TENANT_A, role="PLATFORM_ADMIN", project_scope="*", subject="user-va_lead") as session:
        assert session.execute(text("SELECT count(*) FROM project_memberships")).scalar() == 0


def test_member_management_is_va_lead_only_and_engineer_reads_assigned_members(client, make_token, admin_engine) -> None:
    pid = seed_project(admin_engine, TENANT_A, "Seeded Project")
    for role in ("VA_ENGINEER", "DEV_INFRA", "PLATFORM_ADMIN"):
        token = make_token(role, TENANT_A, [str(pid)])
        assert client.post(
            f"{API}/projects/{pid}/members",
            json={"user_subject": "user-x", "role": "DEV_INFRA"},
            headers=auth(token),
        ).status_code == 403
        assert client.delete(f"{API}/projects/{pid}/members/user-x", headers=auth(token)).status_code == 403

    lead = make_token("VA_LEAD", TENANT_A, [])
    assert client.post(
        f"{API}/projects/{pid}/members",
        json={"user_subject": "user-dev_infra", "role": "DEV_INFRA"},
        headers=auth(lead),
    ).status_code == 201
    engineer = make_token("VA_ENGINEER", TENANT_A, [str(pid)])
    members = client.get(f"{API}/projects/{pid}/members", headers=auth(engineer))
    assert members.status_code == 200
    assert {m["user_subject"] for m in members.json()} == {"user-dev_infra"}
    # DEV_INFRA only sees its own membership row (RLS scoped by subject).
    dev = make_token("DEV_INFRA", TENANT_A, [str(pid)], subject="user-dev_infra")
    dev_members = client.get(f"{API}/projects/{pid}/members", headers=auth(dev))
    assert dev_members.status_code == 200
    assert [m["user_subject"] for m in dev_members.json()] == ["user-dev_infra"]
