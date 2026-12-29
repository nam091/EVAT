from __future__ import annotations

import uuid

import pytest
from sqlalchemy import text
from sqlalchemy.exc import DBAPIError

from app.core.db import OwnerSessionLocal, SessionLocal, apply_rls_context
from app.core.security import hash_password
from app.models import PROJECT_DATA_TABLES, Project, Tenant, User
from tests.conftest import create_project, login, sample_bytes, upload


def test_all_project_tables_enable_and_force_rls():
    session = OwnerSessionLocal()
    try:
        rows = session.execute(
            text(
                "SELECT c.relname, c.relrowsecurity, c.relforcerowsecurity FROM pg_class c "
                "JOIN pg_namespace n ON n.oid = c.relnamespace WHERE n.nspname='public' AND c.relkind='r'"
            )
        ).all()
        table_flags = {name: (enabled, forced) for name, enabled, forced in rows}
        for table in PROJECT_DATA_TABLES:
            assert table in table_flags, f"missing table {table}"
            assert table_flags[table] == (True, True), f"{table} must ENABLE + FORCE RLS"
        role = session.execute(text("SELECT rolsuper, rolbypassrls FROM pg_roles WHERE rolname='evat_app'")).one()
        assert role.rolsuper is False
        assert role.rolbypassrls is False
    finally:
        session.close()


def test_rls_tenant_isolation(client):
    owner = OwnerSessionLocal()
    tenant_b = Tenant(name="Tenant B", slug="tenant-b")
    owner.add(tenant_b)
    owner.flush()
    user_b = User(
        tenant_id=tenant_b.id,
        username="lead_b",
        display_name="Lead B",
        email="lead_b@example.test",
        password_hash=hash_password("Evat@2026"),
        role="VA_LEAD",
        is_active=True,
    )
    owner.add(user_b)
    owner.commit()
    tenant_b_id = str(tenant_b.id)
    owner.close()

    lead_a = login(client, "lead")
    tenant_a_id = client.get("/api/v1/auth/me", headers=lead_a).json()["user"]["tenant_id"]
    project_id = create_project(client, lead_a, name="Dự án A", code="TENANT-A")
    assert upload(client, lead_a, project_id, "nessus", "scan.nessus", sample_bytes("nessus/scan.nessus")).status_code == 200

    lead_b = login(client, "lead_b")
    listed = client.get("/api/v1/projects", headers=lead_b)
    assert listed.status_code == 200
    assert listed.json()["projects"] == []
    assert client.get(f"/api/v1/projects/{project_id}", headers=lead_b).status_code == 404
    assert client.get(f"/api/v1/projects/{project_id}/graph", headers=lead_b).status_code == 404
    assert client.get(f"/api/v1/projects/{project_id}/findings", headers=lead_b).status_code == 404

    # Direct SQL as the restricted application role: RLS hides other tenants and blocks cross-tenant writes.
    app_session = SessionLocal()
    try:
        apply_rls_context(app_session, tenant_b_id, str(user_b.id))
        assert app_session.execute(text("SELECT count(*) FROM projects")).scalar() == 0
        assert app_session.execute(text("SELECT count(*) FROM findings")).scalar() == 0
        with pytest.raises(DBAPIError):
            app_session.execute(
                text(
                    "INSERT INTO projects (tenant_id, name, code, status) VALUES (:tid, 'x', 'X', 'DRAFT')"
                ),
                {"tid": tenant_a_id},
            )
            app_session.flush()
        app_session.rollback()
    finally:
        app_session.close()

    app_session_a = SessionLocal()
    try:
        apply_rls_context(app_session_a, tenant_b_id)
        # Unset/foreign tenant context yields zero rows even for tenant A's data.
        assert app_session_a.execute(text("SELECT count(*) FROM projects WHERE code='TENANT-A'")).scalar() == 0
        app_session_a.rollback()
    finally:
        app_session_a.close()


def test_rbac_four_roles(client):
    lead = login(client, "lead")
    engineer = login(client, "engineer")
    dev = login(client, "dev")
    admin = login(client, "admin")

    assert client.get("/api/v1/projects").status_code == 401
    assert client.get("/api/v1/projects", headers={"Authorization": "Bearer invalid"}).status_code == 401

    # PLATFORM_ADMIN never reads project data.
    project_id = create_project(client, lead, name="RBAC", code="RBAC-1")
    for path in ("/api/v1/projects", f"/api/v1/projects/{project_id}", f"/api/v1/projects/{project_id}/graph", f"/api/v1/projects/{project_id}/findings"):
        response = client.get(path, headers=admin)
        assert response.status_code == 403, path
        assert response.json()["detail"]["code"] == "PLATFORM_ADMIN_NO_PROJECT_ACCESS"

    # DEV_INFRA reads but never writes.
    assert client.get(f"/api/v1/projects/{project_id}/graph", headers=dev).status_code == 200
    assert client.get(f"/api/v1/projects/{project_id}/findings", headers=dev).status_code == 200
    denied = upload(client, dev, project_id, "nessus", "scan.nessus", sample_bytes("nessus/scan.nessus"))
    assert denied.status_code == 403
    assert denied.json()["detail"]["code"] == "READ_ONLY_ROLE"
    assert client.post("/api/v1/projects", headers=dev, json={"name": "No", "code": "NO-1"}).status_code == 403
    assert client.post(f"/api/v1/projects/{project_id}/verifications", headers=dev, json={"finding_ref_id": "x", "status": "CONFIRMED", "evidence_note": "abc"}).status_code == 403

    # VA_ENGINEER writes.
    assert upload(client, engineer, project_id, "nessus", "scan.nessus", sample_bytes("nessus/scan.nessus")).status_code == 200
    findings = client.get(f"/api/v1/projects/{project_id}/findings", headers=engineer).json()["findings"]
    assert findings
    verified = client.post(
        f"/api/v1/projects/{project_id}/verifications",
        headers=engineer,
        json={"finding_ref_id": findings[0]["finding_ref_id"], "status": "CONFIRMED", "evidence_note": "Đã kiểm chứng bằng PoC trên môi trường staging."},
    )
    assert verified.status_code == 200, verified.text

    # Admin area is PLATFORM_ADMIN only; engineer/lead cannot list users or change flags.
    assert client.get("/api/v1/admin/users", headers=lead).status_code == 403
    assert client.get("/api/v1/admin/users", headers=admin).status_code == 200
    assert client.get("/api/v1/admin/settings", headers=admin).json()["flags"]["enable_cloud_iac"] is False
    created = client.post(
        "/api/v1/admin/users",
        headers=admin,
        json={"username": "new_lead", "password": "StrongPass#1", "role": "VA_LEAD", "display_name": "New Lead"},
    )
    assert created.status_code == 201
    assert created.json()["role"] == "VA_LEAD"
    assert client.post("/api/v1/admin/users", headers=admin, json={"username": "bad", "password": "StrongPass#1", "role": "SUPERUSER"}).status_code == 422


def test_delete_draft_and_test_projects_leaves_zero_rows(client):
    lead = login(client, "lead")
    for status in ("DRAFT", "TEST"):
        project_id = create_project(client, lead, name=f"Xóa {status}", code=f"DEL-{status}", status=status)
        assert upload(client, lead, project_id, "network", "net.yaml", sample_bytes("network/enterprise-network.yaml")).status_code == 200
        assert upload(client, lead, project_id, "nessus", "scan.nessus", sample_bytes("nessus/scan.nessus")).status_code == 200
        findings = client.get(f"/api/v1/projects/{project_id}/findings", headers=lead).json()["findings"]
        first = findings[0]
        client.post(
            f"/api/v1/projects/{project_id}/verifications",
            headers=lead,
            json={"finding_ref_id": first["finding_ref_id"], "status": "CONFIRMED", "evidence_note": "Bằng chứng kiểm thử xóa dự án."},
        )
        client.post(f"/api/v1/projects/{project_id}/snapshots", headers=lead, json={"label": "Baseline", "kind": "BASELINE"})
        stride = client.get(f"/api/v1/projects/{project_id}/stride", headers=lead).json()
        row = stride["rows"][0]
        client.put(
            f"/api/v1/projects/{project_id}/stride/notes",
            headers=lead,
            json={"target_type": row["target_type"], "target_key": row["target_key"], "stride_category": "S", "manual_note": "Đã rà soát"},
        )
        deleted = client.delete(f"/api/v1/projects/{project_id}", headers=lead)
        assert deleted.status_code == 200, deleted.text
        assert all(value == 0 for value in deleted.json()["remaining_rows"].values()), deleted.json()

        owner = OwnerSessionLocal()
        try:
            for table in PROJECT_DATA_TABLES:
                column = "id" if table == "projects" else "project_id"
                count = owner.execute(text(f"SELECT count(*) FROM {table} WHERE {column} = :pid"), {"pid": project_id}).scalar()
                assert count == 0, f"{table} still has {count} rows"
        finally:
            owner.close()


def test_finalized_project_is_append_only_and_undeletable(client):
    lead = login(client, "lead")
    project_id = create_project(client, lead, name="Chốt dự án", code="FIN-1")
    assert upload(client, lead, project_id, "nessus", "scan.nessus", sample_bytes("nessus/scan.nessus")).status_code == 200
    finalized = client.post(f"/api/v1/projects/{project_id}/status", headers=lead, json={"status": "FINALIZED"})
    assert finalized.status_code == 200
    assert finalized.json()["status"] == "FINALIZED"
    assert finalized.json()["finalized_at"]

    assert client.delete(f"/api/v1/projects/{project_id}", headers=lead).status_code == 409
    assert upload(client, lead, project_id, "nessus", "scan.nessus", sample_bytes("nessus/scan.nessus")).status_code == 409
    findings = client.get(f"/api/v1/projects/{project_id}/findings", headers=lead).json()["findings"]
    blocked = client.post(
        f"/api/v1/projects/{project_id}/verifications",
        headers=lead,
        json={"finding_ref_id": findings[0]["finding_ref_id"], "status": "CONFIRMED", "evidence_note": "Không được phép sau khi chốt."},
    )
    assert blocked.status_code == 409
    assert client.get(f"/api/v1/projects/{project_id}/graph", headers=lead).status_code == 200

    owner = OwnerSessionLocal()
    try:
        assert owner.execute(text("SELECT count(*) FROM findings WHERE project_id = :pid"), {"pid": project_id}).scalar() > 0
        with pytest.raises(DBAPIError):
            owner.execute(text("DELETE FROM findings WHERE project_id = :pid"), {"pid": project_id})
            owner.flush()
        owner.rollback()
        with pytest.raises(DBAPIError):
            owner.execute(text("DELETE FROM projects WHERE id = :pid"), {"pid": project_id})
            owner.flush()
        owner.rollback()
    finally:
        owner.close()
