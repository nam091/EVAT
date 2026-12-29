from __future__ import annotations

from tests.conftest import auth
from tests.helpers import TENANT_A, TENANT_B, seed_project

API = "/api/v1"


def _emit(container, project_id, tenant_id: str, event_type: str = "finding.created") -> None:
    container.audit.log(
        event_type,
        project_id=project_id,
        tenant_id=tenant_id,
        actor_subject="seed-actor",
        actor_role="VA_LEAD",
    )


def test_va_lead_reads_all_audit_events_in_own_tenant(client, container, admin_engine, make_token) -> None:
    proj_a = seed_project(admin_engine, TENANT_A, "Audit A")
    proj_a2 = seed_project(admin_engine, TENANT_A, "Audit A2")
    proj_a3 = seed_project(admin_engine, TENANT_A, "Audit A3")
    proj_b = seed_project(admin_engine, TENANT_B, "Audit B")
    _emit(container, proj_a, TENANT_A)
    _emit(container, proj_a2, TENANT_A)
    _emit(container, proj_a3, TENANT_A)
    _emit(container, proj_b, TENANT_B)

    # VA_LEAD sees every project in its tenant even with an empty token project_ids list.
    token = make_token("VA_LEAD", TENANT_A, [])
    events = client.get(f"{API}/audit/events", headers=auth(token)).json()["events"]
    project_ids = {e["event"]["project_id"] for e in events}
    assert {str(proj_a), str(proj_a2), str(proj_a3)} <= project_ids
    assert str(proj_b) not in project_ids
    assert all(e["event"]["tenant_id"] == TENANT_A for e in events)

    filtered = client.get(f"{API}/audit/events?project_id={proj_a2}", headers=auth(token))
    assert filtered.status_code == 200
    assert filtered.json()["count"] >= 1
    assert all(e["event"]["project_id"] == str(proj_a2) for e in filtered.json()["events"])

    # Another tenant's project id never leaks events (tenant filter).
    other = client.get(f"{API}/audit/events?project_id={proj_b}", headers=auth(token))
    assert other.status_code == 200
    assert other.json()["count"] == 0


def test_va_lead_audit_never_crosses_tenant(client, container, admin_engine, make_token) -> None:
    proj_b = seed_project(admin_engine, TENANT_B, "Cross Tenant Audit B")
    _emit(container, proj_b, TENANT_B, event_type="finding.created")

    token = make_token("VA_LEAD", TENANT_A, [])
    events = client.get(f"{API}/audit/events", headers=auth(token)).json()["events"]
    assert all(e["event"]["tenant_id"] == TENANT_A for e in events)
    assert all(e["event"]["project_id"] != str(proj_b) for e in events)


def test_other_roles_cannot_read_audit_even_with_membership(client, container, admin_engine, make_token) -> None:
    proj_a = seed_project(admin_engine, TENANT_A, "Audit Membership Role")
    _emit(container, proj_a, TENANT_A)
    for role in ("VA_ENGINEER", "DEV_INFRA", "PLATFORM_ADMIN"):
        token = make_token(role, TENANT_A, [str(proj_a)])
        assert client.get(f"{API}/audit/events", headers=auth(token)).status_code == 403
