from __future__ import annotations

import json
from types import SimpleNamespace

import pytest
from sqlalchemy import text
from sqlalchemy.exc import DBAPIError

from tests.conftest import auth
from tests.helpers import (
    TENANT_A,
    TENANT_B,
    fingerprint_for,
    seed_asset,
    seed_finding,
    seed_flow,
    seed_project,
)

API = "/api/v1"
SAMPLE_DFD = '<mxfile host="app.diagrams.net"><diagram id="d1" name="DFD"><mxGraphModel><root><mxCell id="0"/></root></mxGraphModel></diagram></mxfile>'
ACCEPTANCE_BODY = {
    "review_date": "2027-03-01",
    "external_approver_name": "Nguyen Van A — CISO",
    "approval_reference": "BB-2026-001",
    "justification": "Accepted for Q1 with compensating WAF + monitoring controls",
}


@pytest.fixture
def world(admin_engine):
    proj_a = seed_project(admin_engine, TENANT_A, "Payments A")
    proj_a2 = seed_project(admin_engine, TENANT_A, "Payments A2")
    proj_a3 = seed_project(admin_engine, TENANT_A, "Payments A3 Unassigned")
    proj_b = seed_project(admin_engine, TENANT_B, "Payments B")
    asset_a = seed_asset(admin_engine, TENANT_A, proj_a, "svc-payment-gw")
    ext_a = seed_asset(admin_engine, TENANT_A, proj_a, "ext-user", owner_team="External", zone="INTERNET")
    flow_a = seed_flow(
        admin_engine,
        TENANT_A,
        proj_a,
        "ext-user->svc-payment-gw:https",
        source="ext-user",
        target="svc-payment-gw",
        op_type="MONEY_MUTATION",
    )
    asset_b = seed_asset(admin_engine, TENANT_B, proj_b, "svc-payment-gw")
    finding_b = seed_finding(admin_engine, TENANT_B, proj_b, title="Tenant B finding")
    return SimpleNamespace(
        proj_a=proj_a,
        proj_a2=proj_a2,
        proj_a3=proj_a3,
        proj_b=proj_b,
        asset_a=asset_a,
        ext_a=ext_a,
        flow_a=flow_a,
        asset_b=asset_b,
        finding_b=finding_b,
    )


@pytest.fixture
def tokens(make_token, world):
    assigned = [str(world.proj_a), str(world.proj_a2)]
    return {
        "PLATFORM_ADMIN": make_token("PLATFORM_ADMIN", TENANT_A, []),
        "VA_LEAD": make_token("VA_LEAD", TENANT_A, []),
        "VA_ENGINEER": make_token("VA_ENGINEER", TENANT_A, assigned),
        "DEV_INFRA": make_token("DEV_INFRA", TENANT_A, assigned),
    }


def _create_finding(client, token, project_id, *, asset_keys=None, notes="SECRET-NOTES-123", evidence="RAW-EVIDENCE-XYZ", title="Test finding"):
    body = {
        "fingerprint": fingerprint_for(project_id, title),
        "jira_tag": "TM-Design",
        "owner_type": "APP",
        "owner_team": "Team-Payment",
        "severity": "High",
        "title": title,
        "rule_id": "R1",
        "evidence_summary": "op_type=MONEY_MUTATION, idempotency_implemented=VERIFIED_FALSE",
        "recommendation": "Use idempotency keys",
        "affected_asset_keys": asset_keys or [],
        "sac_exploit_notes": notes,
        "va_raw_evidence": evidence,
    }
    response = client.post(f"{API}/projects/{project_id}/findings", json=body, headers=auth(token))
    assert response.status_code == 201, response.text
    return response.json()


# --------------------------------------------------------------------------- Platform Admin
def test_platform_admin_is_blocked_from_every_project_data_endpoint(client, tokens, world):
    headers = auth(tokens["PLATFORM_ADMIN"])
    for method, path in [
        ("GET", f"{API}/projects"),
        ("GET", f"{API}/projects/{world.proj_a}"),
        ("GET", f"{API}/projects/{world.proj_a}/assets"),
        ("GET", f"{API}/projects/{world.proj_a}/flows"),
        ("GET", f"{API}/projects/{world.proj_a}/diagrams"),
        ("GET", f"{API}/projects/{world.proj_a}/findings"),
        ("GET", f"{API}/projects/{world.proj_a}/snapshots"),
        ("GET", f"{API}/projects/{world.proj_a}/members"),
        ("GET", f"{API}/projects/{world.proj_a}/kpi"),
        ("GET", f"{API}/projects/{world.proj_a}/reports/word/preview"),
        ("POST", f"{API}/projects/{world.proj_a}/reports/word"),
        ("POST", f"{API}/projects/{world.proj_a}/reports/tmbom"),
        ("POST", f"{API}/projects/{world.proj_a}/reports/excel"),
        ("POST", f"{API}/projects/{world.proj_a}/ai/preview"),
        ("GET", f"{API}/projects/{world.proj_a}/ai/proposals"),
        ("GET", f"{API}/audit/events"),
        ("POST", f"{API}/projects"),
        ("POST", f"{API}/projects/{world.proj_a}/assets"),
    ]:
        response = client.request(method, path, headers=headers, json={} if method == "POST" else None)
        assert response.status_code == 403, f"{method} {path} -> {response.status_code} {response.text}"


def test_platform_admin_can_access_admin_endpoints_only(client, tokens):
    headers = auth(tokens["PLATFORM_ADMIN"])
    health = client.get(f"{API}/admin/health", headers=headers)
    assert health.status_code == 200
    components = health.json()["components"]
    assert components["rls"]["status"] == "enforced"
    assert components["kms"]["provider"] == "local-dev-kms"
    assert components["audit"]["sink"] == "append-only-file"
    assert components["diagram"]["offline"] is True
    assert components["diagram"]["cloud_integrations"] == []
    assert components["ai"]["status"] == "disabled_by_policy"

    config = client.get(f"{API}/admin/config", headers=headers)
    assert config.status_code == 200
    body = config.json()
    assert body["rls"] == {"enabled": True, "forced": True, "app_db_role": "sac_app_user"}
    assert body["diagram"]["embed_params"] == "embed=1&proto=json&spin=1&noSaveBtn=1&libraries=1&offline=1&format=0"
    assert body["ai"]["provider"] == "disabled"
    assert "kek" not in json.dumps(body).lower()


def test_non_admin_roles_cannot_access_admin_endpoints(client, tokens):
    for role in ("VA_LEAD", "VA_ENGINEER", "DEV_INFRA"):
        for path in (f"{API}/admin/health", f"{API}/admin/config"):
            response = client.get(path, headers=auth(tokens[role]))
            assert response.status_code == 403, f"{role} {path} -> {response.status_code}"


# --------------------------------------------------------------------------- Risk Acceptance / SoD
@pytest.mark.parametrize("role", ["VA_ENGINEER", "DEV_INFRA", "PLATFORM_ADMIN"])
def test_only_va_lead_can_approve_risk_acceptance(client, tokens, world, role):
    finding = _create_finding(client, tokens["VA_LEAD"], world.proj_a, asset_keys=["svc-payment-gw"])
    response = client.post(
        f"{API}/projects/{world.proj_a}/findings/{finding['finding_id']}/risk-acceptance",
        json=ACCEPTANCE_BODY,
        headers=auth(tokens[role]),
    )
    assert response.status_code == 403, f"{role} -> {response.status_code} {response.text}"
    detail = client.get(f"{API}/projects/{world.proj_a}/findings/{finding['finding_id']}", headers=auth(tokens["VA_LEAD"])).json()
    assert detail["disposition"] == "MITIGATE"
    assert detail["risk_acceptance_review_date"] is None
    assert detail["external_approver_name"] is None
    assert detail["approval_reference"] is None
    snapshots = client.get(f"{API}/projects/{world.proj_a}/snapshots", headers=auth(tokens["VA_LEAD"])).json()
    assert snapshots == []


@pytest.mark.parametrize(
    "payload",
    [
        {"external_approver_name": "CISO", "approval_reference": "BB-1", "justification": "Accepted with compensating controls"},
        {"review_date": "2027-03-01", "approval_reference": "BB-1", "justification": "Accepted with compensating controls"},
        {"review_date": "2027-03-01", "external_approver_name": "CISO", "justification": "Accepted with compensating controls"},
        {"review_date": "2027-03-01", "external_approver_name": "   ", "approval_reference": "BB-1", "justification": "Accepted with compensating controls"},
        {"review_date": "2027-03-01", "external_approver_name": "CISO", "approval_reference": "   ", "justification": "Accepted with compensating controls"},
        {"review_date": "2027-03-01", "external_approver_name": "CISO", "approval_reference": "BB-1", "justification": "short"},
        {"review_date": "2027-03-01", "external_approver_name": "CISO", "approval_reference": "BB-1"},
    ],
)
def test_va_lead_risk_acceptance_requires_three_grc_fields(client, tokens, world, payload):
    finding = _create_finding(client, tokens["VA_LEAD"], world.proj_a)
    response = client.post(
        f"{API}/projects/{world.proj_a}/findings/{finding['finding_id']}/risk-acceptance",
        json=payload,
        headers=auth(tokens["VA_LEAD"]),
    )
    assert response.status_code == 422, response.text
    detail = client.get(f"{API}/projects/{world.proj_a}/findings/{finding['finding_id']}", headers=auth(tokens["VA_LEAD"])).json()
    assert detail["disposition"] == "MITIGATE"
    assert detail["external_approver_name"] is None
    assert detail["approval_reference"] is None
    assert client.get(f"{API}/projects/{world.proj_a}/snapshots", headers=auth(tokens["VA_LEAD"])).json() == []


def test_va_lead_risk_acceptance_creates_immutable_snapshot(client, tokens, world, admin_engine):
    lead = auth(tokens["VA_LEAD"])
    diagram = client.post(f"{API}/projects/{world.proj_a}/diagrams", json={"dfd_xml": SAMPLE_DFD}, headers=lead)
    assert diagram.status_code == 201
    finding = _create_finding(client, tokens["VA_LEAD"], world.proj_a, asset_keys=["svc-payment-gw", "ext-user"])

    approval = client.post(
        f"{API}/projects/{world.proj_a}/findings/{finding['finding_id']}/risk-acceptance",
        json=ACCEPTANCE_BODY,
        headers=lead,
    )
    assert approval.status_code == 201, approval.text
    snapshot = approval.json()
    assert snapshot["approved_by"] == "user-va_lead"
    assert snapshot["recorded_by"] == "user-va_lead"
    assert snapshot["external_approver_name"] == "Nguyen Van A — CISO"
    assert snapshot["approval_reference"] == "BB-2026-001"
    assert snapshot["review_date"] == "2027-03-01"
    assert snapshot["finding_id"] == finding["finding_id"]
    assert len(snapshot["frozen_payload_hash"]) == 64

    updated = client.get(f"{API}/projects/{world.proj_a}/findings/{finding['finding_id']}", headers=lead).json()
    assert updated["disposition"] == "ACCEPT"
    assert updated["risk_acceptance_review_date"] == "2027-03-01"
    assert updated["external_approver_name"] == "Nguyen Van A — CISO"
    assert updated["approval_reference"] == "BB-2026-001"

    listed = client.get(f"{API}/projects/{world.proj_a}/snapshots", headers=lead).json()
    assert len(listed) == 1
    detail = client.get(f"{API}/projects/{world.proj_a}/snapshots/{snapshot['snapshot_id']}", headers=lead).json()
    assert detail["hash_verified"] is True
    assert detail["recorded_by"] == "user-va_lead"
    assert detail["external_approver_name"] == "Nguyen Van A — CISO"
    assert detail["approval_reference"] == "BB-2026-001"
    bundle = detail["bundle"]
    assert bundle["schema"] == "sac-tm.snapshot.v1"
    assert bundle["project"]["project_id"] == str(world.proj_a)
    assert bundle["external_approver_name"] == "Nguyen Van A — CISO"
    assert bundle["approval_reference"] == "BB-2026-001"
    assert bundle["recorded_by"] == "user-va_lead"
    assert {a["asset_key"] for a in bundle["assets"]} == {"svc-payment-gw", "ext-user"}
    assert [f["flow_key"] for f in bundle["flows"]] == ["ext-user->svc-payment-gw:https"]
    assert bundle["dfd"]["dfd_xml"] == SAMPLE_DFD
    frozen_finding = next(f for f in bundle["findings"] if f["finding_id"] == finding["finding_id"])
    assert frozen_finding["disposition"] == "ACCEPT"
    assert frozen_finding["external_approver_name"] == "Nguyen Van A — CISO"
    assert frozen_finding["approval_reference"] == "BB-2026-001"
    assert frozen_finding["risk_acceptance_review_date"] == "2027-03-01"
    assert frozen_finding["affected_asset_keys"] == ["ext-user", "svc-payment-gw"]
    assert "sac_exploit_notes" not in frozen_finding
    assert "va_raw_evidence" not in frozen_finding

    # Second approval creates a second immutable snapshot (append-only audit trail).
    second = client.post(
        f"{API}/projects/{world.proj_a}/findings/{finding['finding_id']}/risk-acceptance",
        json={**ACCEPTANCE_BODY, "review_date": "2027-06-01", "approval_reference": "BB-2026-002"},
        headers=lead,
    )
    assert second.status_code == 201
    assert len(client.get(f"{API}/projects/{world.proj_a}/snapshots", headers=lead).json()) == 2

    # Snapshot rows are immutable even for the database superuser.
    with pytest.raises(DBAPIError):
        with admin_engine.begin() as conn:
            conn.execute(text("UPDATE assessment_snapshots SET approved_by = 'tampered' WHERE snapshot_id = :s"), {"s": snapshot["snapshot_id"]})
    with pytest.raises(DBAPIError):
        with admin_engine.begin() as conn:
            conn.execute(text("DELETE FROM assessment_snapshots WHERE snapshot_id = :s"), {"s": snapshot["snapshot_id"]})

    # After acceptance, nobody can change disposition via PATCH; VA_ENGINEER/DEV_INFRA cannot touch the finding.
    for role in ("VA_LEAD", "VA_ENGINEER"):
        patch = client.patch(
            f"{API}/projects/{world.proj_a}/findings/{finding['finding_id']}/disposition",
            json={"disposition": "MITIGATE"},
            headers=auth(tokens[role]),
        )
        assert patch.status_code == 403, f"{role} -> {patch.status_code} {patch.text}"
    for role in ("VA_ENGINEER", "DEV_INFRA"):
        status_patch = client.patch(
            f"{API}/projects/{world.proj_a}/findings/{finding['finding_id']}/status",
            json={"status": "READY_FOR_RETEST"},
            headers=auth(tokens[role]),
        )
        assert status_patch.status_code == 403, f"{role} -> {status_patch.status_code} {status_patch.text}"
        notes_patch = client.patch(
            f"{API}/projects/{world.proj_a}/findings/{finding['finding_id']}/sac-notes",
            json={"sac_exploit_notes": "tamper"},
            headers=auth(tokens[role]),
        )
        assert notes_patch.status_code == 403, f"{role} -> {notes_patch.status_code} {notes_patch.text}"


def test_va_lead_cannot_approve_on_cross_tenant_project(client, tokens, world):
    response = client.post(
        f"{API}/projects/{world.proj_b}/findings/{world.finding_b}/risk-acceptance",
        json=ACCEPTANCE_BODY,
        headers=auth(tokens["VA_LEAD"]),
    )
    assert response.status_code == 404, response.text


def test_va_engineer_maker_checker_forbidden_endpoints(client, tokens, world):
    engineer = auth(tokens["VA_ENGINEER"])
    finding = _create_finding(client, tokens["VA_LEAD"], world.proj_a)

    # Maker-Checker: risk acceptance, project policy, members, audit, Word export are VA_LEAD only.
    assert client.post(
        f"{API}/projects/{world.proj_a}/findings/{finding['finding_id']}/risk-acceptance",
        json=ACCEPTANCE_BODY,
        headers=engineer,
    ).status_code == 403
    assert client.patch(f"{API}/projects/{world.proj_a}", json={"ai_policy": "CLOUD_ZDR"}, headers=engineer).status_code == 403
    assert client.patch(f"{API}/projects/{world.proj_a}", json={"glossary_terms": ["X"]}, headers=engineer).status_code == 403
    assert client.post(
        f"{API}/projects/{world.proj_a}/members",
        json={"user_subject": "user-dev_infra", "role": "DEV_INFRA"},
        headers=engineer,
    ).status_code == 403
    assert client.delete(f"{API}/projects/{world.proj_a}/members/seed-member", headers=engineer).status_code == 403
    assert client.get(f"{API}/audit/events", headers=engineer).status_code == 403

    # VA_ENGINEER keeps full technical rights on assigned projects (including Word/TM-BOM exports).
    assert client.post(f"{API}/projects/{world.proj_a}/reports/word", headers=engineer).status_code == 200
    assert client.get(f"{API}/projects/{world.proj_a}/reports/word/preview", headers=engineer).status_code == 200
    assert client.post(f"{API}/projects/{world.proj_a}/reports/tmbom", headers=engineer).status_code == 200
    assert client.get(f"{API}/projects/{world.proj_a}/kpi", headers=engineer).status_code == 200
    assert client.patch(
        f"{API}/projects/{world.proj_a}/findings/{finding['finding_id']}/disposition",
        json={"disposition": "ACCEPT"},
        headers=engineer,
    ).status_code == 422
    ok = client.patch(
        f"{API}/projects/{world.proj_a}/findings/{finding['finding_id']}/disposition",
        json={"disposition": "ELIMINATE"},
        headers=engineer,
    )
    assert ok.status_code == 200
    assert ok.json()["disposition"] == "ELIMINATE"
    closed = client.patch(
        f"{API}/projects/{world.proj_a}/findings/{finding['finding_id']}/status",
        json={"status": "CLOSED"},
        headers=engineer,
    )
    assert closed.status_code == 200
    assert closed.json()["status"] == "CLOSED"


def test_va_engineer_read_scope_and_notes_access(client, tokens, world):
    headers = auth(tokens["VA_ENGINEER"])
    projects = client.get(f"{API}/projects", headers=headers)
    assert projects.status_code == 200
    assert {p["project_id"] for p in projects.json()} == {str(world.proj_a), str(world.proj_a2)}
    assert client.get(f"{API}/projects/{world.proj_a3}", headers=headers).status_code == 403
    assert client.get(f"{API}/projects/{world.proj_b}", headers=headers).status_code == 403
    assert client.get(f"{API}/projects/{world.proj_a}/findings", headers=headers).status_code == 200
    assert client.get(f"{API}/projects/{world.proj_a}/snapshots", headers=headers).status_code == 200
    assert client.get(f"{API}/projects/{world.proj_a}/diagrams", headers=headers).status_code == 200

    finding = _create_finding(client, tokens["VA_LEAD"], world.proj_a, notes="SECRET-NOTES-123", evidence="RAW-EVIDENCE-XYZ")
    detail = client.get(f"{API}/projects/{world.proj_a}/findings/{finding['finding_id']}", headers=headers)
    assert detail.status_code == 200
    assert detail.json()["sac_exploit_notes"] == "SECRET-NOTES-123"
    assert detail.json()["va_raw_evidence"] == "RAW-EVIDENCE-XYZ"


def test_va_engineer_creates_project_with_self_membership(client, tokens, world):
    engineer = auth(tokens["VA_ENGINEER"])
    created = client.post(
        f"{API}/projects",
        json={"name": "Engineer Project"},
        headers=engineer,
    )
    assert created.status_code == 201, created.text
    pid = created.json()["project_id"]
    assert client.get(f"{API}/projects/{pid}", headers=engineer).status_code == 200
    members = client.get(f"{API}/projects/{pid}/members", headers=engineer).json()
    assert [(m["user_subject"], m["role"]) for m in members] == [("user-va_engineer", "VA_ENGINEER")]
    assert client.post(
        f"{API}/projects/{pid}/assets",
        json={"asset_key": "svc-new", "owner_team": "Team-New", "zone": "APP"},
        headers=engineer,
    ).status_code == 201
    # Policy/members remain VA_LEAD-only even on a project the engineer created.
    assert client.patch(f"{API}/projects/{pid}", json={"ai_policy": "CLOUD_ZDR"}, headers=engineer).status_code == 403
    assert client.post(
        f"{API}/projects/{pid}/members",
        json={"user_subject": "user-dev_infra", "role": "DEV_INFRA"},
        headers=engineer,
    ).status_code == 403
    # VA_LEAD sees every tenant project, including the engineer's.
    assert client.get(f"{API}/projects/{pid}", headers=auth(tokens["VA_LEAD"])).status_code == 200


# --------------------------------------------------------------------------- DEV_INFRA
def test_dev_infra_cannot_close_finding_but_can_move_to_ready_for_retest(client, tokens, world):
    finding = _create_finding(client, tokens["VA_LEAD"], world.proj_a)
    url = f"{API}/projects/{world.proj_a}/findings/{finding['finding_id']}/status"
    headers = auth(tokens["DEV_INFRA"])
    for forbidden in ("CLOSED", "SUPPRESSED_BY_VEX", "PENDING_DECOMMISSION", "OBSOLETE"):
        response = client.patch(url, json={"status": forbidden}, headers=headers)
        assert response.status_code == 403, f"DEV_INFRA -> {forbidden} was {response.status_code}"
    for allowed in ("IN_PROGRESS", "READY_FOR_RETEST", "OPEN"):
        response = client.patch(url, json={"status": allowed}, headers=headers)
        assert response.status_code == 200, response.text
        assert response.json()["status"] == allowed
    # VA_ENGINEER can close.
    closed = client.patch(url, json={"status": "CLOSED"}, headers=auth(tokens["VA_ENGINEER"]))
    assert closed.status_code == 200
    assert closed.json()["status"] == "CLOSED"


def test_dev_infra_never_receives_sac_exploit_notes_or_raw_evidence(client, tokens, world):
    finding = _create_finding(
        client,
        tokens["VA_LEAD"],
        world.proj_a,
        notes="SECRET-NOTES-123",
        evidence="RAW-EVIDENCE-XYZ",
    )
    fid = finding["finding_id"]
    list_url = f"{API}/projects/{world.proj_a}/findings"
    detail_url = f"{API}/projects/{world.proj_a}/findings/{fid}"

    headers = auth(tokens["DEV_INFRA"])
    for response in (client.get(list_url, headers=headers), client.get(detail_url, headers=headers)):
        assert response.status_code == 200
        text_body = response.text
        assert "SECRET-NOTES-123" not in text_body
        assert "RAW-EVIDENCE-XYZ" not in text_body
        items = response.json() if isinstance(response.json(), list) else [response.json()]
        for item in items:
            assert "sac_exploit_notes" not in item
            assert "va_raw_evidence" not in item

    for role in ("VA_LEAD", "VA_ENGINEER"):
        headers = auth(tokens[role])
        detail = client.get(detail_url, headers=headers)
        assert detail.status_code == 200
        body = detail.json()
        assert body["sac_exploit_notes"] == "SECRET-NOTES-123"
        assert body["va_raw_evidence"] == "RAW-EVIDENCE-XYZ"
        listed = client.get(list_url, headers=headers).json()
        assert listed[0]["sac_exploit_notes"] == "SECRET-NOTES-123"


def test_dev_infra_can_answer_flow_verification_only(client, tokens, world):
    headers = auth(tokens["DEV_INFRA"])
    url = f"{API}/projects/{world.proj_a}/flows/{world.flow_a}/verification"
    ok = client.patch(url, json={"idempotency_implemented": "VERIFIED_TRUE"}, headers=headers)
    assert ok.status_code == 200, ok.text
    assert ok.json()["idempotency_implemented"] == "VERIFIED_TRUE"

    # DEV cannot change business context of the flow.
    assert client.patch(
        f"{API}/projects/{world.proj_a}/flows/{world.flow_a}",
        json={"auth_mode": "NONE"},
        headers=headers,
    ).status_code == 403
    assert client.post(
        f"{API}/projects/{world.proj_a}/flows",
        json={"flow_key": "ext-user->svc-payment-gw:http", "auth_mode": "NONE", "op_type": "READ_ONLY"},
        headers=headers,
    ).status_code == 403
    assert client.post(
        f"{API}/projects/{world.proj_a}/assets",
        json={"asset_key": "dev-asset", "owner_team": "Dev", "zone": "APP"},
        headers=headers,
    ).status_code == 403
    assert client.post(f"{API}/projects/{world.proj_a}/diagrams", json={"dfd_xml": SAMPLE_DFD}, headers=headers).status_code == 403
    finding = _create_finding(client, tokens["VA_LEAD"], world.proj_a)
    assert client.patch(
        f"{API}/projects/{world.proj_a}/findings/{finding['finding_id']}/disposition",
        json={"disposition": "TRANSFER"},
        headers=headers,
    ).status_code == 403


def test_dev_infra_cannot_read_unassigned_project(client, make_token, world):
    narrow_dev = make_token("DEV_INFRA", TENANT_A, [str(world.proj_a2)])
    assert client.get(f"{API}/projects/{world.proj_a}", headers=auth(narrow_dev)).status_code == 403
    assert client.get(f"{API}/projects/{world.proj_a}/findings", headers=auth(narrow_dev)).status_code == 403
    projects = client.get(f"{API}/projects", headers=auth(narrow_dev)).json()
    assert [p["project_id"] for p in projects] == [str(world.proj_a2)]


def test_dev_infra_ai_and_word_forbidden_but_kpi_tmbom_allowed(client, tokens, world):
    headers = auth(tokens["DEV_INFRA"])
    assert client.post(f"{API}/projects/{world.proj_a}/ai/preview", headers=headers).status_code == 403
    assert client.get(f"{API}/projects/{world.proj_a}/ai/proposals", headers=headers).status_code == 403
    assert client.post(f"{API}/projects/{world.proj_a}/reports/word", headers=headers).status_code == 403
    assert client.get(f"{API}/projects/{world.proj_a}/reports/word/preview", headers=headers).status_code == 403
    assert client.get(f"{API}/projects/{world.proj_a}/kpi", headers=headers).status_code == 200
    assert client.post(f"{API}/projects/{world.proj_a}/reports/tmbom", headers=headers).status_code == 200
    assert client.post(f"{API}/projects/{world.proj_a}/reports/excel", headers=headers).status_code == 200
    assert client.get(f"{API}/projects/{world.proj_a}/snapshots", headers=headers).status_code == 200


# --------------------------------------------------------------------------- Cross-tenant / RLS through API
@pytest.mark.parametrize("role", ["VA_LEAD", "VA_ENGINEER"])
def test_cross_tenant_api_isolation_even_with_misconfigured_token(client, make_token, world, admin_engine, role):
    # Deliberately misconfigured token: tenant-a user whose project_ids include tenant-b's project.
    token = make_token(role, TENANT_A, [str(world.proj_a), str(world.proj_b)])
    headers = auth(token)
    projects = client.get(f"{API}/projects", headers=headers)
    assert projects.status_code == 200
    expected = {str(world.proj_a), str(world.proj_a2), str(world.proj_a3)} if role == "VA_LEAD" else {str(world.proj_a)}
    assert {p["project_id"] for p in projects.json()} == expected
    assert str(world.proj_b) not in {p["project_id"] for p in projects.json()}
    assert client.get(f"{API}/projects/{world.proj_b}", headers=headers).status_code == 404
    assert client.get(f"{API}/projects/{world.proj_b}/findings", headers=headers).status_code == 404
    assert client.get(f"{API}/projects/{world.proj_b}/assets", headers=headers).status_code == 404
    # Write into another tenant's project: the project is invisible to RLS -> 404, nothing is created.
    write = client.post(
        f"{API}/projects/{world.proj_b}/assets",
        json={"asset_key": "cross-tenant-asset", "owner_team": "Attacker", "zone": "APP"},
        headers=headers,
    )
    assert write.status_code == 404, write.text
    with admin_engine.connect() as conn:
        assert conn.execute(text("SELECT count(*) FROM assets WHERE asset_key = 'cross-tenant-asset'")).scalar() == 0


def test_audit_log_endpoint_scope(client, tokens, world, make_token):
    _create_finding(client, tokens["VA_LEAD"], world.proj_a)
    _create_finding(client, make_token("VA_LEAD", TENANT_B, []), world.proj_b)

    lead_events = client.get(f"{API}/audit/events", headers=auth(tokens["VA_LEAD"]))
    assert lead_events.status_code == 200
    events = lead_events.json()["events"]
    assert events
    assert all(e["event"]["tenant_id"] == TENANT_A for e in events)
    assert any(e["event"]["project_id"] == str(world.proj_a) for e in events)
    assert not any(e["event"]["project_id"] == str(world.proj_b) for e in events)

    # Filtering by another tenant's project returns zero events (tenant filter still applies).
    cross = client.get(f"{API}/audit/events?project_id={world.proj_b}", headers=auth(tokens["VA_LEAD"]))
    assert cross.status_code == 200
    assert cross.json()["count"] == 0

    for role in ("VA_ENGINEER", "DEV_INFRA", "PLATFORM_ADMIN"):
        assert client.get(f"{API}/audit/events", headers=auth(tokens[role])).status_code == 403


# --------------------------------------------------------------------------- AuthN / token validation
def test_unauthenticated_and_invalid_tokens_are_rejected(client, make_token, rsa_keys, other_rsa_keys, world):
    assert client.get(f"{API}/projects").status_code == 401
    assert client.get(f"{API}/projects", headers={"Authorization": "Bearer not-a-jwt"}).status_code == 401
    assert client.get(f"{API}/projects", headers={"Authorization": "Basic abc"}).status_code == 401

    bad_tokens = {
        "wrong_key": make_token("VA_LEAD", TENANT_A, [str(world.proj_a)], private_pem=other_rsa_keys["private_pem"]),
        "wrong_audience": make_token("VA_LEAD", TENANT_A, [str(world.proj_a)], audience="other-service"),
        "wrong_issuer": make_token("VA_LEAD", TENANT_A, [str(world.proj_a)], issuer="https://evil.example/realms/sac-tm"),
        "expired": make_token("VA_LEAD", TENANT_A, [str(world.proj_a)], exp_delta=-3600),
        "unknown_kid": make_token("VA_LEAD", TENANT_A, [str(world.proj_a)], kid="unknown-kid"),
        "no_roles": make_token(None, TENANT_A, [str(world.proj_a)], roles=[]),
        "ambiguous_sod_roles": make_token(None, TENANT_A, [str(world.proj_a)], roles=["VA_LEAD", "VA_ENGINEER"]),
        "legacy_role": make_token("SAC_LEAD", TENANT_A, [str(world.proj_a)]),
        "missing_tenant": make_token("VA_LEAD", TENANT_A, [str(world.proj_a)], extra={"tenant_id": None}),
    }
    for label, token in bad_tokens.items():
        response = client.get(f"{API}/projects", headers=auth(token))
        assert response.status_code == 401, f"{label} -> {response.status_code} {response.text}"

    # alg=none forgery attempt
    import jwt as pyjwt

    forged = pyjwt.encode({"sub": "x", "iss": "https://sso.test.local/realms/sac-tm", "aud": "sac-tm-backend", "exp": 9999999999, "tenant_id": TENANT_A, "realm_access": {"roles": ["VA_LEAD"]}}, key="", algorithm="none")
    assert client.get(f"{API}/projects", headers=auth(forged)).status_code == 401


def test_me_and_login_session_audit(client, tokens, container):
    expected = {
        "PLATFORM_ADMIN": {"platform_admin": True, "read_project_data": False, "write_project_data": False, "view_exploit_notes": False, "approve_risk_acceptance": False, "close_finding": False, "read_audit_log": False},
        "VA_LEAD": {"platform_admin": False, "read_project_data": True, "write_project_data": True, "view_exploit_notes": True, "approve_risk_acceptance": True, "close_finding": True, "read_audit_log": True},
        "VA_ENGINEER": {"platform_admin": False, "read_project_data": True, "write_project_data": True, "view_exploit_notes": True, "approve_risk_acceptance": False, "close_finding": True, "read_audit_log": False},
        "DEV_INFRA": {"platform_admin": False, "read_project_data": True, "write_project_data": False, "view_exploit_notes": False, "approve_risk_acceptance": False, "close_finding": False, "read_audit_log": False},
    }
    for role, permissions in expected.items():
        me = client.get(f"{API}/auth/me", headers=auth(tokens[role]))
        assert me.status_code == 200
        body = me.json()
        assert body["role"] == role
        assert body["tenant_id"] == TENANT_A
        assert body["permissions"] == permissions, f"{role}: {body['permissions']}"

    session = client.post(f"{API}/auth/session", headers=auth(tokens["VA_LEAD"]))
    assert session.status_code == 200
    assert session.json() == {"recorded": True}
    events = container.audit_sink.read_events(limit=50)
    login_events = [e for e in events if e["event"]["event_type"] == "auth.login"]
    assert len(login_events) == 1
    assert login_events[0]["event"]["actor_role"] == "VA_LEAD"
    assert login_events[0]["event"]["tenant_id"] == TENANT_A


def test_rbac_denied_attempts_are_audited(client, tokens, world, container):
    finding = _create_finding(client, tokens["VA_LEAD"], world.proj_a)
    response = client.post(
        f"{API}/projects/{world.proj_a}/findings/{finding['finding_id']}/risk-acceptance",
        json=ACCEPTANCE_BODY,
        headers=auth(tokens["VA_ENGINEER"]),
    )
    assert response.status_code == 403
    events = container.audit_sink.read_events(limit=50)
    denied = [e for e in events if e["event"]["event_type"] == "rbac.denied"]
    assert len(denied) == 1
    event = denied[0]["event"]
    assert event["actor_role"] == "VA_ENGINEER"
    assert event["outcome"] == "DENIED"
    assert event["metadata"]["path"].endswith("/risk-acceptance")
    assert event["metadata"]["method"] == "POST"
    assert event["metadata"]["required_roles"] == ["VA_LEAD"]


def test_project_asset_flow_diagram_lifecycle(client, tokens, make_token):
    lead = auth(tokens["VA_LEAD"])
    created = client.post(f"{API}/projects", json={"name": "New Project", "ai_policy": "DISABLED", "glossary_terms": ["PAY-GW"]}, headers=lead)
    assert created.status_code == 201
    new_project = created.json()
    assert new_project["tenant_id"] == TENANT_A
    assert new_project["ai_policy"] == "DISABLED"
    assert new_project["glossary_terms"] == ["PAY-GW"]

    pid = new_project["project_id"]
    headers = lead
    assert client.get(f"{API}/projects/{pid}", headers=headers).status_code == 200
    assert client.patch(f"{API}/projects/{pid}", json={"name": "New Project Renamed"}, headers=headers).status_code == 200
    assert client.patch(
        f"{API}/projects/{pid}",
        json={"ai_policy": "CLOUD_ZDR", "glossary_terms": ["PAY-GW", "CARD-VAULT"]},
        headers=headers,
    ).status_code == 200
    policy = client.get(f"{API}/projects/{pid}", headers=headers).json()
    assert policy["ai_policy"] == "CLOUD_ZDR"
    assert policy["glossary_terms"] == ["PAY-GW", "CARD-VAULT"]
    assert client.post(f"{API}/projects/{pid}/assets", json={"asset_key": "svc-new", "owner_team": "Team-New", "zone": "APP", "exposure_flags": {"is_public_ingress": False}}, headers=headers).status_code == 201
    assert client.post(f"{API}/projects/{pid}/assets", json={"asset_key": "Bad_Key", "owner_team": "T", "zone": "APP"}, headers=headers).status_code == 422
    assert client.post(f"{API}/projects/{pid}/assets", json={"asset_key": "svc-new", "owner_team": "T", "zone": "APP"}, headers=headers).status_code == 422
    assert client.post(f"{API}/projects/{pid}/flows", json={"flow_key": "ext-user->svc-new:https", "auth_mode": "JWT", "op_type": "WRITE"}, headers=headers).status_code == 422  # missing source asset
    assert client.post(f"{API}/projects/{pid}/assets", json={"asset_key": "ext-user", "owner_team": "External", "zone": "INTERNET"}, headers=headers).status_code == 201
    flow = client.post(f"{API}/projects/{pid}/flows", json={"flow_key": "ext-user->svc-new:https", "auth_mode": "JWT", "op_type": "WRITE", "data_class": ["PII"]}, headers=headers)
    assert flow.status_code == 201, flow.text
    assert flow.json()["source_asset_key"] == "ext-user"
    assert flow.json()["target_asset_key"] == "svc-new"
    assert flow.json()["idempotency_implemented"] == "UNKNOWN"

    diagram = client.post(f"{API}/projects/{pid}/diagrams", json={"dfd_xml": SAMPLE_DFD}, headers=headers)
    assert diagram.status_code == 201
    assert diagram.json()["version"] == 1
    diagram2 = client.post(f"{API}/projects/{pid}/diagrams", json={"dfd_xml": SAMPLE_DFD.replace("d1", "d2")}, headers=headers)
    assert diagram2.json()["version"] == 2
    fetched = client.get(f"{API}/projects/{pid}/diagrams/{diagram2.json()['diagram_id']}", headers=headers)
    assert fetched.status_code == 200
    assert fetched.json()["dfd_xml"] == SAMPLE_DFD.replace("d1", "d2")

    # Duplicate fingerprint is rejected (deduplication).
    body = {
        "fingerprint": fingerprint_for(pid, "dup"),
        "jira_tag": "TM-Design",
        "owner_type": "APP",
        "owner_team": "Team-New",
        "severity": "High",
        "title": "Dup finding",
        "affected_asset_keys": ["svc-new"],
    }
    assert client.post(f"{API}/projects/{pid}/findings", json=body, headers=headers).status_code == 201
    assert client.post(f"{API}/projects/{pid}/findings", json=body, headers=headers).status_code == 422
    bad_asset = {**body, "fingerprint": fingerprint_for(pid, "bad-asset"), "affected_asset_keys": ["does-not-exist"]}
    assert client.post(f"{API}/projects/{pid}/findings", json=bad_asset, headers=headers).status_code == 422

    # VA_LEAD manages members; membership grants access to a DEV_INFRA user without token project_ids.
    dev_token = make_token("DEV_INFRA", TENANT_A, [])
    assert client.get(f"{API}/projects/{pid}", headers=auth(dev_token)).status_code == 403
    added = client.post(
        f"{API}/projects/{pid}/members",
        json={"user_subject": "user-dev_infra", "role": "DEV_INFRA"},
        headers=headers,
    )
    assert added.status_code == 201, added.text
    assert client.get(f"{API}/projects/{pid}", headers=auth(dev_token)).status_code == 200
    assert client.get(f"{API}/projects/{pid}/findings", headers=auth(dev_token)).status_code == 200
    removed = client.delete(f"{API}/projects/{pid}/members/user-dev_infra", headers=headers)
    assert removed.status_code == 204
    assert client.get(f"{API}/projects/{pid}", headers=auth(dev_token)).status_code == 403
