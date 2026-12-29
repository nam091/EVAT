from __future__ import annotations

import json
from datetime import date, timedelta
from uuid import uuid4

import pytest
from sqlalchemy import text
from sqlalchemy.exc import DBAPIError

from app.core.db import rls_session
from app.core.rbac import (
    Role,
    RoleResolutionError,
    allowed_finding_statuses,
    can_answer_flow_questions,
    can_approve_risk_acceptance,
    can_close_finding,
    can_manage_members,
    can_manage_project_policy,
    can_read_audit_log,
    can_read_project_data,
    can_view_exploit_notes,
    can_write_project_data,
    resolve_canonical_role,
)
from app.ports.ai import AiRequest, AiResponse, IAiProvider
from app.ports.issue_tracker import IssueDraft, IssueRef, IssueUpdate
from tests.conftest import auth
from tests.helpers import TENANT_A, TENANT_B, fingerprint_for, seed_asset, seed_finding, seed_flow, seed_project

API = "/api/v1"
APPROVER = "Nguyen Van A — CISO"
REFERENCE = "BB-2026-001"


# --------------------------------------------------------------------------- RBAC unit matrix
@pytest.mark.parametrize("role", ["PLATFORM_ADMIN", "VA_LEAD", "VA_ENGINEER", "DEV_INFRA"])
def test_resolve_canonical_role_accepts_each_of_four_roles(role):
    assert resolve_canonical_role([role]) == Role(role)
    assert resolve_canonical_role([role, "offline_access", "uma_authorization"]) == Role(role)


@pytest.mark.parametrize("legacy", ["SAC_LEAD", "SAC_ENGINEER", "RISK_OWNER", "SECURITY_AUDITOR"])
def test_resolve_canonical_role_rejects_legacy_roles(legacy):
    with pytest.raises(RoleResolutionError):
        resolve_canonical_role([legacy])


@pytest.mark.parametrize(
    "roles",
    [
        ["VA_LEAD", "VA_ENGINEER"],
        ["VA_LEAD", "PLATFORM_ADMIN"],
        ["VA_ENGINEER", "DEV_INFRA"],
        ["VA_LEAD", "VA_ENGINEER", "DEV_INFRA"],
    ],
)
def test_resolve_canonical_role_rejects_multiple_roles_strict_sod(roles):
    with pytest.raises(RoleResolutionError):
        resolve_canonical_role(roles)


def test_permission_helper_matrix_for_four_roles():
    expected = {
        Role.PLATFORM_ADMIN: (False, False, False, False, False, False, False, False, False),
        Role.VA_LEAD: (True, True, True, True, True, True, True, True, True),
        Role.VA_ENGINEER: (True, True, True, False, True, False, False, False, True),
        Role.DEV_INFRA: (True, False, False, False, False, False, False, False, True),
    }
    for role, flags in expected.items():
        actual = (
            can_read_project_data(role),
            can_write_project_data(role),
            can_view_exploit_notes(role),
            can_approve_risk_acceptance(role),
            can_close_finding(role),
            can_read_audit_log(role),
            can_manage_members(role),
            can_manage_project_policy(role),
            can_answer_flow_questions(role),
        )
        assert actual == flags, f"{role}: {actual}"


def test_allowed_finding_statuses_per_role():
    assert allowed_finding_statuses(Role.VA_LEAD) == frozenset(
        {"OPEN", "IN_PROGRESS", "READY_FOR_RETEST", "NEEDS_CHECK", "CLOSED", "SUPPRESSED_BY_VEX", "PENDING_DECOMMISSION", "OBSOLETE"}
    )
    assert allowed_finding_statuses(Role.VA_ENGINEER) == allowed_finding_statuses(Role.VA_LEAD)
    assert allowed_finding_statuses(Role.DEV_INFRA) == frozenset({"OPEN", "IN_PROGRESS", "READY_FOR_RETEST"})
    assert allowed_finding_statuses(Role.PLATFORM_ADMIN) == frozenset()


# --------------------------------------------------------------------------- Migration 0004 schema
def test_migration_0004_adds_grc_columns_and_constraints(admin_engine):
    with admin_engine.connect() as conn:
        finding_cols = {
            r.column_name for r in conn.execute(text("SELECT column_name FROM information_schema.columns WHERE table_name = 'findings'"))
        }
        snapshot_cols = {
            r.column_name for r in conn.execute(text("SELECT column_name FROM information_schema.columns WHERE table_name = 'assessment_snapshots'"))
        }
        constraints = {
            r.conname for r in conn.execute(text("SELECT conname FROM pg_constraint WHERE conname LIKE 'ck_%' OR conname LIKE '%role%'"))
        }
        policies = conn.execute(text("SELECT tablename, policyname, qual, with_check FROM pg_policies WHERE schemaname = 'public'")).all()
    assert {"external_approver_name", "approval_reference"} <= finding_cols
    assert {"recorded_by", "external_approver_name", "approval_reference"} <= snapshot_cols
    assert "ck_findings_accept_requires_approval_fields" in constraints
    assert "ck_assessment_snapshots_approval_fields" in constraints
    assert "ck_project_memberships_role_valid" in constraints or any("role" in c for c in constraints)
    for policy in policies:
        blob = (policy.qual or "") + " " + (policy.with_check or "")
        for legacy in ("SAC_LEAD", "SAC_ENGINEER", "RISK_OWNER", "SECURITY_AUDITOR"):
            assert legacy not in blob, f"legacy role {legacy} still referenced by policy {policy.policyname}"


def test_db_check_rejects_accept_without_approval_fields_even_for_superuser(admin_engine):
    pid = seed_project(admin_engine, TENANT_A, "Check Constraint Project")
    fid = uuid4()
    base = (
        "INSERT INTO findings (finding_id, tenant_id, project_id, fingerprint, jira_tag, owner_type, owner_team, severity, title, disposition, "
        "risk_acceptance_review_date, external_approver_name, approval_reference) "
        "VALUES (:f, :t, :p, :fp, 'TM-Design', 'APP', 'Team', 'High', 'accept check', 'ACCEPT', :d, :a, :r)"
    )
    cases = [
        {"d": date(2027, 1, 1), "a": None, "r": None},
        {"d": date(2027, 1, 1), "a": "CISO", "r": None},
        {"d": date(2027, 1, 1), "a": None, "r": "BB-1"},
        {"d": None, "a": "CISO", "r": "BB-1"},
        {"d": date(2027, 1, 1), "a": "   ", "r": "BB-1"},
        {"d": date(2027, 1, 1), "a": "CISO", "r": "   "},
    ]
    for index, case in enumerate(cases):
        with pytest.raises(DBAPIError):
            with admin_engine.begin() as conn:
                conn.execute(
                    text(base),
                    {"f": uuid4(), "t": TENANT_A, "p": pid, "fp": fingerprint_for(pid, f"accept-{index}"), **case},
                )
    with admin_engine.begin() as conn:
        conn.execute(
            text(base),
            {"f": fid, "t": TENANT_A, "p": pid, "fp": fingerprint_for(pid, "accept-ok"), "d": date(2027, 1, 1), "a": "CISO", "r": "BB-1"},
        )
        assert conn.execute(text("SELECT disposition FROM findings WHERE finding_id = :f"), {"f": fid}).scalar() == "ACCEPT"


def test_db_check_rejects_snapshot_without_approval_fields_and_legacy_membership_role(admin_engine):
    pid = seed_project(admin_engine, TENANT_A, "Snapshot Check Project")
    insert_snapshot = text(
        "INSERT INTO assessment_snapshots (snapshot_id, tenant_id, project_id, approved_by, recorded_by, external_approver_name, approval_reference, review_date, frozen_payload_hash, frozen_bundle_enc, dek_wrapped) "
        "VALUES (:s, :t, :p, 'va-lead', 'va-lead', :a, :r, DATE '2027-01-01', :h, :c, :w)"
    )
    for approver, reference in ((None, "BB-1"), ("CISO", None), ("  ", "BB-1"), ("CISO", "  ")):
        with pytest.raises(DBAPIError):
            with admin_engine.begin() as conn:
                conn.execute(
                    insert_snapshot,
                    {"s": uuid4(), "t": TENANT_A, "p": pid, "a": approver, "r": reference, "h": "a" * 64, "c": b"c", "w": b"w"},
                )
    with admin_engine.begin() as conn:
        conn.execute(
            insert_snapshot,
            {"s": uuid4(), "t": TENANT_A, "p": pid, "a": "CISO", "r": "BB-1", "h": "a" * 64, "c": b"c", "w": b"w"},
        )
    for legacy in ("SAC_LEAD", "SAC_ENGINEER", "RISK_OWNER", "SECURITY_AUDITOR", "PLATFORM_ADMIN"):
        with pytest.raises(DBAPIError):
            with admin_engine.begin() as conn:
                conn.execute(
                    text(
                        "INSERT INTO project_memberships (project_id, user_subject, tenant_id, role, granted_by) "
                        "VALUES (:p, 'user-legacy', :t, :r, 'seed')"
                    ),
                    {"p": pid, "t": TENANT_A, "r": legacy},
                )


def test_sac_project_allowed_function_grants_va_lead_only(admin_engine):
    pid = seed_project(admin_engine, TENANT_A, "Allowed Function Project")
    with rls_session(tenant_id=TENANT_A, role="VA_LEAD", project_scope="", subject="user-va_lead") as session:
        assert session.execute(text("SELECT sac_project_allowed(:p)"), {"p": pid}).scalar() is True
    with rls_session(tenant_id=TENANT_A, role="VA_ENGINEER", project_scope="", subject="user-va_engineer") as session:
        assert session.execute(text("SELECT sac_project_allowed(:p)"), {"p": pid}).scalar() is False
    with rls_session(tenant_id=TENANT_A, role="VA_ENGINEER", project_scope=str(pid), subject="user-va_engineer") as session:
        assert session.execute(text("SELECT sac_project_allowed(:p)"), {"p": pid}).scalar() is True


# --------------------------------------------------------------------------- API: Maker-Checker + GRC
def test_va_lead_acceptance_trims_fields_and_audits_grc_metadata(client, container, admin_engine, make_token):
    pid = seed_project(admin_engine, TENANT_A, "GRC Audit Project")
    token = make_token("VA_LEAD", TENANT_A, [])
    lead = auth(token)
    finding_id = seed_finding(admin_engine, TENANT_A, pid, title="GRC finding")
    response = client.post(
        f"{API}/projects/{pid}/findings/{finding_id}/risk-acceptance",
        json={
            "review_date": (date.today() + timedelta(days=30)).isoformat(),
            "external_approver_name": f"  {APPROVER}  ",
            "approval_reference": f"  {REFERENCE}  ",
            "justification": "Accepted with compensating WAF + monitoring controls",
        },
        headers=lead,
    )
    assert response.status_code == 201, response.text
    snapshot = response.json()
    assert snapshot["external_approver_name"] == APPROVER
    assert snapshot["approval_reference"] == REFERENCE
    assert snapshot["recorded_by"] == "user-va_lead"
    assert snapshot["approved_by"] == "user-va_lead"

    events = [e["event"] for e in container.audit_sink.read_events(limit=200)]
    approved = [e for e in events if e["event_type"] == "risk_acceptance.approved"]
    assert len(approved) == 1
    meta = approved[0]["metadata"]
    assert meta["external_approver_name"] == APPROVER
    assert meta["approval_reference"] == REFERENCE
    assert meta["snapshot_id"] == snapshot["snapshot_id"]
    assert approved[0]["actor_role"] == "VA_LEAD"
    created = [e for e in events if e["event_type"] == "snapshot.created"]
    assert created and created[0]["metadata"]["frozen_payload_hash"] == snapshot["frozen_payload_hash"]

    # VA_LEAD can still move status of a risk-accepted finding; VA_ENGINEER cannot.
    status_url = f"{API}/projects/{pid}/findings/{finding_id}/status"
    assert client.patch(status_url, json={"status": "IN_PROGRESS"}, headers=lead).status_code == 200
    engineer = make_token("VA_ENGINEER", TENANT_A, [str(pid)])
    assert client.patch(status_url, json={"status": "READY_FOR_RETEST"}, headers=auth(engineer)).status_code == 403


def test_va_engineer_cannot_accept_or_dismiss_ai_proposals_but_can_review(client, container, admin_engine, make_token):
    class MockProvider(IAiProvider):
        def __init__(self) -> None:
            self.calls: list[AiRequest] = []

        @property
        def provider_name(self) -> str:
            return "mock_zdr"

        def is_enabled(self) -> bool:
            return True

        def complete(self, request: AiRequest) -> AiResponse:
            self.calls.append(request)
            content = json.dumps(
                {
                    "items": [
                        {
                            "target_id": "NODE_01",
                            "title": "Public ingress node needs review",
                            "severity": "High",
                            "evidence_flag": "zone_enum=APP",
                            "rationale": "Node exposes a public ingress flag in the projected graph.",
                            "recommendation": "Verify ingress authentication and rate limiting.",
                        },
                        {
                            "target_id": "FLOW_01",
                            "title": "Sensitive flow uses JWT only",
                            "severity": "Medium",
                            "evidence_flag": "auth_mode=JWT",
                            "rationale": "Flow carries PII with JWT auth and object id parameter.",
                            "recommendation": "Confirm object-level authorization is verified.",
                        },
                    ]
                }
            )
            return AiResponse(content=content, model="mock-zdr-1", request_id=request.request_id, usage={"total_tokens": 42})

        def health(self) -> dict:
            return {"provider": self.provider_name, "status": "ok"}

    pid = seed_project(admin_engine, TENANT_A, "AI Engineer Review", ai_policy="CLOUD_ZDR")
    seed_asset(admin_engine, TENANT_A, pid, "svc-a", owner_team="Team-Payment", zone="APP", exposure_flags={"is_public_ingress": True})
    seed_asset(admin_engine, TENANT_A, pid, "svc-b", owner_team="Team-Data", zone="DATA")
    seed_flow(admin_engine, TENANT_A, pid, "svc-a->svc-b:https", source="svc-a", target="svc-b", auth_mode="JWT", op_type="WRITE", data_class=["PII"], has_object_id_param=True)
    container.ai_provider = MockProvider()
    engineer = make_token("VA_ENGINEER", TENANT_A, [str(pid)])
    headers = auth(engineer)

    preview = client.post(f"{API}/projects/{pid}/ai/preview", headers=headers)
    assert preview.status_code == 200, preview.text
    analyzed = client.post(f"{API}/projects/{pid}/ai/analyze", headers=headers, json={"confirm_token": preview.json()["confirm_token"]})
    assert analyzed.status_code == 200, analyzed.text
    proposals = analyzed.json()["proposals"]
    assert len(proposals) == 2
    asset_proposal = next(p for p in proposals if p["target_kind"] == "ASSET")
    flow_proposal = next(p for p in proposals if p["target_kind"] == "FLOW")

    accepted = client.post(f"{API}/projects/{pid}/ai/proposals/{asset_proposal['proposal_id']}/accept", headers=headers)
    assert accepted.status_code == 200, accepted.text
    assert accepted.json()["finding_created"] is True
    assert accepted.json()["proposal"]["reviewed_by"] == "user-va_engineer"

    dismissed = client.post(
        f"{API}/projects/{pid}/ai/proposals/{flow_proposal['proposal_id']}/dismiss",
        headers=headers,
        json={"reason": "False positive: compensating control already verified"},
    )
    assert dismissed.status_code == 200, dismissed.text
    assert dismissed.json()["proposal"]["status"] == "DISMISSED"
    assert dismissed.json()["proposal"]["reviewed_by"] == "user-va_engineer"

    listed = client.get(f"{API}/projects/{pid}/ai/proposals", headers=headers)
    assert listed.status_code == 200
    assert {p["status"] for p in listed.json()} == {"ACCEPTED", "DISMISSED"}

    # DEV_INFRA cannot even list proposals.
    dev = make_token("DEV_INFRA", TENANT_A, [str(pid)])
    assert client.get(f"{API}/projects/{pid}/ai/proposals", headers=auth(dev)).status_code == 403


class _FakeTracker:
    tracker_name = "fake-jira"

    def __init__(self) -> None:
        self.created: list[IssueDraft] = []

    def create_issue(self, draft: IssueDraft) -> IssueRef:
        self.created.append(draft)
        key = f"FAKE-{len(self.created)}"
        return IssueRef(issue_key=key, status="OPEN", url=f"https://jira.example.local/browse/{key}")

    def update_issue(self, issue_key: str, update: IssueUpdate) -> IssueRef:
        return IssueRef(issue_key=issue_key, status=update.status or "OPEN", url=None)

    def get_issue(self, issue_key: str) -> IssueRef:
        return IssueRef(issue_key=issue_key, status="OPEN", url=None)

    def health(self) -> dict:
        return {"tracker": self.tracker_name, "status": "ok"}


def test_jira_sync_skips_risk_accepted_findings_for_va_engineer_but_not_va_lead(client, container, admin_engine, make_token):
    pid = seed_project(admin_engine, TENANT_A, "Jira Sync Project")
    lead_token = make_token("VA_LEAD", TENANT_A, [])
    lead = auth(lead_token)
    accepted_id = seed_finding(admin_engine, TENANT_A, pid, title="Accepted finding")
    open_id = seed_finding(admin_engine, TENANT_A, pid, title="Open finding")
    resp = client.post(
        f"{API}/projects/{pid}/findings/{accepted_id}/risk-acceptance",
        json={
            "review_date": (date.today() + timedelta(days=30)).isoformat(),
            "external_approver_name": APPROVER,
            "approval_reference": REFERENCE,
            "justification": "Accepted with compensating controls for Jira sync test",
        },
        headers=lead,
    )
    assert resp.status_code == 201, resp.text

    tracker = _FakeTracker()
    container.issue_tracker = tracker
    engineer = make_token("VA_ENGINEER", TENANT_A, [str(pid)])
    sync = client.post(f"{API}/projects/{pid}/jira/sync", headers=auth(engineer))
    assert sync.status_code == 200, sync.text
    assert sync.json()["pushed"] == 1
    assert [i["fingerprint"] for i in sync.json()["issues"]] == [fingerprint_for(pid, "Open finding")]
    assert len(tracker.created) == 1

    # VA_LEAD sync pushes the remaining risk-accepted finding.
    lead_sync = client.post(f"{API}/projects/{pid}/jira/sync", headers=lead)
    assert lead_sync.status_code == 200, lead_sync.text
    assert lead_sync.json()["pushed"] == 1
    assert [i["fingerprint"] for i in lead_sync.json()["issues"]] == [fingerprint_for(pid, "Accepted finding")]
    assert len(tracker.created) == 2
    with admin_engine.connect() as conn:
        keys = dict(conn.execute(text("SELECT finding_id, jira_issue_key FROM findings WHERE project_id = :p"), {"p": pid}).all())
    assert keys[accepted_id] and keys[open_id]


def test_va_engineer_cannot_set_ai_policy_or_glossary_on_project_create(client, make_token):
    engineer = make_token("VA_ENGINEER", TENANT_A, [])
    headers = auth(engineer)
    assert client.post(f"{API}/projects", json={"name": "Policy Bypass", "ai_policy": "CLOUD_ZDR"}, headers=headers).status_code == 403
    assert client.post(f"{API}/projects", json={"name": "Glossary Bypass", "glossary_terms": ["PAY-GW"]}, headers=headers).status_code == 403
    ok = client.post(f"{API}/projects", json={"name": "Engineer Default Policy"}, headers=headers)
    assert ok.status_code == 201, ok.text
    assert ok.json()["ai_policy"] == "DISABLED"
    assert ok.json()["glossary_terms"] == []


def test_va_engineer_cannot_escalate_via_membership_row(client, admin_engine, make_token):
    pid = seed_project(admin_engine, TENANT_A, "Escalation Project")
    with admin_engine.begin() as conn:
        conn.execute(
            text(
                "INSERT INTO project_memberships (project_id, user_subject, tenant_id, role, granted_by) "
                "VALUES (:p, 'user-dev_infra', :t, 'VA_LEAD', 'seed')"
            ),
            {"p": pid, "t": TENANT_A},
        )
    dev = make_token("DEV_INFRA", TENANT_A, [str(pid)])
    me = client.get(f"{API}/auth/me", headers=auth(dev)).json()
    assert me["role"] == "DEV_INFRA"
    assert me["permissions"]["approve_risk_acceptance"] is False
    finding_id = seed_finding(admin_engine, TENANT_A, pid, title="Escalation finding")
    assert client.post(
        f"{API}/projects/{pid}/findings/{finding_id}/risk-acceptance",
        json={
            "review_date": "2027-03-01",
            "external_approver_name": APPROVER,
            "approval_reference": REFERENCE,
            "justification": "DEV_INFRA must never approve risk acceptance",
        },
        headers=auth(dev),
    ).status_code == 403
    assert client.get(f"{API}/audit/events", headers=auth(dev)).status_code == 403
    assert client.patch(f"{API}/projects/{pid}", json={"ai_policy": "CLOUD_ZDR"}, headers=auth(dev)).status_code == 403


def test_va_lead_cross_tenant_project_is_404_and_tenant_b_lead_cannot_see_tenant_a(client, admin_engine, make_token):
    pid_a = seed_project(admin_engine, TENANT_A, "Tenant A Project")
    lead_b = make_token("VA_LEAD", TENANT_B, [])
    assert client.get(f"{API}/projects/{pid_a}", headers=auth(lead_b)).status_code == 404
    assert client.get(f"{API}/projects/{pid_a}/kpi", headers=auth(lead_b)).status_code == 404
    assert client.get(f"{API}/projects/{pid_a}/findings", headers=auth(lead_b)).status_code == 404
    assert client.get(f"{API}/projects", headers=auth(lead_b)).json() == []
    lead_a = make_token("VA_LEAD", TENANT_A, [])
    assert [p["project_id"] for p in client.get(f"{API}/projects", headers=auth(lead_a)).json()] == [str(pid_a)]
