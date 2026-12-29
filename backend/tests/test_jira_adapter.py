from __future__ import annotations

import base64
import json

import httpx
import pytest
from sqlalchemy import text

from app.adapters.jira import JiraAdapter
from app.ports.issue_tracker import IIssueTracker, IssueDraft, IssueRef, IssueTrackerError, IssueUpdate
from tests.conftest import auth
from tests.helpers import TENANT_A, fingerprint_for, seed_finding, seed_project

API = "/api/v1"


def _draft() -> IssueDraft:
    return IssueDraft(
        fingerprint="a" * 64,
        tag="TM-Design",
        summary="[TM-Design] Race condition",
        description="Fingerprint: " + "a" * 64,
        owner_team="Team-Payment",
        severity="High",
        project_key="SAC",
        labels=("TM-Design", "sac-tm", "fp-aaaaaaaaaaaa"),
    )


def test_jira_adapter_create_issue_sends_rest_v2_payload_and_basic_auth() -> None:
    captured: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        captured.append(request)
        return httpx.Response(201, json={"key": "SAC-101", "self": "https://jira.example.local/rest/api/2/issue/1"})

    adapter = JiraAdapter(
        base_url="https://jira.example.local/",
        email="sac@example.local",
        api_token="tok-123",
        client=httpx.Client(transport=httpx.MockTransport(handler)),
    )
    ref = adapter.create_issue(_draft())
    assert ref.issue_key == "SAC-101"
    assert ref.status == "OPEN"
    assert ref.url == "https://jira.example.local/browse/SAC-101"

    assert len(captured) == 1
    req = captured[0]
    assert req.method == "POST"
    assert req.url.path == "/rest/api/2/issue"
    expected_auth = "Basic " + base64.b64encode(b"sac@example.local:tok-123").decode("ascii")
    assert req.headers["Authorization"] == expected_auth
    body = json.loads(req.content)
    assert body["fields"]["project"] == {"key": "SAC"}
    assert body["fields"]["summary"] == "[TM-Design] Race condition"
    assert body["fields"]["issuetype"] == {"name": "Task"}
    assert body["fields"]["labels"] == ["TM-Design", "sac-tm", "fp-aaaaaaaaaaaa"]


def test_jira_adapter_update_issue_transitions_and_comments() -> None:
    calls: list[tuple[str, str, dict | None]] = []

    def handler(request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content) if request.content else None
        calls.append((request.method, request.url.path, body))
        if request.method == "GET" and request.url.path.endswith("/transitions"):
            return httpx.Response(200, json={"transitions": [{"id": "31", "name": "Ready for Retest", "to": {"name": "Ready for Retest"}}]})
        if request.method == "POST" and request.url.path.endswith("/transitions"):
            return httpx.Response(204)
        if request.method == "POST" and request.url.path.endswith("/comment"):
            return httpx.Response(201, json={"id": "1"})
        if request.method == "GET":
            return httpx.Response(200, json={"key": "SAC-101", "fields": {"status": {"name": "Ready for Retest"}, "summary": "s"}})
        return httpx.Response(404)

    adapter = JiraAdapter(
        base_url="https://jira.example.local",
        email="sac@example.local",
        api_token="tok-123",
        client=httpx.Client(transport=httpx.MockTransport(handler)),
    )
    ref = adapter.update_issue("SAC-101", IssueUpdate(status="Ready for Retest", comment="Deployed fix"))
    assert ref.status == "Ready for Retest"
    assert ("POST", "/rest/api/2/issue/SAC-101/transitions", {"transition": {"id": "31"}}) in calls
    assert ("POST", "/rest/api/2/issue/SAC-101/comment", {"body": "Deployed fix"}) in calls


def test_jira_adapter_errors_become_issue_tracker_error() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path.endswith("/transitions"):
            return httpx.Response(200, json={"transitions": []})
        return httpx.Response(400, json={"errorMessages": ["bad"]})

    adapter = JiraAdapter(
        base_url="https://jira.example.local",
        email="sac@example.local",
        api_token="tok-123",
        client=httpx.Client(transport=httpx.MockTransport(handler)),
    )
    with pytest.raises(IssueTrackerError):
        adapter.create_issue(_draft())
    with pytest.raises(IssueTrackerError):
        adapter.update_issue("SAC-101", IssueUpdate(status="Done"))
    with pytest.raises(IssueTrackerError):
        JiraAdapter(base_url="", email="e", api_token="t")


def test_jira_adapter_health_states() -> None:
    def ok_handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json={"name": "sac"})

    def degraded_handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(500)

    def boom_handler(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("down")

    for handler, expected in ((ok_handler, "ok"), (degraded_handler, "degraded"), (boom_handler, "unreachable")):
        adapter = JiraAdapter(
            base_url="https://jira.example.local",
            email="sac@example.local",
            api_token="tok-123",
            client=httpx.Client(transport=httpx.MockTransport(handler)),
        )
        assert adapter.health() == {"tracker": "jira", "status": expected}


class FakeTracker(IIssueTracker):
    def __init__(self) -> None:
        self.created: list[IssueDraft] = []
        self.counter = 0

    @property
    def tracker_name(self) -> str:
        return "fake-jira"

    def create_issue(self, draft: IssueDraft) -> IssueRef:
        self.counter += 1
        self.created.append(draft)
        key = f"FAKE-{self.counter}"
        return IssueRef(issue_key=key, status="OPEN", url=f"https://jira.example.local/browse/{key}")

    def update_issue(self, issue_key: str, update: IssueUpdate) -> IssueRef:
        return IssueRef(issue_key=issue_key, status=update.status or "OPEN", url=None)

    def get_issue(self, issue_key: str) -> IssueRef:
        return IssueRef(issue_key=issue_key, status="OPEN", url=None)

    def health(self) -> dict:
        return {"tracker": self.tracker_name, "status": "ok"}


def _audit_events(container) -> list[dict]:
    path = container.settings.audit_file_path
    try:
        lines = open(path, encoding="utf-8").read().splitlines()
    except FileNotFoundError:
        return []
    return [json.loads(line)["event"] for line in lines if line.strip()]


def test_jira_sync_pushes_once_dedups_and_never_leaks_exploit_notes(client, container, make_token, admin_engine) -> None:
    pid = seed_project(admin_engine, TENANT_A, "Payments")
    token = make_token("VA_LEAD", TENANT_A, [str(pid)])
    finding_id = seed_finding(admin_engine, TENANT_A, pid, title="Race condition", severity="High")
    suppressed_id = seed_finding(admin_engine, TENANT_A, pid, title="Suppressed CVE", status="SUPPRESSED_BY_VEX", jira_tag="VA-CVE")
    # Add SAC-only notes through the API to prove they never reach Jira.
    notes_resp = client.patch(
        f"{API}/projects/{pid}/findings/{finding_id}/sac-notes",
        json={"sac_exploit_notes": "SECRET-EXPLOIT-NOTE-XYZ", "va_raw_evidence": "RAW-EVIDENCE-SECRET"},
        headers=auth(token),
    )
    assert notes_resp.status_code == 200, notes_resp.text

    tracker = FakeTracker()
    container.issue_tracker = tracker
    resp = client.post(f"{API}/projects/{pid}/jira/sync", headers=auth(token))
    assert resp.status_code == 200, resp.text
    body = resp.json()
    assert body["pushed"] == 1
    assert body["issues"][0]["issue_key"] == "FAKE-1"
    assert body["issues"][0]["jira_tag"] == "TM-Design"
    assert len(tracker.created) == 1
    draft = tracker.created[0]
    assert draft.summary == "[TM-Design] Race condition"
    assert draft.fingerprint == fingerprint_for(pid, "Race condition")
    assert "SECRET-EXPLOIT-NOTE-XYZ" not in draft.description
    assert "RAW-EVIDENCE-SECRET" not in draft.description
    assert "READY_FOR_RETEST" in draft.description
    assert draft.labels[0] == "TM-Design"

    with admin_engine.connect() as conn:
        row = conn.execute(
            text("SELECT jira_issue_key, jira_pushed_at FROM findings WHERE finding_id = :f"), {"f": finding_id}
        ).one()
        assert row.jira_issue_key == "FAKE-1"
        assert row.jira_pushed_at is not None
        suppressed = conn.execute(
            text("SELECT jira_issue_key FROM findings WHERE finding_id = :f"), {"f": suppressed_id}
        ).one()
        assert suppressed.jira_issue_key is None

    # Second sync: fingerprint dedup means zero new issues.
    again = client.post(f"{API}/projects/{pid}/jira/sync", headers=auth(token))
    assert again.status_code == 200
    assert again.json()["pushed"] == 0
    assert len(tracker.created) == 1

    events = [e for e in _audit_events(container) if e["event_type"] == "jira.synced"]
    assert [e["metadata"]["pushed"] for e in events] == [1, 0]


def test_jira_sync_returns_503_when_not_configured_and_403_for_non_sac(client, container, make_token, admin_engine) -> None:
    pid = seed_project(admin_engine, TENANT_A, "Payments")
    sac = make_token("VA_LEAD", TENANT_A, [str(pid)])
    dev = make_token("DEV_INFRA", TENANT_A, [str(pid)])
    container.issue_tracker = None
    assert client.post(f"{API}/projects/{pid}/jira/sync", headers=auth(sac)).status_code == 503
    container.issue_tracker = FakeTracker()
    assert client.post(f"{API}/projects/{pid}/jira/sync", headers=auth(dev)).status_code == 403


def _webhook(client, payload, token="whsec-test"):
    headers = {"X-SAC-Webhook-Token": token} if token is not None else {}
    return client.post(f"{API}/jira/webhook", json=payload, headers=headers)


def test_jira_webhook_caps_status_at_ready_for_retest_and_rejects_closing(client, container, make_token, admin_engine) -> None:
    pid = seed_project(admin_engine, TENANT_A, "Payments")
    token = make_token("VA_LEAD", TENANT_A, [str(pid)])
    finding_id = seed_finding(admin_engine, TENANT_A, pid, title="Race condition")
    container.issue_tracker = FakeTracker()
    container.settings.jira_webhook_secret = "whsec-test"
    sync = client.post(f"{API}/projects/{pid}/jira/sync", headers=auth(token))
    assert sync.status_code == 200
    issue_key = sync.json()["issues"][0]["issue_key"]
    fingerprint = sync.json()["issues"][0]["fingerprint"]
    payload = {"tenant_id": TENANT_A, "project_id": str(pid), "issue_key": issue_key, "fingerprint": fingerprint}

    # Invalid token -> 401 and audited as DENIED.
    bad = _webhook(client, dict(payload, status="In Progress"), token="wrong")
    assert bad.status_code == 401
    rejected = [e for e in _audit_events(container) if e["event_type"] == "jira.webhook_rejected"]
    assert rejected and rejected[-1]["outcome"] == "DENIED"

    # Missing token -> 401.
    assert _webhook(client, dict(payload, status="In Progress"), token=None).status_code == 401

    # In Progress -> IN_PROGRESS
    r1 = _webhook(client, dict(payload, status="In Progress"))
    assert r1.status_code == 200, r1.text
    assert r1.json()["applied"] is True
    assert r1.json()["status"] == "IN_PROGRESS"

    # Ready for Retest -> READY_FOR_RETEST (max allowed from Jira)
    r2 = _webhook(client, dict(payload, status="Ready for Retest"))
    assert r2.json()["applied"] is True
    assert r2.json()["status"] == "READY_FOR_RETEST"

    # Closing statuses from Jira are rejected: status must stay READY_FOR_RETEST.
    for closing in ("Done", "Closed", "Resolved", "Won't Do"):
        r = _webhook(client, dict(payload, status=closing))
        assert r.status_code == 200
        assert r.json()["applied"] is False
        assert r.json()["reason"] == "closing_status_rejected"
        assert r.json()["status"] == "READY_FOR_RETEST"

    with admin_engine.connect() as conn:
        status = conn.execute(text("SELECT status FROM findings WHERE finding_id = :f"), {"f": finding_id}).scalar()
        assert status == "READY_FOR_RETEST"

    # Comment-only webhook is logged without changing status.
    r3 = _webhook(client, dict(payload, comment="Fix deployed to staging"))
    assert r3.json()["applied"] is True
    assert r3.json()["reason"] == "comment_logged"
    assert r3.json()["status"] == "READY_FOR_RETEST"

    processed = [e for e in _audit_events(container) if e["event_type"] == "jira.webhook_processed"]
    assert processed and processed[-1]["metadata"]["issue_key"] == issue_key


def test_jira_webhook_unknown_finding_finalized_finding_and_unconfigured_secret(client, container, make_token, admin_engine) -> None:
    pid = seed_project(admin_engine, TENANT_A, "Payments")
    token = make_token("VA_LEAD", TENANT_A, [str(pid)])
    container.settings.jira_webhook_secret = "whsec-test"
    closed_id = seed_finding(admin_engine, TENANT_A, pid, title="Closed finding", status="CLOSED")
    fp = fingerprint_for(pid, "Closed finding")
    with admin_engine.begin() as conn:
        conn.execute(text("UPDATE findings SET jira_issue_key = 'SAC-77' WHERE finding_id = :f"), {"f": closed_id})

    unknown = _webhook(client, {"tenant_id": TENANT_A, "project_id": str(pid), "issue_key": "SAC-404", "fingerprint": "b" * 64, "status": "In Progress"})
    assert unknown.status_code == 200
    assert unknown.json()["applied"] is False
    assert unknown.json()["reason"] == "finding_not_found"

    finalized = _webhook(client, {"tenant_id": TENANT_A, "project_id": str(pid), "issue_key": "SAC-77", "fingerprint": fp, "status": "In Progress"})
    assert finalized.status_code == 200
    assert finalized.json()["applied"] is False
    assert finalized.json()["reason"] == "finding_finalized"
    assert finalized.json()["status"] == "CLOSED"

    container.settings.jira_webhook_secret = ""
    assert _webhook(client, {"tenant_id": TENANT_A, "project_id": str(pid), "issue_key": "SAC-77", "fingerprint": fp, "status": "In Progress"}).status_code == 503
