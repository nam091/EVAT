from __future__ import annotations

import json
from pathlib import Path

import httpx
import pytest

from app.adapters.audit_file import AppendOnlyFileSink
from app.adapters.audit_hec import SyslogHecAuditSink
from app.core.audit import sanitize_metadata
from app.ports.audit import AuditEvent, AuditSinkError
from tests.conftest import auth
from tests.helpers import TENANT_A, fingerprint_for, seed_asset, seed_finding, seed_project

API = "/api/v1"


def _event(event_type: str, project_id: str | None = "p1", **metadata) -> AuditEvent:
    return AuditEvent(
        event_type=event_type,
        actor_subject="user-sac",
        actor_role="VA_LEAD",
        tenant_id=TENANT_A,
        project_id=project_id,
        metadata=metadata,
    )


def test_append_only_file_sink_hash_chain_and_restart(tmp_path: Path) -> None:
    path = tmp_path / "audit.jsonl"
    sink = AppendOnlyFileSink(str(path))
    for idx in range(3):
        sink.emit(_event(f"test.event.{idx}", idx=idx))
    lines = path.read_text(encoding="utf-8").splitlines()
    assert len(lines) == 3
    records = [json.loads(line) for line in lines]
    assert [r["seq"] for r in records] == [1, 2, 3]
    assert records[0]["prev_hash"] == "0" * 64
    assert records[1]["prev_hash"] == records[0]["record_hash"]
    assert sink.verify_chain() is True

    # Append-only: a new sink instance continues the chain without rewriting previous bytes.
    before = path.read_bytes()
    sink2 = AppendOnlyFileSink(str(path))
    sink2.emit(_event("test.event.3", idx=3))
    after = path.read_bytes()
    assert after.startswith(before)
    assert len(after.splitlines()) == 4
    assert sink2.verify_chain() is True

    # Newest first + project filter.
    events = sink2.read_events(limit=10)
    assert [e["event"]["event_type"] for e in events] == ["test.event.3", "test.event.2", "test.event.1", "test.event.0"]
    assert len(sink2.read_events(limit=10, project_id="p1")) == 4
    assert sink2.read_events(limit=10, project_id="other") == []

    # Tampering with a record breaks the chain.
    tampered = path.read_text(encoding="utf-8").replace('"idx":1', '"idx":99')
    path.write_text(tampered, encoding="utf-8")
    assert AppendOnlyFileSink(str(path)).verify_chain() is False


def test_sanitize_metadata_drops_raw_payload_keys_and_truncates() -> None:
    dirty = {
        "dfd_xml": "<mxfile>secret</mxfile>",
        "sac_exploit_notes": "notes",
        "va_raw_evidence": "raw",
        "raw_yaml": "kind: Pod",
        "annotations": {"nginx": "x"},
        "password": "hunter2",
        "token": "abc",
        "authorization": "Bearer x",
        "glossary_terms": ["PAY-GW"],
        "payload": {"a": 1},
        "version": 2,
        "ok": True,
        "long_text": "x" * 500,
        "nested": {"dfd_xml": "drop me", "keep": "yes"},
        "list": list(range(50)),
    }
    clean = sanitize_metadata(dirty)
    for forbidden in ("dfd_xml", "sac_exploit_notes", "va_raw_evidence", "raw_yaml", "annotations", "password", "token", "authorization", "glossary_terms", "payload"):
        assert forbidden not in clean
    assert clean["version"] == 2 and clean["ok"] is True
    assert len(clean["long_text"]) == 200
    assert clean["nested"] == {"keep": "yes"}
    assert len(clean["list"]) == 20


def test_hec_sink_posts_structured_event_and_raises_on_failure() -> None:
    captured: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        captured.append(request)
        return httpx.Response(200, json={"text": "Success", "code": 0})

    client = httpx.Client(transport=httpx.MockTransport(handler))
    sink = SyslogHecAuditSink(hec_url="https://siem.test/services/collector/event", token="hec-token", index="sac_audit", client=client)
    sink.emit(_event("risk_acceptance.approved", snapshot_id="s1"))
    assert len(captured) == 1
    request = captured[0]
    assert str(request.url) == "https://siem.test/services/collector/event"
    assert request.headers["Authorization"] == "Splunk hec-token"
    body = json.loads(request.content)
    assert body["index"] == "sac_audit"
    assert body["event"]["event_type"] == "risk_acceptance.approved"
    assert body["event"]["metadata"] == {"snapshot_id": "s1"}
    assert sink.health()["sink"] == "syslog-hec"

    failing = SyslogHecAuditSink(
        hec_url="https://siem.test/services/collector/event",
        token="hec-token",
        client=httpx.Client(transport=httpx.MockTransport(lambda req: httpx.Response(503))),
    )
    with pytest.raises(AuditSinkError):
        failing.emit(_event("x"))


def test_api_audit_trail_has_required_events_and_no_raw_payloads(client, make_token, admin_engine, container) -> None:
    pid = seed_project(admin_engine, TENANT_A, "Payments")
    seed_asset(admin_engine, TENANT_A, pid, "svc-payment-gw")
    sac = auth(make_token("VA_LEAD", TENANT_A, [str(pid)]))
    owner = auth(make_token("VA_LEAD", TENANT_A, [str(pid)]))

    dfd_marker = "TOP-SECRET-DFD-MARKER"
    notes_marker = "TOP-SECRET-NOTES-MARKER"
    evidence_marker = "TOP-SECRET-EVIDENCE-MARKER"
    xml = f'<mxfile host="app.diagrams.net"><diagram id="d1" name="{dfd_marker}"><mxGraphModel><root/></mxGraphModel></diagram></mxfile>'

    assert client.post(f"{API}/auth/session", headers=sac).status_code == 200
    assert client.post(f"{API}/projects/{pid}/diagrams", json={"dfd_xml": xml}, headers=sac).status_code == 201
    finding = client.post(
        f"{API}/projects/{pid}/findings",
        json={
            "fingerprint": fingerprint_for(pid, "audit-finding"),
            "jira_tag": "TM-Design",
            "owner_type": "APP",
            "owner_team": "Team-Payment",
            "severity": "High",
            "title": "Audit trail finding",
            "affected_asset_keys": ["svc-payment-gw"],
            "sac_exploit_notes": notes_marker,
            "va_raw_evidence": evidence_marker,
        },
        headers=sac,
    )
    assert finding.status_code == 201
    finding_id = finding.json()["finding_id"]
    assert client.patch(f"{API}/projects/{pid}/findings/{finding_id}/status", json={"status": "IN_PROGRESS"}, headers=sac).status_code == 200
    assert client.post(
        f"{API}/projects/{pid}/findings/{finding_id}/risk-acceptance",
        json={"review_date": "2027-03-01", "external_approver_name": "Tran Thi B — CISO", "approval_reference": "BB-2026-002", "justification": "Accepted with compensating controls for audit test"},
        headers=owner,
    ).status_code == 201

    sink = container.audit_sink
    assert isinstance(sink, AppendOnlyFileSink)
    raw_file = sink.path.read_text(encoding="utf-8")
    for marker in (dfd_marker, notes_marker, evidence_marker, "<mxfile"):
        assert marker not in raw_file, f"raw payload leaked into audit log: {marker}"
    assert sink.verify_chain() is True

    event_types = [record["event"]["event_type"] for record in sink.read_events(limit=100)]
    for required in (
        "auth.login",
        "diagram.uploaded",
        "finding.created",
        "finding.status_changed",
        "risk_acceptance.approved",
        "snapshot.created",
    ):
        assert required in event_types, f"missing audit event {required}"

    approved = next(r["event"] for r in sink.read_events(limit=100) if r["event"]["event_type"] == "risk_acceptance.approved")
    assert approved["actor_role"] == "VA_LEAD"
    assert approved["project_id"] == str(pid)
    assert approved["outcome"] == "SUCCESS"
