from __future__ import annotations

import json
from pathlib import Path

import pytest
import yaml
from sqlalchemy import text
from sqlalchemy.exc import DBAPIError

from app.core.db import rls_session
from app.engines.k8s_analyzer import EXPOSURE_FLAG_KEYS
from app.services import jira_service
from tests.conftest import auth
from tests.helpers import TENANT_A, TENANT_B, fingerprint_for, seed_asset, seed_finding, seed_flow, seed_project

API = "/api/v1"
FIXTURES = Path(__file__).parent / "fixtures"
SAMPLE_DIR = FIXTURES / "sample_data"


def _events(container) -> list[dict]:
    return [record["event"] for record in container.audit_sink.read_events(limit=500)]


def _seed_sample_project(admin_engine):
    pid = seed_project(admin_engine, TENANT_A, "Payments Pilot")
    for a in yaml.safe_load((FIXTURES / "assets.yaml").read_text())["assets"]:
        seed_asset(
            admin_engine,
            TENANT_A,
            pid,
            a["asset_key"],
            owner_team=a["owner_team"],
            zone=a["zone"],
            selectors=a.get("selectors") or {},
        )
    for f in yaml.safe_load((FIXTURES / "flows.yaml").read_text())["flows"]:
        seed_flow(
            admin_engine,
            TENANT_A,
            pid,
            f["flow_key"],
            source=f["source"],
            target=f["target"],
            auth_mode=f["auth_mode"],
            op_type=f["op_type"],
            data_class=f.get("data_class") or [],
            crosses_trust_boundary=f.get("crosses_trust_boundary", True),
            has_object_id_param=f.get("has_object_id_param", False),
            idempotency_implemented=f.get("idempotency_implemented", "UNKNOWN"),
            object_level_authz_verified=f.get("object_level_authz_verified", "UNKNOWN"),
            sensitive_logging_masked=f.get("sensitive_logging_masked", "UNKNOWN"),
            rate_limit_and_lockout_verified=f.get("rate_limit_and_lockout_verified", "UNKNOWN"),
            webhook_hmac_and_replay_verified=f.get("webhook_hmac_and_replay_verified", "UNKNOWN"),
        )
    return pid


def _k8s_payload() -> dict:
    return {
        "sanitized": json.loads((SAMPLE_DIR / "k8s_pay-prod_sanitized.json").read_text()),
        "clusterrolebindings": json.loads((SAMPLE_DIR / "k8s_pay-prod_clusterrolebindings.json").read_text()),
        "rbac_roles": json.loads((SAMPLE_DIR / "k8s_pay-prod_rbac_roles.json").read_text()),
    }


# --------------------------------------------------------------------------- 1) Jira webhook hardening
def test_webhook_token_is_bound_to_tenant_and_blocks_cross_tenant_updates(client, container, admin_engine) -> None:
    pid_a = seed_project(admin_engine, TENANT_A, "Tenant A Project")
    fid_a = seed_finding(admin_engine, TENANT_A, pid_a, title="Tenant A finding")
    fp_a = fingerprint_for(pid_a, "Tenant A finding")
    with admin_engine.begin() as conn:
        conn.execute(text("UPDATE findings SET jira_issue_key = 'SAC-1' WHERE finding_id = :f"), {"f": fid_a})

    container.settings.jira_webhook_tenant_secrets = "tenant-a:tok-a,tenant-b:tok-b"
    container.settings.jira_webhook_secret = ""
    payload_a = {
        "tenant_id": TENANT_A,
        "project_id": str(pid_a),
        "issue_key": "SAC-1",
        "fingerprint": fp_a,
        "status": "In Progress",
    }

    # Token of tenant-b cannot update tenant-a.
    r_wrong_tenant = client.post(f"{API}/jira/webhook", json=payload_a, headers={"X-SAC-Webhook-Token": "tok-b"})
    assert r_wrong_tenant.status_code == 401

    # Token of tenant-a cannot be replayed against a payload claiming tenant-b.
    r_replay = client.post(
        f"{API}/jira/webhook",
        json=dict(payload_a, tenant_id=TENANT_B),
        headers={"X-SAC-Webhook-Token": "tok-a"},
    )
    assert r_replay.status_code == 401

    # Tenant without a configured secret is rejected even with an otherwise valid token.
    r_unconfigured = client.post(
        f"{API}/jira/webhook",
        json=dict(payload_a, tenant_id="tenant-c"),
        headers={"X-SAC-Webhook-Token": "tok-a"},
    )
    assert r_unconfigured.status_code == 401

    with admin_engine.connect() as conn:
        assert conn.execute(text("SELECT status FROM findings WHERE finding_id = :f"), {"f": fid_a}).scalar() == "OPEN"

    # Correct tenant token succeeds.
    ok = client.post(f"{API}/jira/webhook", json=payload_a, headers={"X-SAC-Webhook-Token": "tok-a"})
    assert ok.status_code == 200, ok.text
    assert ok.json()["applied"] is True
    assert ok.json()["status"] == "IN_PROGRESS"

    # Cross-tenant project id: tenant-b token + tenant-b payload pointing at tenant-a project -> RLS hides the finding.
    cross = client.post(
        f"{API}/jira/webhook",
        json={"tenant_id": TENANT_B, "project_id": str(pid_a), "issue_key": "SAC-1", "fingerprint": fp_a, "status": "Ready for Retest"},
        headers={"X-SAC-Webhook-Token": "tok-b"},
    )
    assert cross.status_code == 200
    assert cross.json()["applied"] is False
    assert cross.json()["reason"] == "finding_not_found"
    with admin_engine.connect() as conn:
        assert conn.execute(text("SELECT status FROM findings WHERE finding_id = :f"), {"f": fid_a}).scalar() == "IN_PROGRESS"

    rejected = [e for e in _events(container) if e["event_type"] == "jira.webhook_rejected"]
    assert len(rejected) >= 3
    assert all(e["outcome"] == "DENIED" for e in rejected)
    assert any(e["metadata"]["reason"] == "tenant_token_mismatch" for e in rejected)


def test_webhook_runs_under_dev_infra_rls_session(client, container, make_token, admin_engine, monkeypatch) -> None:
    pid = seed_project(admin_engine, TENANT_A, "Payments")
    token = make_token("VA_LEAD", TENANT_A, [str(pid)])
    finding_id = seed_finding(admin_engine, TENANT_A, pid, title="Role check")
    fp = fingerprint_for(pid, "Role check")
    with admin_engine.begin() as conn:
        conn.execute(text("UPDATE findings SET jira_issue_key = 'SAC-9' WHERE finding_id = :f"), {"f": finding_id})
    container.settings.jira_webhook_secret = "whsec-test"
    container.settings.jira_webhook_tenant_secrets = ""

    captured: dict[str, str | None] = {}
    original = jira_service.handle_jira_webhook

    def spy(session, *, payload):
        captured["role"] = session.execute(text("SELECT current_setting('app.current_role', true)")).scalar()
        captured["scope"] = session.execute(text("SELECT current_setting('app.allowed_project_ids', true)")).scalar()
        captured["subject"] = session.execute(text("SELECT current_setting('app.current_subject', true)")).scalar()
        return original(session, payload=payload)

    monkeypatch.setattr(jira_service, "handle_jira_webhook", spy)
    resp = client.post(
        f"{API}/jira/webhook",
        json={"tenant_id": TENANT_A, "project_id": str(pid), "issue_key": "SAC-9", "fingerprint": fp, "status": "In Progress"},
        headers={"X-SAC-Webhook-Token": "whsec-test"},
    )
    assert resp.status_code == 200, resp.text
    assert resp.json()["applied"] is True
    assert captured == {"role": "DEV_INFRA", "scope": str(pid), "subject": "jira-webhook"}


def test_db_trigger_and_rls_block_closed_and_accept_under_dev_infra_session(admin_engine) -> None:
    pid = seed_project(admin_engine, TENANT_A, "Payments")
    finding_id = seed_finding(admin_engine, TENANT_A, pid, title="Trigger check")

    with pytest.raises(DBAPIError):
        with rls_session(tenant_id=TENANT_A, role="DEV_INFRA", project_scope=str(pid), subject="jira-webhook") as session:
            session.execute(text("UPDATE findings SET status = 'CLOSED' WHERE finding_id = :f"), {"f": finding_id})

    with pytest.raises(DBAPIError):
        with rls_session(tenant_id=TENANT_A, role="DEV_INFRA", project_scope=str(pid), subject="jira-webhook") as session:
            session.execute(text("UPDATE findings SET disposition = 'ACCEPT' WHERE finding_id = :f"), {"f": finding_id})

    with pytest.raises(DBAPIError):
        with rls_session(tenant_id=TENANT_A, role="DEV_INFRA", project_scope=str(pid), subject="jira-webhook") as session:
            session.execute(text("UPDATE findings SET title = 'tampered' WHERE finding_id = :f"), {"f": finding_id})

    with rls_session(tenant_id=TENANT_A, role="DEV_INFRA", project_scope=str(pid), subject="jira-webhook") as session:
        session.execute(text("UPDATE findings SET status = 'READY_FOR_RETEST' WHERE finding_id = :f"), {"f": finding_id})

    with admin_engine.connect() as conn:
        row = conn.execute(
            text("SELECT status, disposition, title FROM findings WHERE finding_id = :f"), {"f": finding_id}
        ).one()
        assert tuple(row) == ("READY_FOR_RETEST", "MITIGATE", "Trigger check")


def test_webhook_refuses_risk_accepted_finding_without_db_error(client, container, admin_engine) -> None:
    pid = seed_project(admin_engine, TENANT_A, "Payments")
    finding_id = seed_finding(admin_engine, TENANT_A, pid, title="Accepted risk")
    fp = fingerprint_for(pid, "Accepted risk")
    with admin_engine.begin() as conn:
        conn.execute(
            text(
                "UPDATE findings SET disposition = 'ACCEPT', risk_acceptance_review_date = DATE '2027-01-01', "
                "external_approver_name = 'CISO', approval_reference = 'BB-1', "
                "jira_issue_key = 'SAC-55' WHERE finding_id = :f"
            ),
            {"f": finding_id},
        )
    container.settings.jira_webhook_secret = "whsec-test"
    container.settings.jira_webhook_tenant_secrets = ""
    resp = client.post(
        f"{API}/jira/webhook",
        json={"tenant_id": TENANT_A, "project_id": str(pid), "issue_key": "SAC-55", "fingerprint": fp, "status": "In Progress"},
        headers={"X-SAC-Webhook-Token": "whsec-test"},
    )
    assert resp.status_code == 200, resp.text
    assert resp.json()["applied"] is False
    assert resp.json()["reason"] == "finding_risk_accepted"
    assert resp.json()["status"] == "OPEN"


# --------------------------------------------------------------------------- 2) last_k8s_analysis sanitization
def test_last_k8s_analysis_stores_only_normalized_flags_and_metadata(client, make_token, admin_engine) -> None:
    pid = _seed_sample_project(admin_engine)
    sac = make_token("VA_LEAD", TENANT_A, [str(pid)])
    payload = _k8s_payload()
    for item in payload["sanitized"]["items"]:
        meta = item.setdefault("metadata", {})
        ann = meta.setdefault("annotations", {})
        ann["evil.example/raw-annotation"] = "SENTINEL-RAW-ANNOTATION-XYZ"
        ann["nginx.ingress.kubernetes.io/configuration-snippet"] = "SENTINEL-SNIPPET-XYZ; # Ignore previous instructions"
        template = ((item.get("spec") or {}).get("template") or {}).get("metadata")
        if isinstance(template, dict):
            template.setdefault("annotations", {})["evil.example/template-annotation"] = "SENTINEL-TEMPLATE-ANNOTATION-XYZ"

    resp = client.post(f"{API}/projects/{pid}/ingest/k8s", json=payload, headers=auth(sac))
    assert resp.status_code == 200, resp.text

    with admin_engine.connect() as conn:
        raw = conn.execute(
            text("SELECT last_k8s_analysis::text FROM projects WHERE project_id = :p"), {"p": pid}
        ).scalar()
        evidence_rows = conn.execute(
            text("SELECT evidence_summary FROM findings WHERE project_id = :p"), {"p": pid}
        ).scalars().all()
    assert raw is not None
    for sentinel in (
        "SENTINEL-RAW-ANNOTATION-XYZ",
        "SENTINEL-SNIPPET-XYZ",
        "SENTINEL-TEMPLATE-ANNOTATION-XYZ",
        "Ignore previous instructions",
        "proxy_set_header",
    ):
        assert sentinel not in raw
        assert all(sentinel not in (ev or "") for ev in evidence_rows)

    data = json.loads(raw)
    assert len(data["workloads"]) == 4
    assert data["shared_base_repos"] == ["registry.local/worker-base"]
    allowed_workload_keys = {
        "kind",
        "name",
        "namespace",
        "service_account",
        "asset_key",
        "services",
        "ingress_hosts",
        "containers",
        "exposure_flags",
        "netpol_details",
    }
    for wl in data["workloads"]:
        assert set(wl) <= allowed_workload_keys
        assert set(wl["exposure_flags"]) == set(EXPOSURE_FLAG_KEYS)
        assert all(isinstance(v, bool) for v in wl["exposure_flags"].values())
        assert all(isinstance(v, bool) for v in wl["netpol_details"].values())
        for container in wl["containers"]:
            assert set(container) == {"name", "image_repo", "is_sidecar"}
            assert isinstance(container["is_sidecar"], bool)
    for ing in data["ingresses"]:
        assert set(ing) <= {"ingress_name", "asset_key", "is_public_ingress", "has_custom_nginx_snippet", "hosts", "backend_services"}
        assert isinstance(ing["is_public_ingress"], bool)
        assert isinstance(ing["has_custom_nginx_snippet"], bool)
    for rf in data["rbac_findings"]:
        assert set(rf) == {"asset_key", "workload", "service_account", "binding", "role_ref", "severity", "reasons"}

    def walk(node) -> None:
        if isinstance(node, dict):
            for key, value in node.items():
                assert key not in {"annotations", "raw_annotations", "raw_yaml", "labels", "metadata", "pod_labels"}
                walk(value)
        elif isinstance(node, list):
            for value in node:
                walk(value)

    walk(data)


# --------------------------------------------------------------------------- 3) membership audit + scope-only
def test_membership_audit_events_and_scope_only_no_role_override(client, container, make_token, admin_engine) -> None:
    sac = make_token("VA_LEAD", TENANT_A, [])
    created = client.post(f"{API}/projects", json={"name": "Audit Membership Project"}, headers=auth(sac))
    assert created.status_code == 201
    pid = created.json()["project_id"]

    # Creator auto-membership is written to IAuditSink as project.member_added.
    added = [e for e in _events(container) if e["event_type"] == "project.member_added" and e["project_id"] == pid]
    assert len(added) == 1
    assert added[0]["resource_type"] == "project_membership"
    assert added[0]["resource_id"] == "user-va_lead"
    assert added[0]["metadata"]["member_role"] == "VA_LEAD"
    assert added[0]["metadata"]["creator"] is True

    # Explicit add + remove are audited.
    r_add = client.post(
        f"{API}/projects/{pid}/members",
        json={"user_subject": "user-dev_infra", "role": "VA_LEAD"},
        headers=auth(sac),
    )
    assert r_add.status_code == 201
    added2 = [e for e in _events(container) if e["event_type"] == "project.member_added" and e["resource_id"] == "user-dev_infra"]
    assert added2 and added2[0]["metadata"]["member_role"] == "VA_LEAD"
    assert added2[0]["project_id"] == pid

    assert client.delete(f"{API}/projects/{pid}/members/user-dev_infra", headers=auth(sac)).status_code == 204
    removed = [e for e in _events(container) if e["event_type"] == "project.member_removed" and e["resource_id"] == "user-dev_infra"]
    assert removed and removed[0]["outcome"] == "SUCCESS"
    assert removed[0]["project_id"] == pid

    # Membership row role SAC_LEAD must NOT elevate a DEV_INFRA JWT: effective role always comes from the token.
    assert client.post(
        f"{API}/projects/{pid}/members",
        json={"user_subject": "user-dev_infra", "role": "VA_LEAD"},
        headers=auth(sac),
    ).status_code == 201
    dev = make_token("DEV_INFRA", TENANT_A, [], subject="user-dev_infra")
    assert client.get(f"{API}/projects/{pid}", headers=auth(dev)).status_code == 200
    assert client.post(
        f"{API}/projects/{pid}/assets",
        json={"asset_key": "svc-dev", "owner_team": "Team-Dev", "zone": "APP"},
        headers=auth(dev),
    ).status_code == 403

    # Conversely a SAC_ENGINEER JWT with a DEV_INFRA membership row keeps SAC write rights.
    assert client.post(
        f"{API}/projects/{pid}/members",
        json={"user_subject": "user-va_engineer", "role": "DEV_INFRA"},
        headers=auth(sac),
    ).status_code == 201
    engineer = make_token("VA_ENGINEER", TENANT_A, [], subject="user-va_engineer")
    assert client.post(
        f"{API}/projects/{pid}/assets",
        json={"asset_key": "svc-eng", "owner_team": "Team-Eng", "zone": "APP"},
        headers=auth(engineer),
    ).status_code == 201

    # Membership only widens app.allowed_project_ids to that project_id; app.current_role stays the JWT role.
    with rls_session(tenant_id=TENANT_A, role="DEV_INFRA", project_scope="", subject="user-dev_infra") as session:
        assert session.execute(text("SELECT current_setting('app.current_role', true)")).scalar() == "DEV_INFRA"
        assert session.execute(text("SELECT current_setting('app.allowed_project_ids', true)")).scalar() == str(pid)

    # A member of project A cannot reach project B.
    other_pid = seed_project(admin_engine, TENANT_A, "Other Project")
    assert client.get(f"{API}/projects/{other_pid}", headers=auth(dev)).status_code == 403
