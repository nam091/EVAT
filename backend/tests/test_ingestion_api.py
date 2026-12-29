from __future__ import annotations

import json
import re
from pathlib import Path

import yaml
from sqlalchemy import text

from app.engines.fingerprint import make_fingerprint
from tests.conftest import auth
from tests.helpers import TENANT_A, seed_asset, seed_flow, seed_project

API = "/api/v1"
FIXTURES = Path(__file__).parent / "fixtures"
SAMPLE_DIR = FIXTURES / "sample_data"
HEX64 = re.compile(r"^[0-9a-f]{64}$")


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


def _csv_text() -> str:
    return (SAMPLE_DIR / "sample_va_findings.csv").read_text()


def test_k8s_ingest_creates_findings_questions_and_updates_asset_flags(client, make_token, admin_engine) -> None:
    pid = _seed_sample_project(admin_engine)
    sac = make_token("VA_LEAD", TENANT_A, [str(pid)])

    resp = client.post(f"{API}/projects/{pid}/ingest/k8s", json=_k8s_payload(), headers=auth(sac))
    assert resp.status_code == 200, resp.text
    body = resp.json()
    assert body["workloads"] == 4
    assert body["ingresses"] == 1
    assert body["shared_base_repos"] == ["registry.local/worker-base"]
    assert body["rbac_findings"] == 2
    assert body["unmatched_workloads"] == []
    ingested_assets = client.get(f"{API}/projects/{pid}/assets", headers=auth(sac)).json()
    sourced = [a for a in ingested_assets if (a["selectors"].get("_flag_sources") or {})]
    assert sourced
    assert all(value == "VERIFIED_INGEST" for a in sourced for value in a["selectors"]["_flag_sources"].values())
    assert body["findings"]["created"] == 10
    assert body["findings"]["updated"] == 0
    assert len(body["questions"]) == 4
    assert len(body["passed_controls"]) == 4
    assert body["decommission"] == {
        "assets_pending": [],
        "assets_reactivated": [],
        "findings_pending": [],
        "findings_reopened": [],
    }

    findings = client.get(f"{API}/projects/{pid}/findings", headers=auth(sac)).json()
    assert len(findings) == 10
    for f in findings:
        assert HEX64.match(f["fingerprint"])
        assert f["jira_tag"] == "TM-Design"
        assert f["status"] == "OPEN"
        assert f["rule_id"]
        assert f["target_key"]
        assert f["evidence_summary"]
        assert f["recommendation"]
    by_rule = {}
    for f in findings:
        by_rule.setdefault(f["rule_id"], []).append(f)
    assert len(by_rule["R6-SNIPPET"]) == 1
    assert by_rule["R6-SNIPPET"][0]["affected_asset_keys"] == ["ing-public", "svc-auth", "svc-payment-gw"]
    assert len(by_rule["R7"]) == 2

    assets = {a["asset_key"]: a for a in client.get(f"{API}/projects/{pid}/assets", headers=auth(sac)).json()}
    pay_flags = assets["svc-payment-gw"]["exposure_flags"]
    assert pay_flags["is_public_ingress"] is True
    assert pay_flags["has_sensitive_plaintext_env"] is True
    assert pay_flags["has_network_policy_ingress"] is False
    assert pay_flags["has_overly_permissive_netpol"] is False
    auth_flags = assets["svc-auth"]["exposure_flags"]
    assert auth_flags["has_network_policy_ingress"] is True
    assert auth_flags["has_network_policy_egress"] is True
    assert auth_flags["runs_as_root_or_privileged"] is False

    # Re-ingesting the same scan is idempotent: fingerprint dedup, zero new findings.
    again = client.post(f"{API}/projects/{pid}/ingest/k8s", json=_k8s_payload(), headers=auth(sac))
    assert again.status_code == 200
    assert again.json()["findings"]["created"] == 0
    assert again.json()["findings"]["updated"] == 0
    assert again.json()["findings"]["unchanged"] == 10
    assert len(client.get(f"{API}/projects/{pid}/findings", headers=auth(sac)).json()) == 10


def test_va_ingest_correlates_suppresses_and_queues_unmapped_then_bulk_bind(client, make_token, admin_engine) -> None:
    pid = _seed_sample_project(admin_engine)
    sac = make_token("VA_LEAD", TENANT_A, [str(pid)])
    assert client.post(f"{API}/projects/{pid}/ingest/k8s", json=_k8s_payload(), headers=auth(sac)).status_code == 200

    resp = client.post(f"{API}/projects/{pid}/ingest/va", json={"csv_text": _csv_text()}, headers=auth(sac))
    assert resp.status_code == 200, resp.text
    body = resp.json()
    assert body["records"] == 8
    assert body["correlated"] == 4
    assert body["suppressed"] == 2
    assert body["unmapped_groups"] == 1
    assert body["findings"]["created"] == 6

    findings = client.get(f"{API}/projects/{pid}/findings", headers=auth(sac)).json()
    va = [f for f in findings if f["jira_tag"] == "VA-CVE"]
    assert len(va) == 6
    by_cve = {f["rule_id"]: f for f in va}
    assert by_cve["CVE-2025-1001"]["status"] == "OPEN"
    assert by_cve["CVE-2025-1001"]["affected_asset_keys"] == ["svc-payment-gw"]
    assert by_cve["CVE-2025-1001"]["owner_type"] == "APP"
    assert by_cve["CVE-2025-1001"]["owner_team"] == "Team-Payment"
    assert by_cve["CVE-2025-1001"]["fingerprint"] == make_fingerprint(str(pid), "svc-payment-gw", "CVE-2025-1001")

    sidecar = by_cve["CVE-2025-2002"]
    assert sidecar["owner_type"] == "INFRA_SIDECAR"
    assert sidecar["owner_team"] == "Platform-Infra"
    assert sidecar["affected_asset_keys"] == ["svc-auth", "svc-payment-gw"]

    shared = by_cve["CVE-2025-3003"]
    assert shared["owner_type"] == "SHARED_BASE"
    assert shared["owner_team"] == "Platform-BaseImage"
    assert shared["affected_asset_keys"] == ["svc-worker-notify", "svc-worker-recon"]

    assert by_cve["CVE-2025-4004"]["affected_asset_keys"] == ["db-core"]
    assert by_cve["CVE-2025-4004"]["owner_team"] == "DBA-Core"

    assert by_cve["CVE-2025-1099"]["status"] == "SUPPRESSED_BY_VEX"
    assert by_cve["CVE-2025-1099"]["vex_status"] == "NOT_AFFECTED"
    assert by_cve["CVE-2025-1098"]["status"] == "SUPPRESSED_BY_VEX"
    assert by_cve["CVE-2025-1098"]["vex_status"] == "FIXED"
    for f in va:
        assert HEX64.match(f["fingerprint"])

    unmapped = client.get(f"{API}/projects/{pid}/unmapped", headers=auth(sac)).json()
    assert len(unmapped) == 1
    group = unmapped[0]
    assert group["unmapped_target"] == "registry.local/legacy-shadow-svc"
    assert group["target_kind"] == "IMAGE"
    assert group["total_findings"] == 2
    assert group["severity_breakdown"] == {"High": 1, "Medium": 1}
    assert group["sample_cves"] == ["CVE-2025-9999", "CVE-2025-9998"]
    assert group["status"] == "OPEN"

    # Re-ingesting the same VA report dedups findings and refreshes the queue row.
    again = client.post(f"{API}/projects/{pid}/ingest/va", json={"csv_text": _csv_text()}, headers=auth(sac))
    assert again.status_code == 200
    assert again.json()["findings"]["created"] == 0
    assert again.json()["findings"]["unchanged"] == 6
    assert len(client.get(f"{API}/projects/{pid}/unmapped", headers=auth(sac)).json()) == 1

    # Bulk-bind the unmapped image to a new asset: findings created, selector persisted, queue BOUND.
    created_asset = client.post(
        f"{API}/projects/{pid}/assets",
        json={"asset_key": "legacy-shadow", "owner_team": "Team-Legacy", "zone": "APP"},
        headers=auth(sac),
    )
    assert created_asset.status_code == 201
    bind = client.post(
        f"{API}/projects/{pid}/unmapped/bulk-bind",
        json={"unmapped_ids": [group["unmapped_id"]], "asset_key": "legacy-shadow", "owner_type": "APP"},
        headers=auth(sac),
    )
    assert bind.status_code == 200, bind.text
    assert bind.json()["bound"] == 1
    assert bind.json()["findings"]["created"] == 2

    unmapped_after = client.get(f"{API}/projects/{pid}/unmapped", headers=auth(sac)).json()
    assert unmapped_after[0]["status"] == "BOUND"
    assert unmapped_after[0]["bound_asset_key"] == "legacy-shadow"
    assert unmapped_after[0]["bound_owner_type"] == "APP"
    assert unmapped_after[0]["bound_by"] == "user-va_lead"
    assert unmapped_after[0]["bound_at"] is not None

    assets = {a["asset_key"]: a for a in client.get(f"{API}/projects/{pid}/assets", headers=auth(sac)).json()}
    assert "registry.local/legacy-shadow-svc" in assets["legacy-shadow"]["selectors"]["image_repos"]

    findings_after = client.get(f"{API}/projects/{pid}/findings", headers=auth(sac)).json()
    legacy = [f for f in findings_after if f["target_key"] == "registry.local/legacy-shadow-svc"]
    assert len(legacy) == 2
    assert {f["rule_id"] for f in legacy} == {"CVE-2025-9999", "CVE-2025-9998"}
    for f in legacy:
        assert f["affected_asset_keys"] == ["legacy-shadow"]
        assert f["owner_team"] == "Team-Legacy"
        assert f["fingerprint"] == make_fingerprint(str(pid), "legacy-shadow", f["rule_id"])

    # Next VA scan auto-maps the previously unmapped image via the saved selector.
    third = client.post(f"{API}/projects/{pid}/ingest/va", json={"csv_text": _csv_text()}, headers=auth(sac))
    assert third.status_code == 200
    assert third.json()["unmapped_groups"] == 0
    assert third.json()["correlated"] == 6
    assert third.json()["findings"]["created"] == 0
    assert third.json()["findings"]["updated"] == 2
    assert third.json()["findings"]["unchanged"] == 6

    # Unknown asset / unknown unmapped id are 404.
    assert client.post(
        f"{API}/projects/{pid}/unmapped/bulk-bind",
        json={"unmapped_ids": [group["unmapped_id"]], "asset_key": "ghost-asset", "owner_type": "APP"},
        headers=auth(sac),
    ).status_code == 404
    assert client.post(
        f"{API}/projects/{pid}/unmapped/bulk-bind",
        json={"unmapped_ids": ["00000000-0000-0000-0000-000000000000"], "asset_key": "legacy-shadow", "owner_type": "APP"},
        headers=auth(sac),
    ).status_code == 404


def test_rules_evaluate_and_questions_endpoints(client, make_token, admin_engine) -> None:
    pid = _seed_sample_project(admin_engine)
    sac = make_token("VA_LEAD", TENANT_A, [str(pid)])

    resp = client.post(f"{API}/projects/{pid}/rules/evaluate", headers=auth(sac))
    assert resp.status_code == 200, resp.text
    body = resp.json()
    assert body["findings"]["created"] == 2
    assert {f["rule_id"] for f in client.get(f"{API}/projects/{pid}/findings", headers=auth(sac)).json()} == {"R1", "R5c"}
    assert len(body["questions"]) == 4
    assert len(body["passed_controls"]) == 4

    questions = client.get(f"{API}/projects/{pid}/questions", headers=auth(sac))
    assert questions.status_code == 200
    assert {q["rule_id"] for q in questions.json()["questions"]} == {"R2", "R4", "R5b", "TCVN-A.12.4.1"}
    assert len(questions.json()["passed_controls"]) == 4

    again = client.post(f"{API}/projects/{pid}/rules/evaluate", headers=auth(sac))
    assert again.json()["findings"]["created"] == 0
    assert again.json()["findings"]["unchanged"] == 2


def test_diagram_lint_gate_and_lint_endpoint(client, make_token, admin_engine) -> None:
    pid = _seed_sample_project(admin_engine)
    sac = make_token("VA_LEAD", TENANT_A, [str(pid)])
    dev = make_token("DEV_INFRA", TENANT_A, [str(pid)])
    sample_xml = (SAMPLE_DIR / "sample_system_dfd_v0.drawio").read_text()

    ok = client.post(f"{API}/projects/{pid}/diagrams/lint", json={"dfd_xml": sample_xml}, headers=auth(sac))
    assert ok.status_code == 200, ok.text
    assert ok.json()["ok"] is True
    assert len(ok.json()["assets"]) == 7
    assert len(ok.json()["flows"]) == 3

    assert client.post(f"{API}/projects/{pid}/diagrams/lint", json={"dfd_xml": sample_xml}, headers=auth(dev)).status_code == 403

    # Upload of the valid sample diagram succeeds.
    uploaded = client.post(f"{API}/projects/{pid}/diagrams", json={"dfd_xml": sample_xml}, headers=auth(sac))
    assert uploaded.status_code == 201, uploaded.text

    # Invalid XML is blocked with 422 and error codes.
    bad_xml = client.post(f"{API}/projects/{pid}/diagrams", json={"dfd_xml": "<mxfile><diagram>"}, headers=auth(sac))
    assert bad_xml.status_code == 422
    assert bad_xml.json()["detail"]["errors"][0]["code"] == "INVALID_XML"

    # Orphan asset is blocked.
    orphan_xml = (
        '<mxfile><diagram id="d1" name="DFD"><mxGraphModel><root><mxCell id="0"/>'
        '<object label="Ghost" asset_key="ghost-asset" id="c1"><mxCell vertex="1" parent="1"/></object>'
        "</root></mxGraphModel></diagram></mxfile>"
    )
    orphan = client.post(f"{API}/projects/{pid}/diagrams", json={"dfd_xml": orphan_xml}, headers=auth(sac))
    assert orphan.status_code == 422
    assert "ORPHAN_ASSET" in {e["code"] for e in orphan.json()["detail"]["errors"]}

    # Flow endpoint mismatch is blocked and reported by the lint endpoint.
    mismatch_xml = sample_xml.replace(
        'flow_key="ext-user->svc-auth:https-login" id="e-1"',
        'flow_key="ext-user->svc-payment-gw:https-webhook" id="e-1"',
    )
    lint_bad = client.post(f"{API}/projects/{pid}/diagrams/lint", json={"dfd_xml": mismatch_xml}, headers=auth(sac))
    assert lint_bad.status_code == 200
    assert lint_bad.json()["ok"] is False
    assert "FLOW_ENDPOINT_MISMATCH" in {e["code"] for e in lint_bad.json()["errors"]}
    blocked = client.post(f"{API}/projects/{pid}/diagrams", json={"dfd_xml": mismatch_xml}, headers=auth(sac))
    assert blocked.status_code == 422

    # Only the valid diagram was stored.
    diagrams = client.get(f"{API}/projects/{pid}/diagrams", headers=auth(sac)).json()
    assert len(diagrams) == 1


def test_decommission_n_n_through_reingest(client, make_token, admin_engine) -> None:
    pid = _seed_sample_project(admin_engine)
    sac = make_token("VA_LEAD", TENANT_A, [str(pid)])
    payload = _k8s_payload()
    assert client.post(f"{API}/projects/{pid}/ingest/k8s", json=payload, headers=auth(sac)).status_code == 200
    assert client.post(f"{API}/projects/{pid}/ingest/va", json={"csv_text": _csv_text()}, headers=auth(sac)).status_code == 200

    # Remove worker-notify from the next scan.
    reduced = json.loads(json.dumps(payload))
    reduced["sanitized"]["items"] = [
        item for item in reduced["sanitized"]["items"] if (item.get("metadata") or {}).get("name") != "worker-notify"
    ]
    resp = client.post(f"{API}/projects/{pid}/ingest/k8s", json=reduced, headers=auth(sac))
    assert resp.status_code == 200, resp.text
    decommission = resp.json()["decommission"]
    assert decommission["assets_pending"] == ["svc-worker-notify"]
    assert len(decommission["findings_pending"]) == 1

    assets = {a["asset_key"]: a for a in client.get(f"{API}/projects/{pid}/assets", headers=auth(sac)).json()}
    assert assets["svc-worker-notify"]["lifecycle_status"] == "PENDING_DECOMMISSION"
    assert assets["svc-worker-recon"]["lifecycle_status"] == "ACTIVE"

    findings = client.get(f"{API}/projects/{pid}/findings", headers=auth(sac)).json()
    r6_worker = next(f for f in findings if f["rule_id"] == "R6" and f["target_key"] == "svc-worker-notify")
    assert r6_worker["status"] == "PENDING_DECOMMISSION"
    r6_recon = next(f for f in findings if f["rule_id"] == "R6" and f["target_key"] == "svc-worker-recon")
    assert r6_recon["status"] == "OPEN"
    # Shared-base finding is linked N-N to both workers: one asset still active -> stays OPEN.
    shared = next(f for f in findings if f["rule_id"] == "CVE-2025-3003")
    assert shared["status"] == "OPEN"
    assert shared["affected_asset_keys"] == ["svc-worker-notify", "svc-worker-recon"]

    # The workload returns: asset reactivated and its finding reopened.
    back = client.post(f"{API}/projects/{pid}/ingest/k8s", json=payload, headers=auth(sac))
    assert back.status_code == 200
    assert back.json()["decommission"]["assets_reactivated"] == ["svc-worker-notify"]
    assets = {a["asset_key"]: a for a in client.get(f"{API}/projects/{pid}/assets", headers=auth(sac)).json()}
    assert assets["svc-worker-notify"]["lifecycle_status"] == "ACTIVE"
    findings = client.get(f"{API}/projects/{pid}/findings", headers=auth(sac)).json()
    r6_worker = next(f for f in findings if f["rule_id"] == "R6" and f["target_key"] == "svc-worker-notify")
    assert r6_worker["status"] == "OPEN"


def test_ingestion_endpoints_rbac_and_audit(client, container, make_token, admin_engine) -> None:
    pid = _seed_sample_project(admin_engine)
    sac = make_token("VA_LEAD", TENANT_A, [str(pid)])
    assert client.post(f"{API}/projects/{pid}/ingest/k8s", json=_k8s_payload(), headers=auth(sac)).status_code == 200
    assert client.post(f"{API}/projects/{pid}/ingest/va", json={"csv_text": _csv_text()}, headers=auth(sac)).status_code == 200
    assert client.post(f"{API}/projects/{pid}/rules/evaluate", headers=auth(sac)).status_code == 200
    group = client.get(f"{API}/projects/{pid}/unmapped", headers=auth(sac)).json()[0]
    assert client.post(
        f"{API}/projects/{pid}/assets",
        json={"asset_key": "legacy-shadow", "owner_team": "Team-Legacy", "zone": "APP"},
        headers=auth(sac),
    ).status_code == 201
    assert client.post(
        f"{API}/projects/{pid}/unmapped/bulk-bind",
        json={"unmapped_ids": [group["unmapped_id"]], "asset_key": "legacy-shadow", "owner_type": "APP"},
        headers=auth(sac),
    ).status_code == 200
    assert client.post(f"{API}/projects/{pid}/reports/excel", headers=auth(sac)).status_code == 200

    for role in ("DEV_INFRA", "PLATFORM_ADMIN"):
        token = make_token(role, TENANT_A, [str(pid)])
        assert client.post(f"{API}/projects/{pid}/ingest/k8s", json=_k8s_payload(), headers=auth(token)).status_code == 403
        assert client.post(f"{API}/projects/{pid}/ingest/va", json={"csv_text": _csv_text()}, headers=auth(token)).status_code == 403
        assert client.post(f"{API}/projects/{pid}/rules/evaluate", headers=auth(token)).status_code == 403
        assert client.post(
            f"{API}/projects/{pid}/unmapped/bulk-bind",
            json={"unmapped_ids": [group["unmapped_id"]], "asset_key": "legacy-shadow", "owner_type": "APP"},
            headers=auth(token),
        ).status_code == 403

    for role in ("DEV_INFRA",):
        token = make_token(role, TENANT_A, [str(pid)])
        assert client.get(f"{API}/projects/{pid}/questions", headers=auth(token)).status_code == 200
        assert client.get(f"{API}/projects/{pid}/unmapped", headers=auth(token)).status_code == 200
        assert client.post(f"{API}/projects/{pid}/reports/excel", headers=auth(token)).status_code == 200

    assert client.get(f"{API}/projects/{pid}/questions").status_code == 401

    events = [json.loads(line)["event"] for line in open(container.settings.audit_file_path, encoding="utf-8") if line.strip()]
    types = {e["event_type"] for e in events}
    assert {"k8s.ingested", "va.ingested", "rules.evaluated", "va.unmapped_bound", "report.exported"} <= types
    # Audit metadata never carries raw payloads or secrets.
    for e in events:
        meta = json.dumps(e.get("metadata") or {})
        assert "dfd_xml" not in meta
        assert "csv_text" not in meta
        assert "SECRET" not in meta
