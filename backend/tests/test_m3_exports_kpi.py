from __future__ import annotations

import hashlib
import json
from datetime import date, timedelta
from io import BytesIO
from uuid import uuid4

from docx import Document
from sqlalchemy import text

from app.adapters.cyclonedx_tmbom import CycloneDxTmBomExporter
from app.adapters.word_exporter import WordExporter
from app.ports.exporter import ReportBundle
from tests.conftest import auth
from tests.helpers import TENANT_A, TENANT_B, fingerprint_for, seed_project

API = "/api/v1"
SAMPLE_DFD = '<mxfile host="app.diagrams.net"><diagram id="d1" name="DFD"><mxGraphModel><root><mxCell id="0"/></root></mxGraphModel></diagram></mxfile>'
SECRET_NOTES = "SECRET-NOTES-123"
SECRET_EVIDENCE = "RAW-EVIDENCE-XYZ"
APPROVER = "Nguyen Van A — CISO"
REFERENCE = "BB-2026-001"


def _docx_text(data: bytes) -> tuple[Document, str]:
    doc = Document(BytesIO(data))
    parts = [p.text for p in doc.paragraphs]
    for table in doc.tables:
        for row in table.rows:
            for cell in row.cells:
                parts.append(cell.text)
    return doc, "\n".join(parts)


def _headings(doc: Document) -> list[str]:
    return [p.text for p in doc.paragraphs if p.style.name.startswith("Heading")]


def _create_finding(client, token, project_id, *, title, jira_tag="TM-Design", owner_type="APP", severity="High", status="OPEN", vex_status="AFFECTED", rule_id="R1", target_key=None, asset_keys=None, notes=SECRET_NOTES, evidence=SECRET_EVIDENCE):
    body = {
        "fingerprint": fingerprint_for(project_id, title),
        "jira_tag": jira_tag,
        "owner_type": owner_type,
        "owner_team": "Team-Payment",
        "severity": severity,
        "title": title,
        "rule_id": rule_id,
        "target_key": target_key,
        "vex_status": vex_status,
        "status": status,
        "evidence_summary": "op_type=MONEY_MUTATION, idempotency_implemented=VERIFIED_FALSE",
        "recommendation": "Use idempotency keys",
        "affected_asset_keys": asset_keys or [],
        "sac_exploit_notes": notes,
        "va_raw_evidence": evidence,
    }
    response = client.post(f"{API}/projects/{project_id}/findings", json=body, headers=auth(token))
    assert response.status_code == 201, response.text
    return response.json()


def _seed_assumption(engine, tenant_id, project_id, *, assumption, due_date, status="OPEN", owner="Team-Payment"):
    with engine.begin() as conn:
        conn.execute(
            text(
                "INSERT INTO assumptions (tenant_id, project_id, assumption, impact_if_wrong, verifier, owner, due_date, status) "
                "VALUES (:t, :p, :a, 'impact', 'verifier', :o, :d, :s)"
            ),
            {"t": tenant_id, "p": project_id, "a": assumption, "o": owner, "d": due_date, "s": status},
        )


def _seed_proposal(engine, tenant_id, project_id, *, title, status, severity="High", target_id="svc-payment-gw"):
    with engine.begin() as conn:
        conn.execute(
            text(
                "INSERT INTO ai_advisory_proposals (proposal_id, tenant_id, project_id, target_id, target_kind, title, severity, "
                "evidence_flag, rationale, recommendation, status, payload_sha256, created_by, reviewed_by, reviewed_at, dismiss_reason) "
                "VALUES (:pid, :t, :p, :tid, 'ASSET', :title, :sev, 'zone_enum=APP', 'rationale', 'recommendation', :status, :h, 'user-va_lead', "
                "CASE WHEN :status = 'PENDING_REVIEW' THEN NULL ELSE 'user-va_lead' END, "
                "CASE WHEN :status = 'PENDING_REVIEW' THEN NULL ELSE now() END, "
                "CASE WHEN :status = 'DISMISSED' THEN 'false positive' ELSE NULL END)"
            ),
            {
                "pid": uuid4(),
                "t": tenant_id,
                "p": project_id,
                "tid": target_id,
                "title": title,
                "sev": severity,
                "status": status,
                "h": hashlib.sha256(f"{project_id}|{title}".encode()).hexdigest(),
            },
        )


def _seed_full_project(client, container, admin_engine, make_token):
    token = make_token("VA_LEAD", TENANT_A, [])
    lead = auth(token)
    created = client.post(
        f"{API}/projects",
        json={"name": "M3 Report Project", "ai_policy": "DISABLED", "glossary_terms": ["PAY-GW"]},
        headers=lead,
    )
    assert created.status_code == 201, created.text
    pid = created.json()["project_id"]
    assert client.post(f"{API}/projects/{pid}/assets", json={"asset_key": "svc-payment-gw", "owner_team": "Team-Payment", "zone": "APP"}, headers=lead).status_code == 201
    assert client.post(f"{API}/projects/{pid}/assets", json={"asset_key": "ext-user", "owner_team": "External", "zone": "INTERNET"}, headers=lead).status_code == 201
    assert client.post(
        f"{API}/projects/{pid}/flows",
        json={"flow_key": "ext-user->svc-payment-gw:https", "auth_mode": "JWT", "op_type": "MONEY_MUTATION", "data_class": ["PII"]},
        headers=lead,
    ).status_code == 201
    assert client.post(f"{API}/projects/{pid}/diagrams", json={"dfd_xml": SAMPLE_DFD}, headers=lead).status_code == 201

    tm = _create_finding(client, token, pid, title="Missing idempotency on payment", asset_keys=["svc-payment-gw"])
    va_app = _create_finding(client, token, pid, title="CVE APP lib", jira_tag="VA-CVE", owner_type="APP", severity="Critical", rule_id="CVE-2026-0001", target_key="svc-payment-gw", asset_keys=["svc-payment-gw"])
    _create_finding(client, token, pid, title="CVE sidecar", jira_tag="VA-CVE", owner_type="INFRA_SIDECAR", severity="High", rule_id="CVE-2026-0002")
    _create_finding(client, token, pid, title="CVE shared base", jira_tag="VA-CVE", owner_type="SHARED_BASE", severity="Medium", rule_id="CVE-2026-0003", status="SUPPRESSED_BY_VEX", vex_status="NOT_AFFECTED")
    _create_finding(client, token, pid, title="CVE closed", jira_tag="VA-CVE", owner_type="APP", severity="Low", rule_id="CVE-2026-0004", status="CLOSED")

    today = date.today()
    acceptance = client.post(
        f"{API}/projects/{pid}/findings/{tm['finding_id']}/risk-acceptance",
        json={
            "review_date": (today + timedelta(days=60)).isoformat(),
            "external_approver_name": APPROVER,
            "approval_reference": REFERENCE,
            "justification": "Accepted with compensating WAF + monitoring controls",
        },
        headers=lead,
    )
    assert acceptance.status_code == 201, acceptance.text
    snapshot = acceptance.json()
    _seed_assumption(admin_engine, TENANT_A, pid, assumption="Gateway enforces mTLS", due_date=today + timedelta(days=10), status="OPEN")
    return {"token": token, "pid": pid, "tm": tm, "va_app": va_app, "snapshot": snapshot}


# --------------------------------------------------------------------------- WordExporter
def test_word_exporter_builds_valid_docx_with_all_sections_and_no_secrets():
    bundle = ReportBundle(
        project_id="11111111-1111-4111-8111-111111111111",
        project_name="Unit Project",
        generated_at="2026-12-25T00:00:00+00:00",
        project_meta={"tenant_id": TENANT_A, "ai_policy": "DISABLED", "glossary_terms": ["PAY-GW"]},
        assets=[{"asset_key": "svc-payment-gw", "owner_team": "Team-Payment", "zone": "APP", "lifecycle_status": "ACTIVE", "exposure_flags": {"is_public_ingress": True}}],
        flows=[{"flow_key": "ext-user->svc-payment-gw:https", "source_asset_key": "ext-user", "target_asset_key": "svc-payment-gw", "data_class": ["PII"], "auth_mode": "JWT", "op_type": "MONEY_MUTATION", "crosses_trust_boundary": True, "idempotency_implemented": "UNKNOWN", "object_level_authz_verified": "UNKNOWN", "sensitive_logging_masked": "UNKNOWN", "rate_limit_and_lockout_verified": "UNKNOWN", "webhook_hmac_and_replay_verified": "UNKNOWN"}],
        findings=[
            {"finding_id": "f1", "fingerprint": "a" * 64, "jira_tag": "TM-Design", "owner_type": "APP", "owner_team": "Team-Payment", "severity": "High", "vex_status": "AFFECTED", "status": "OPEN", "disposition": "ACCEPT", "risk_acceptance_review_date": "2027-03-01", "external_approver_name": APPROVER, "approval_reference": REFERENCE, "rule_id": "R1", "target_key": "svc-payment-gw", "title": "Missing idempotency", "evidence_summary": "op_type=MONEY_MUTATION", "recommendation": "Use idempotency keys", "affected_asset_keys": ["svc-payment-gw"], "cve_id": None},
            {"finding_id": "f2", "fingerprint": "b" * 64, "jira_tag": "VA-CVE", "owner_type": "APP", "owner_team": "Team-Payment", "severity": "Critical", "vex_status": "AFFECTED", "status": "OPEN", "disposition": "MITIGATE", "rule_id": "CVE-2026-0001", "target_key": "svc-payment-gw", "title": "CVE APP lib", "evidence_summary": "cvss=9.8", "recommendation": "Upgrade", "affected_asset_keys": ["svc-payment-gw"], "cve_id": "CVE-2026-0001"},
            {"finding_id": "f3", "fingerprint": "c" * 64, "jira_tag": "VA-CVE", "owner_type": "INFRA_SIDECAR", "owner_team": "Platform", "severity": "High", "vex_status": "AFFECTED", "status": "OPEN", "disposition": "MITIGATE", "rule_id": "CVE-2026-0002", "target_key": "sidecar", "title": "CVE sidecar", "evidence_summary": "cvss=8.1", "recommendation": "Patch", "affected_asset_keys": [], "cve_id": "CVE-2026-0002"},
            {"finding_id": "f4", "fingerprint": "d" * 64, "jira_tag": "VA-CVE", "owner_type": "SHARED_BASE", "owner_team": "Platform", "severity": "Medium", "vex_status": "NOT_AFFECTED", "status": "SUPPRESSED_BY_VEX", "disposition": "MITIGATE", "rule_id": "CVE-2026-0003", "target_key": "base-image", "title": "CVE shared base", "evidence_summary": "cvss=5.3", "recommendation": "VEX", "affected_asset_keys": [], "cve_id": "CVE-2026-0003"},
        ],
        vex_suppressed=[{"finding_id": "f4", "fingerprint": "d" * 64, "jira_tag": "VA-CVE", "owner_type": "SHARED_BASE", "severity": "Medium", "vex_status": "NOT_AFFECTED", "status": "SUPPRESSED_BY_VEX", "title": "CVE shared base", "affected_asset_keys": [], "cve_id": "CVE-2026-0003"}],
        assumptions=[{"assumption_id": "a1", "assumption": "Gateway enforces mTLS", "impact_if_wrong": "Spoofing", "verifier": "DevInfra", "owner": "Team-Payment", "due_date": "2027-01-01", "status": "OPEN"}],
        snapshots=[{"snapshot_id": "s1", "approved_by": "user-va_lead", "recorded_by": "user-va_lead", "external_approver_name": APPROVER, "approval_reference": REFERENCE, "approved_at": "2026-12-25T00:00:00+00:00", "review_date": "2027-03-01", "frozen_payload_hash": "e" * 64, "finding_id": "f1"}],
        kpi={
            "findings": {"total": 4, "by_severity": {"Critical": 1, "High": 2, "Medium": 1, "Low": 0}, "tm_design": {"total": 1}, "va_cve": {"total": 3}, "vex_suppressed": 1, "pending_decommission": 0},
            "ai_advisory": {"acceptance_rate": 0.6667, "false_positive_rate": 0.3333},
            "governance": {"assumptions_overdue": 0, "risk_acceptance_overdue": 0, "tier1_closure_rate": 0.0},
        },
    )
    data = WordExporter().export(bundle)
    assert data[:2] == b"PK"
    doc, text = _docx_text(data)
    headings = _headings(doc)
    for expected in (
        "1. Thông tin dự án & Scope",
        "2. Tóm tắt Executive KPI",
        "3. Asset / Flow Registry",
        "4. Lỗ hổng thiết kế (TM-Design)",
        "5. Lỗ hổng VA/VEX (VA-CVE)",
        "5.1 APP",
        "5.2 INFRA_SIDECAR",
        "5.3 SHARED_BASE",
        "6. Danh sách VEX Suppressed",
        "7. Bảng Assumptions",
        "8. Danh mục Risk Acceptance / Immutable Snapshots",
    ):
        assert expected in headings, f"missing heading {expected}: {headings}"
    for expected in (
        "Unit Project",
        "svc-payment-gw",
        "ext-user->svc-payment-gw:https",
        "Missing idempotency",
        "CVE APP lib",
        "CVE sidecar",
        "CVE shared base",
        APPROVER,
        REFERENCE,
        "user-va_lead",
        "e" * 64,
        "Gateway enforces mTLS",
        "0.6667",
    ):
        assert expected in text, f"missing content {expected}"
    assert len(doc.tables) >= 10
    assert SECRET_NOTES not in text and SECRET_EVIDENCE not in text


def test_word_export_endpoint_returns_docx_with_grc_fields_and_audit(client, container, admin_engine, make_token):
    seeded = _seed_full_project(client, container, admin_engine, make_token)
    pid = seeded["pid"]
    response = client.post(f"{API}/projects/{pid}/reports/word", headers=auth(seeded["token"]))
    assert response.status_code == 200, response.text
    assert response.headers["content-type"].startswith("application/vnd.openxmlformats-officedocument.wordprocessingml.document")
    assert "attachment" in response.headers["content-disposition"]
    assert response.headers["content-disposition"].endswith('.docx"')
    doc, text = _docx_text(response.content)
    headings = _headings(doc)
    assert "5.1 APP" in headings and "5.2 INFRA_SIDECAR" in headings and "5.3 SHARED_BASE" in headings
    for expected in (
        "M3 Report Project",
        "svc-payment-gw",
        "ext-user->svc-payment-gw:https",
        "Missing idempotency on payment",
        "CVE APP lib",
        "CVE sidecar",
        "CVE shared base",
        "CVE closed",
        APPROVER,
        REFERENCE,
        "user-va_lead",
        seeded["snapshot"]["frozen_payload_hash"],
        "Gateway enforces mTLS",
    ):
        assert expected in text, f"missing {expected}"
    assert SECRET_NOTES not in text
    assert SECRET_EVIDENCE not in text
    assert "sac_exploit_notes" not in text
    assert "va_raw_evidence" not in text

    events = [e["event"] for e in container.audit_sink.read_events(limit=200)]
    exported = [e for e in events if e["event_type"] == "report.word_exported"]
    assert len(exported) == 1
    assert exported[0]["actor_role"] == "VA_LEAD"
    assert exported[0]["metadata"]["exporter"] == "word-docx"
    assert exported[0]["metadata"]["findings"] == 5
    assert exported[0]["metadata"]["snapshots"] == 1

    # DEV_INFRA and PLATFORM_ADMIN are blocked from Word export and preview.
    dev = make_token("DEV_INFRA", TENANT_A, [pid])
    admin = make_token("PLATFORM_ADMIN", TENANT_A, [])
    assert client.post(f"{API}/projects/{pid}/reports/word", headers=auth(dev)).status_code == 403
    assert client.get(f"{API}/projects/{pid}/reports/word/preview", headers=auth(dev)).status_code == 403
    assert client.post(f"{API}/projects/{pid}/reports/word", headers=auth(admin)).status_code == 403
    # VA_ENGINEER (technical role) can export Word.
    engineer = make_token("VA_ENGINEER", TENANT_A, [pid])
    assert client.post(f"{API}/projects/{pid}/reports/word", headers=auth(engineer)).status_code == 200


def test_word_preview_endpoint_returns_structured_sections_without_secrets(client, container, admin_engine, make_token):
    seeded = _seed_full_project(client, container, admin_engine, make_token)
    pid = seeded["pid"]
    response = client.get(f"{API}/projects/{pid}/reports/word/preview", headers=auth(seeded["token"]))
    assert response.status_code == 200, response.text
    body = response.json()
    assert body["project"]["name"] == "M3 Report Project"
    assert body["project"]["ai_policy"] == "DISABLED"
    assert body["kpi"]["findings"]["total"] == 5
    assert {a["asset_key"] for a in body["assets"]} == {"svc-payment-gw", "ext-user"}
    assert [f["flow_key"] for f in body["flows"]] == ["ext-user->svc-payment-gw:https"]
    assert [f["title"] for f in body["tm_findings"]] == ["Missing idempotency on payment"]
    assert set(body["va_findings"].keys()) == {"APP", "INFRA_SIDECAR", "SHARED_BASE"}
    assert {f["title"] for f in body["va_findings"]["APP"]} == {"CVE APP lib", "CVE closed"}
    assert [f["title"] for f in body["va_findings"]["INFRA_SIDECAR"]] == ["CVE sidecar"]
    assert [f["title"] for f in body["va_findings"]["SHARED_BASE"]] == []
    assert [f["title"] for f in body["vex_suppressed"]] == ["CVE shared base"]
    assert [a["assumption"] for a in body["assumptions"]] == ["Gateway enforces mTLS"]
    assert len(body["snapshots"]) == 1
    assert body["snapshots"][0]["external_approver_name"] == APPROVER
    assert body["snapshots"][0]["approval_reference"] == REFERENCE
    assert body["snapshots"][0]["recorded_by"] == "user-va_lead"
    raw = json.dumps(body)
    assert SECRET_NOTES not in raw and SECRET_EVIDENCE not in raw


# --------------------------------------------------------------------------- CycloneDX TM-BOM
def test_cyclonedx_tmbom_exporter_structure_and_vex_mapping():
    bundle = ReportBundle(
        project_id="11111111-1111-4111-8111-111111111111",
        project_name="Unit Project",
        generated_at="2026-12-25T00:00:00+00:00",
        project_meta={"tenant_id": TENANT_A, "ai_policy": "DISABLED"},
        assets=[
            {"asset_key": "svc-payment-gw", "owner_team": "Team-Payment", "zone": "APP", "lifecycle_status": "ACTIVE", "exposure_flags": {"is_public_ingress": True}},
            {"asset_key": "ext-user", "owner_team": "External", "zone": "INTERNET", "lifecycle_status": "ACTIVE", "exposure_flags": {}},
        ],
        flows=[{"flow_key": "ext-user->svc-payment-gw:https", "source_asset_key": "ext-user", "target_asset_key": "svc-payment-gw", "data_class": ["PII"], "auth_mode": "JWT", "op_type": "MONEY_MUTATION", "crosses_trust_boundary": True, "has_object_id_param": False, "idempotency_implemented": "UNKNOWN", "object_level_authz_verified": "UNKNOWN", "sensitive_logging_masked": "UNKNOWN", "rate_limit_and_lockout_verified": "UNKNOWN", "webhook_hmac_and_replay_verified": "UNKNOWN"}],
        findings=[
            {"finding_id": "f-open", "fingerprint": "a" * 64, "jira_tag": "TM-Design", "owner_type": "APP", "owner_team": "Team-Payment", "severity": "High", "vex_status": "AFFECTED", "status": "OPEN", "disposition": "MITIGATE", "rule_id": "R1", "target_key": "svc-payment-gw", "title": "Missing idempotency", "evidence_summary": "op_type=MONEY_MUTATION", "recommendation": "Use idempotency keys", "affected_asset_keys": ["svc-payment-gw"]},
            {"finding_id": "f-closed", "fingerprint": "b" * 64, "jira_tag": "VA-CVE", "owner_type": "APP", "owner_team": "Team-Payment", "severity": "Critical", "vex_status": "AFFECTED", "status": "CLOSED", "disposition": "MITIGATE", "rule_id": "CVE-2026-0001", "target_key": "svc-payment-gw", "title": "CVE closed", "evidence_summary": "cvss=9.8", "recommendation": "Upgrade", "affected_asset_keys": ["svc-payment-gw"], "cve_id": "CVE-2026-0001"},
            {"finding_id": "f-vex", "fingerprint": "c" * 64, "jira_tag": "VA-CVE", "owner_type": "SHARED_BASE", "owner_team": "Platform", "severity": "Medium", "vex_status": "NOT_AFFECTED", "status": "SUPPRESSED_BY_VEX", "disposition": "MITIGATE", "rule_id": "CVE-2026-0003", "target_key": "base-image", "title": "CVE suppressed", "evidence_summary": "cvss=5.3", "recommendation": "VEX", "affected_asset_keys": [], "cve_id": "CVE-2026-0003"},
            {"finding_id": "f-fixed", "fingerprint": "d" * 64, "jira_tag": "VA-CVE", "owner_type": "INFRA_SIDECAR", "owner_team": "Platform", "severity": "Low", "vex_status": "FIXED", "status": "OPEN", "disposition": "MITIGATE", "rule_id": "CVE-2026-0004", "target_key": "sidecar", "title": "CVE fixed", "evidence_summary": "cvss=2.1", "recommendation": "Patch", "affected_asset_keys": [], "cve_id": "CVE-2026-0004"},
        ],
        assumptions=[{"assumption_id": "a1", "assumption": "Gateway enforces mTLS", "impact_if_wrong": "Spoofing", "verifier": "DevInfra", "owner": "Team-Payment", "due_date": "2027-01-01", "status": "OPEN", "updated_at": "2026-12-25T00:00:00+00:00"}],
        snapshots=[{"snapshot_id": "s1", "approved_by": "user-va_lead", "recorded_by": "user-va_lead", "external_approver_name": APPROVER, "approval_reference": REFERENCE, "approved_at": "2026-12-25T00:00:00+00:00", "review_date": "2027-03-01", "frozen_payload_hash": "e" * 64, "finding_id": "f-open"}],
    )
    data = CycloneDxTmBomExporter().export(bundle)
    bom = json.loads(data.decode("utf-8"))
    assert bom["bomFormat"] == "CycloneDX"
    assert bom["specVersion"] == "1.5"
    assert bom["serialNumber"].startswith("urn:uuid:")
    assert bom["version"] == 1
    assert bom["metadata"]["tools"][0]["name"] == "sac-tm-tmbom-exporter"
    assert bom["metadata"]["tools"][0]["version"] == "2.0.0"
    props = {p["name"]: p["value"] for p in bom["metadata"]["properties"]}
    assert props["sac:tmbom:schema"] == "sac-tm.tmbom.v2"
    assert props["sac:project_id"] == bundle.project_id
    assert bom["metadata"]["component"]["bom-ref"] == f"project:{bundle.project_id}"

    component_refs = {c["bom-ref"] for c in bom["components"]}
    assert component_refs == {"asset:svc-payment-gw", "asset:ext-user"}
    service_refs = {s["bom-ref"] for s in bom["services"]}
    assert service_refs == {"flow:ext-user->svc-payment-gw:https"}
    deps = {d["ref"]: d["dependsOn"] for d in bom["dependencies"]}
    assert deps["flow:ext-user->svc-payment-gw:https"] == ["asset:ext-user", "asset:svc-payment-gw"]
    assert deps["asset:svc-payment-gw"] == ["flow:ext-user->svc-payment-gw:https"]
    assert deps["asset:ext-user"] == []

    vulns = {v["bom-ref"]: v for v in bom["vulnerabilities"]}
    assert set(vulns) == {"finding:f-open", "finding:f-closed", "finding:f-vex", "finding:f-fixed"}
    assert vulns["finding:f-open"]["analysis"]["state"] == "exploitable"
    assert vulns["finding:f-closed"]["analysis"]["state"] == "resolved"
    assert vulns["finding:f-vex"]["analysis"]["state"] == "not_affected"
    assert vulns["finding:f-fixed"]["analysis"]["state"] == "not_affected"
    assert vulns["finding:f-open"]["ratings"][0]["severity"] == "high"
    assert vulns["finding:f-closed"]["ratings"][0]["severity"] == "critical"
    assert vulns["finding:f-vex"]["ratings"][0]["severity"] == "medium"
    assert vulns["finding:f-fixed"]["ratings"][0]["severity"] == "low"
    assert vulns["finding:f-open"]["affects"] == [{"ref": "asset:svc-payment-gw"}]
    assert vulns["finding:f-closed"]["id"] == "CVE-2026-0001"
    vprops = {p["name"]: p["value"] for p in vulns["finding:f-open"]["properties"]}
    assert vprops["sac:jira_tag"] == "TM-Design"
    assert vprops["sac:owner_type"] == "APP"

    assert len(bom["annotations"]) == 2
    kinds = [next(p["value"] for p in a["properties"] if p["name"] == "sac:annotation_kind") for a in bom["annotations"]]
    assert kinds == ["assumption", "risk_acceptance_snapshot"]
    snapshot_ann = bom["annotations"][1]
    assert "finding:f-open" in snapshot_ann["subjects"]
    assert APPROVER in snapshot_ann["text"]
    assert REFERENCE in snapshot_ann["text"]
    assert "e" * 64 in snapshot_ann["text"]
    assert SECRET_NOTES not in data.decode("utf-8") and SECRET_EVIDENCE not in data.decode("utf-8")


def test_tmbom_endpoint_returns_cyclonedx_json_and_audit(client, container, admin_engine, make_token):
    seeded = _seed_full_project(client, container, admin_engine, make_token)
    pid = seeded["pid"]
    response = client.post(f"{API}/projects/{pid}/reports/tmbom", headers=auth(seeded["token"]))
    assert response.status_code == 200, response.text
    assert response.headers["content-type"].startswith("application/json")
    assert "attachment" in response.headers["content-disposition"]
    assert response.headers["content-disposition"].endswith('-tmbom.json"')
    bom = response.json()
    assert bom["bomFormat"] == "CycloneDX"
    assert bom["specVersion"] == "1.5"
    assert {c["name"] for c in bom["components"]} == {"svc-payment-gw", "ext-user"}
    assert [s["name"] for s in bom["services"]] == ["ext-user->svc-payment-gw:https"]
    assert len(bom["vulnerabilities"]) == 5
    states = {v["description"]: v["analysis"]["state"] for v in bom["vulnerabilities"]}
    assert states["Missing idempotency on payment"] == "exploitable"
    assert states["CVE closed"] == "resolved"
    assert states["CVE shared base"] == "not_affected"
    assert len(bom["annotations"]) == 2
    raw = json.dumps(bom)
    assert SECRET_NOTES not in raw and SECRET_EVIDENCE not in raw

    events = [e["event"] for e in container.audit_sink.read_events(limit=200)]
    exported = [e for e in events if e["event_type"] == "report.tmbom_exported"]
    assert len(exported) == 1
    assert exported[0]["metadata"]["exporter"] == "cyclonedx-tmbom"
    assert exported[0]["metadata"]["findings"] == 5

    # DEV_INFRA can export TM-BOM (read role) but PLATFORM_ADMIN cannot.
    dev = make_token("DEV_INFRA", TENANT_A, [pid])
    assert client.post(f"{API}/projects/{pid}/reports/tmbom", headers=auth(dev)).status_code == 200
    admin = make_token("PLATFORM_ADMIN", TENANT_A, [])
    assert client.post(f"{API}/projects/{pid}/reports/tmbom", headers=auth(admin)).status_code == 403
    other_tenant = make_token("VA_LEAD", TENANT_B, [])
    assert client.post(f"{API}/projects/{pid}/reports/tmbom", headers=auth(other_tenant)).status_code == 404


# --------------------------------------------------------------------------- KPI Dashboard
def test_kpi_endpoint_formulas_and_governance_metrics(client, container, admin_engine, make_token):
    token = make_token("VA_LEAD", TENANT_A, [])
    lead = auth(token)
    created = client.post(f"{API}/projects", json={"name": "KPI Project", "ai_policy": "DISABLED"}, headers=lead)
    assert created.status_code == 201
    pid = created.json()["project_id"]
    today = date.today()

    # Findings: 5 total across severities/tags/owner types/statuses.
    _create_finding(client, token, pid, title="TM Critical closed", severity="Critical", status="CLOSED")
    tm_high = _create_finding(client, token, pid, title="TM High open", severity="High", status="OPEN")
    va_high = _create_finding(client, token, pid, title="VA High open", jira_tag="VA-CVE", owner_type="APP", severity="High", status="OPEN", rule_id="CVE-1")
    _create_finding(client, token, pid, title="VA Medium vex", jira_tag="VA-CVE", owner_type="INFRA_SIDECAR", severity="Medium", status="SUPPRESSED_BY_VEX", vex_status="NOT_AFFECTED", rule_id="CVE-2")
    _create_finding(client, token, pid, title="VA Low decommission", jira_tag="VA-CVE", owner_type="SHARED_BASE", severity="Low", status="PENDING_DECOMMISSION", rule_id="CVE-3")

    # Risk acceptance: one overdue, one due soon, one far future.
    for finding, review_date in (
        (tm_high, today - timedelta(days=5)),
        (va_high, today + timedelta(days=10)),
        ({"finding_id": None}, None),
    ):
        if finding["finding_id"] is None:
            continue
        resp = client.post(
            f"{API}/projects/{pid}/findings/{finding['finding_id']}/risk-acceptance",
            json={
                "review_date": review_date.isoformat(),
                "external_approver_name": APPROVER,
                "approval_reference": REFERENCE,
                "justification": "Accepted with compensating controls for KPI test",
            },
            headers=lead,
        )
        assert resp.status_code == 201, resp.text

    # Assumptions: 2 overdue (OPEN + REFUTED), 1 VERIFIED overdue (not counted), 1 future OPEN.
    _seed_assumption(admin_engine, TENANT_A, pid, assumption="Overdue open", due_date=today - timedelta(days=10), status="OPEN")
    _seed_assumption(admin_engine, TENANT_A, pid, assumption="Overdue refuted", due_date=today - timedelta(days=1), status="REFUTED")
    _seed_assumption(admin_engine, TENANT_A, pid, assumption="Verified overdue", due_date=today - timedelta(days=10), status="VERIFIED")
    _seed_assumption(admin_engine, TENANT_A, pid, assumption="Future open", due_date=today + timedelta(days=10), status="OPEN")

    # AI proposals: 2 ACCEPTED, 1 DISMISSED, 2 PENDING_REVIEW.
    _seed_proposal(admin_engine, TENANT_A, pid, title="AI 1", status="ACCEPTED")
    _seed_proposal(admin_engine, TENANT_A, pid, title="AI 2", status="ACCEPTED")
    _seed_proposal(admin_engine, TENANT_A, pid, title="AI 3", status="DISMISSED")
    _seed_proposal(admin_engine, TENANT_A, pid, title="AI 4", status="PENDING_REVIEW")
    _seed_proposal(admin_engine, TENANT_A, pid, title="AI 5", status="PENDING_REVIEW")

    response = client.get(f"{API}/projects/{pid}/kpi", headers=lead)
    assert response.status_code == 200, response.text
    kpi = response.json()
    assert kpi["project_id"] == pid
    findings = kpi["findings"]
    assert findings["total"] == 5
    assert findings["by_severity"] == {"Critical": 1, "High": 2, "Medium": 1, "Low": 1}
    assert findings["by_jira_tag"] == {"TM-Design": 2, "VA-CVE": 3}
    assert findings["by_owner_type"] == {"APP": 3, "INFRA_SIDECAR": 1, "SHARED_BASE": 1}
    assert findings["by_status"]["CLOSED"] == 1
    assert findings["by_status"]["OPEN"] == 2
    assert findings["by_status"]["SUPPRESSED_BY_VEX"] == 1
    assert findings["by_status"]["PENDING_DECOMMISSION"] == 1
    assert findings["tm_design"] == {"total": 2, "by_severity": {"Critical": 1, "High": 1, "Medium": 0, "Low": 0}}
    assert findings["va_cve"] == {"total": 3, "by_severity": {"Critical": 0, "High": 1, "Medium": 1, "Low": 1}}
    assert findings["vex_suppressed"] == 1
    assert findings["pending_decommission"] == 1

    ai = kpi["ai_advisory"]
    assert ai["has_proposals"] is True
    assert ai["total"] == 5
    assert ai["pending_review"] == 2
    assert ai["accepted"] == 2
    assert ai["dismissed"] == 1
    assert ai["reviewed"] == 3
    assert ai["acceptance_rate"] == 0.6667
    assert ai["false_positive_rate"] == 0.3333

    gov = kpi["governance"]
    assert gov["assumptions_total"] == 4
    assert gov["assumptions_overdue"] == 2
    assert gov["risk_acceptance_total"] == 2
    assert gov["risk_acceptance_overdue"] == 1
    assert gov["risk_acceptance_due_soon"] == 1
    assert gov["tier1_total"] == 3
    assert gov["tier1_closed"] == 1
    assert gov["tier1_closure_rate"] == 0.3333

    # Read roles can view KPI; PLATFORM_ADMIN cannot; other tenant gets 404.
    for role in ("VA_ENGINEER", "DEV_INFRA"):
        assert client.get(f"{API}/projects/{pid}/kpi", headers=auth(make_token(role, TENANT_A, [pid]))).status_code == 200
    assert client.get(f"{API}/projects/{pid}/kpi", headers=auth(make_token("PLATFORM_ADMIN", TENANT_A, []))).status_code == 403
    assert client.get(f"{API}/projects/{pid}/kpi", headers=auth(make_token("VA_LEAD", TENANT_B, []))).status_code == 404


def test_kpi_empty_project_returns_none_rates(client, admin_engine, make_token):
    pid = seed_project(admin_engine, TENANT_A, "Empty KPI Project")
    token = make_token("VA_LEAD", TENANT_A, [])
    response = client.get(f"{API}/projects/{pid}/kpi", headers=auth(token))
    assert response.status_code == 200, response.text
    kpi = response.json()
    assert kpi["findings"]["total"] == 0
    assert kpi["findings"]["by_severity"] == {"Critical": 0, "High": 0, "Medium": 0, "Low": 0}
    assert kpi["findings"]["vex_suppressed"] == 0
    assert kpi["findings"]["pending_decommission"] == 0
    assert kpi["ai_advisory"]["has_proposals"] is False
    assert kpi["ai_advisory"]["total"] == 0
    assert kpi["ai_advisory"]["acceptance_rate"] is None
    assert kpi["ai_advisory"]["false_positive_rate"] is None
    assert kpi["governance"]["assumptions_overdue"] == 0
    assert kpi["governance"]["risk_acceptance_overdue"] == 0
    assert kpi["governance"]["risk_acceptance_due_soon"] == 0
    assert kpi["governance"]["tier1_closure_rate"] is None
