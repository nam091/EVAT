from __future__ import annotations

import json
from io import BytesIO

from docx import Document

from app.adapters.word_exporter import WordExporter
from app.ports.exporter import ReportBundle
from tests.conftest import auth
from tests.helpers import TENANT_A, seed_asset, seed_finding, seed_flow, seed_project

API = "/api/v1"
SECRET_NOTES = "SECRET-NOTES-123"
SECRET_EVIDENCE = "RAW-EVIDENCE-XYZ"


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


def _seed_kill_chain_project(admin_engine):
    pid = seed_project(admin_engine, TENANT_A, "M4 Kill Chain Report")
    seed_asset(admin_engine, TENANT_A, pid, "people-customer", zone="EXTERNAL", selectors={"component_type": "people_actor", "privilege_tier": "STANDARD_USER"}, exposure_flags={"has_mfa": False})
    seed_asset(admin_engine, TENANT_A, pid, "ing-public", zone="DMZ", selectors={"component_type": "ingress_gateway"}, exposure_flags={"is_public_ingress": True, "has_network_policy_ingress": False, "has_network_policy_egress": False})
    seed_asset(admin_engine, TENANT_A, pid, "db-core", zone="DATA", selectors={"component_type": "database"}, exposure_flags={"has_network_policy_ingress": False})
    seed_flow(admin_engine, TENANT_A, pid, "people-customer->ing-public:https", source="people-customer", target="ing-public", auth_mode="NONE", crosses_trust_boundary=True)
    seed_flow(admin_engine, TENANT_A, pid, "ing-public->db-core:https", source="ing-public", target="db-core", auth_mode="JWT", crosses_trust_boundary=True)
    seed_finding(
        admin_engine,
        TENANT_A,
        pid,
        title="DB CVE",
        jira_tag="VA-CVE",
        severity="Critical",
        rule_id="CVE-2026-0001",
        target_key="db-core",
        notes_enc=SECRET_NOTES.encode(),
        evidence_enc=SECRET_EVIDENCE.encode(),
    )
    return pid


def test_word_exporter_kill_chain_section_and_no_secret_leak() -> None:
    bundle = ReportBundle(
        project_id="11111111-1111-4111-8111-111111111111",
        project_name="Kill Chain Unit",
        generated_at="2026-12-27T00:00:00+00:00",
        project_meta={"tenant_id": TENANT_A, "ai_policy": "DISABLED"},
        assets=[{"asset_key": "people-customer", "zone": "EXTERNAL", "owner_team": "External", "lifecycle_status": "ACTIVE", "exposure_flags": {"has_mfa": False}}],
        flows=[{"flow_key": "people-customer->ing-public:https", "source_asset_key": "people-customer", "target_asset_key": "ing-public", "data_class": ["PII"], "auth_mode": "NONE", "op_type": "WRITE", "crosses_trust_boundary": True}],
        kill_chain=[
            {
                "scenario_id": "s1",
                "scenario_name": "Tấn công từ Internet",
                "entry_asset_key": "people-customer",
                "target_asset_key": "db-core",
                "actor_mode": "COMPROMISED",
                "summary": {
                    "total_steps": 2,
                    "exploited_nodes": 1,
                    "blocked_nodes": 0,
                    "conditional_nodes": 0,
                    "peak_privilege": "OPERATOR",
                    "affected_crown_jewels": ["db-core"],
                    "target_reached": True,
                },
                "steps": [
                    {"step_no": 1, "phase": "ENTRY", "asset_key": "people-customer", "flow_key": None, "mitre_technique": None, "status": "EXPLOITED", "privilege_before": "STANDARD_USER", "privilege_after": "STANDARD_USER", "log_message": "Bắt đầu mô phỏng từ people-customer"},
                    {"step_no": 2, "phase": "FLOW_TRAVERSE", "asset_key": None, "flow_key": "people-customer->ing-public:https", "mitre_technique": "T1021", "status": "EXPLOITED", "privilege_before": "STANDARD_USER", "privilege_after": "OPERATOR", "log_message": "Kẻ tấn công đi qua luồng cắt ranh giới không xác thực."},
                ],
            }
        ],
    )
    data = WordExporter().export(bundle)
    assert data[:2] == b"PK"
    doc, text = _docx_text(data)
    headings = _headings(doc)
    assert "9. Kịch bản Đường tấn công & Đánh giá Tự động (Posture & Kill Chain)" in headings
    assert "9.1 Đánh giá Tự động (Posture Suite)" in headings
    assert "9.2 Tấn công từ Internet" in headings
    for expected in ("people-customer", "db-core", "Tài khoản bị chiếm quyền", "Vận hành", "FLOW_TRAVERSE", "T1021", "Kẻ tấn công đi qua luồng cắt ranh giới không xác thực."):
        assert expected in text, f"missing {expected}"
    assert SECRET_NOTES not in text and SECRET_EVIDENCE not in text


def test_word_preview_and_export_include_saved_scenario_kill_chain(client, admin_engine, make_token) -> None:
    pid = _seed_kill_chain_project(admin_engine)
    lead = auth(make_token("VA_LEAD", TENANT_A, [str(pid)]))
    generated = client.post(f"{API}/projects/{pid}/risks/auto-generate", headers=lead)
    assert generated.status_code == 200, generated.text
    assets = client.get(f"{API}/projects/{pid}/assets", headers=lead).json()
    by_key = {asset["asset_key"]: asset for asset in assets}
    scenario = client.post(
        f"{API}/projects/{pid}/simulations/scenarios",
        json={
            "name": "Khách hàng -> DB trọng yếu",
            "entry_asset_id": by_key["people-customer"]["asset_id"],
            "target_asset_id": by_key["db-core"]["asset_id"],
            "actor_mode": "COMPROMISED",
        },
        headers=lead,
    )
    assert scenario.status_code == 201, scenario.text

    preview = client.get(f"{API}/projects/{pid}/reports/word/preview", headers=lead)
    assert preview.status_code == 200, preview.text
    body = preview.json()
    assert len(body["kill_chain"]) == 1
    assert set(body["posture"]) >= {"confidence", "toxic_combinations", "dynamic_playbooks", "blast_radius", "choke_points", "summary"}
    assert body["posture"]["summary"]["total_checks"] == 7
    chain = body["kill_chain"][0]
    assert chain["scenario_name"] == "Khách hàng -> DB trọng yếu"
    assert chain["entry_asset_key"] == "people-customer"
    assert chain["target_asset_key"] == "db-core"
    assert chain["summary"]["target_reached"] is True
    assert chain["summary"]["peak_privilege"] == "PRIVILEGED_ADMIN"
    assert any(step["phase"] == "PRIVILEGE_ESCALATION" for step in chain["steps"])
    raw_preview = json.dumps(body, ensure_ascii=False)
    assert SECRET_NOTES not in raw_preview and SECRET_EVIDENCE not in raw_preview

    exported = client.post(f"{API}/projects/{pid}/reports/word", headers=lead)
    assert exported.status_code == 200, exported.text
    doc, text = _docx_text(exported.content)
    headings = _headings(doc)
    assert "9. Kịch bản Đường tấn công & Đánh giá Tự động (Posture & Kill Chain)" in headings
    assert "9.1 Đánh giá Tự động (Posture Suite)" in headings
    assert "9.2 Khách hàng -> DB trọng yếu" in headings
    for expected in ("people-customer", "db-core", "Quản trị đặc quyền", "PRIVILEGE_ESCALATION", "Nhật ký khai thác", "Độ tin cậy mô hình", "TC-04", "PB-01"):
        assert expected in text, f"missing {expected}"
    assert SECRET_NOTES not in text and SECRET_EVIDENCE not in text
    assert "sac_exploit_notes" not in text and "va_raw_evidence" not in text


def test_word_preview_falls_back_to_confirmed_risks_without_scenarios(client, admin_engine, make_token) -> None:
    pid = _seed_kill_chain_project(admin_engine)
    lead = auth(make_token("VA_LEAD", TENANT_A, [str(pid)]))
    generated = client.post(f"{API}/projects/{pid}/risks/auto-generate", headers=lead)
    assert generated.status_code == 200, generated.text
    risks = client.get(f"{API}/projects/{pid}/risks", headers=lead).json()
    target = next(risk for risk in risks if risk["rule_id"] == "PEOPLE-003")
    updated = client.patch(f"{API}/projects/{pid}/risks/{target['risk_id']}", json={"review_status": "CONFIRMED"}, headers=lead)
    assert updated.status_code == 200, updated.text
    preview = client.get(f"{API}/projects/{pid}/reports/word/preview", headers=lead)
    assert preview.status_code == 200, preview.text
    body = preview.json()
    assert body["scenarios"] == []
    assert len(body["kill_chain"]) >= 1
    assert body["kill_chain"][0]["scenario_name"].startswith("Rủi ro đã xác nhận tại ")
    assert body["kill_chain"][0]["entry_asset_key"] == "people-customer"
    assert body["kill_chain"][0]["steps"]
