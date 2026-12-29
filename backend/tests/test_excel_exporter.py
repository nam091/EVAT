from __future__ import annotations

import io
import json
from pathlib import Path

import yaml
from openpyxl import load_workbook
from sqlalchemy import text

from app.adapters.excel_exporter import Excel6SheetExporter, SHEET_NAMES
from app.ports.exporter import ReportBundle
from tests.conftest import auth
from tests.helpers import TENANT_A, fingerprint_for, seed_asset, seed_flow, seed_project

API = "/api/v1"
FIXTURES = Path(__file__).parent / "fixtures"
SAMPLE_DIR = FIXTURES / "sample_data"


def test_exporter_produces_six_sheets_with_expected_content() -> None:
    bundle = ReportBundle(
        project_id="p1",
        project_name="Payments",
        generated_at="2026-12-25T00:00:00+00:00",
        assets=[
            {
                "asset_key": "svc-payment-gw",
                "owner_team": "Team-Payment",
                "zone": "APP",
                "exposure_flags": {
                    "is_public_ingress": True,
                    "has_custom_nginx_snippet": True,
                    "has_cloud_iam_role": False,
                    "runs_as_root_or_privileged": True,
                    "mounts_host_path": False,
                    "has_sensitive_plaintext_env": True,
                    "has_sensitive_cli_arg": True,
                    "has_network_policy_ingress": False,
                    "has_network_policy_egress": False,
                    "has_overly_permissive_netpol": False,
                },
                "on_diagram": True,
                "description": "",
            }
        ],
        flows=[
            {
                "flow_key": "ext-user->svc-payment-gw:https",
                "owner_team": "Team-Payment",
                "crosses_trust_boundary": True,
                "data_class": ["FINANCIAL_TX"],
                "auth_mode": "WEBHOOK_SIGNATURE",
                "op_type": "MONEY_MUTATION",
                "on_diagram": False,
            }
        ],
        findings=[
            {
                "fingerprint": "a" * 64,
                "jira_tag": "TM-Design",
                "rule_id": "R1",
                "target_key": "ext-user->svc-payment-gw:https",
                "severity": "High",
                "title": "Race condition",
                "evidence_summary": "idempotency_implemented=VERIFIED_FALSE",
                "owner_team": "Team-Payment",
                "recommendation": "Use idempotency keys",
                "status": "OPEN",
                "jira_issue_key": "SAC-1",
            },
            {
                "fingerprint": "b" * 64,
                "jira_tag": "VA-CVE",
                "owner_type": "INFRA_SIDECAR",
                "owner_team": "Platform-Infra",
                "affected_asset_keys": ["svc-auth", "svc-payment-gw"],
                "source_ref": "docker.io/istio/proxyv2",
                "cve_id": "CVE-2025-2002",
                "severity": "Critical",
                "vex_status": "AFFECTED",
                "title": "Envoy bug",
                "status": "OPEN",
                "jira_issue_key": None,
            },
            {
                "fingerprint": "c" * 64,
                "jira_tag": "VA-CVE",
                "owner_type": "APP",
                "owner_team": "Team-Payment",
                "affected_asset_keys": ["svc-payment-gw"],
                "source_ref": "registry.local/payment-gw",
                "cve_id": "CVE-2025-1099",
                "severity": "Critical",
                "vex_status": "NOT_AFFECTED",
                "title": "Unused parser",
                "status": "SUPPRESSED_BY_VEX",
                "jira_action": "SUPPRESSED_BY_VEX",
            },
        ],
        questions=[
            {
                "rule_id": "R2",
                "flow_key": "ext-user->svc-payment-gw:https",
                "owner_team": "Team-Payment",
                "verification_field": "object_level_authz_verified",
                "current_state": "UNKNOWN",
                "question_for_dev": "BOLA checked?",
                "if_false_severity": "High",
            }
        ],
        unmapped=[
            {
                "unmapped_target": "registry.local/legacy-shadow-svc",
                "total_findings": 2,
                "severity_breakdown": {"High": 1, "Medium": 1},
                "sample_cves": ["CVE-2025-9999", "CVE-2025-9998"],
                "bound_asset_key": None,
                "bound_owner_type": None,
                "status": "OPEN",
            }
        ],
        vex_suppressed=[
            {
                "fingerprint": "c" * 64,
                "cve_id": "CVE-2025-1099",
                "severity": "Critical",
                "vex_status": "NOT_AFFECTED",
                "jira_action": "SUPPRESSED_BY_VEX",
                "affected_asset_keys": ["svc-payment-gw"],
                "source_ref": "registry.local/payment-gw",
                "title": "Unused parser",
            }
        ],
    )
    data = Excel6SheetExporter().export(bundle)
    wb = load_workbook(io.BytesIO(data))
    assert tuple(wb.sheetnames) == SHEET_NAMES
    assert wb.sheetnames == [
        "01_Asset_Flow_Registry",
        "02_Design_Threats",
        "03_Correlated_VA_Findings",
        "04_Unmapped_Queue",
        "05_Comodeling_Questions",
        "06_VEX_Suppressed",
    ]

    ws1 = wb["01_Asset_Flow_Registry"]
    assert ws1["A1"].value == "Type"
    assert ws1.max_row == 3
    assert ws1["A2"].value == "ASSET"
    assert ws1["B2"].value == "svc-payment-gw"
    assert ws1["E2"].value == "OK"
    assert ws1["A3"].value == "FLOW"
    assert ws1["E3"].value == "NOT_ON_DIAGRAM"

    ws2 = wb["02_Design_Threats"]
    assert ws2["A1"].value == "Fingerprint"
    assert ws2.max_row == 2
    assert ws2["C2"].value == "R1"
    assert ws2["E2"].value == "High"
    assert ws2["L2"].value == "SAC-1"
    assert len(ws2.data_validations.dataValidation) >= 1

    ws3 = wb["03_Correlated_VA_Findings"]
    assert ws3.max_row == 2
    assert ws3["C2"].value == "INFRA_SIDECAR"
    assert ws3["E2"].value == "svc-auth, svc-payment-gw"
    assert ws3["G2"].value == "CVE-2025-2002"

    ws4 = wb["04_Unmapped_Queue"]
    assert ws4.max_row == 2
    assert ws4["A2"].value == "registry.local/legacy-shadow-svc"
    assert ws4["C2"].value == "High:1, Medium:1"

    ws5 = wb["05_Comodeling_Questions"]
    assert ws5.max_row == 2
    assert ws5["A2"].value == "R2"

    ws6 = wb["06_VEX_Suppressed"]
    assert ws6.max_row == 2
    assert ws6["A2"].value == "CVE-2025-1099"
    assert ws6["D2"].value == "SUPPRESSED_BY_VEX"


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


def test_excel_report_endpoint_after_ingestion_has_six_populated_sheets(client, make_token, admin_engine) -> None:
    pid = _seed_sample_project(admin_engine)
    sac = make_token("VA_LEAD", TENANT_A, [str(pid)])
    assert client.post(f"{API}/projects/{pid}/ingest/k8s", json=_k8s_payload(), headers=auth(sac)).status_code == 200
    csv_text = (SAMPLE_DIR / "sample_va_findings.csv").read_text()
    assert client.post(f"{API}/projects/{pid}/ingest/va", json={"csv_text": csv_text}, headers=auth(sac)).status_code == 200
    diagram = (SAMPLE_DIR / "sample_system_dfd_v0.drawio").read_text()
    assert client.post(f"{API}/projects/{pid}/diagrams", json={"dfd_xml": diagram}, headers=auth(sac)).status_code == 201

    resp = client.post(f"{API}/projects/{pid}/reports/excel", headers=auth(sac))
    assert resp.status_code == 200, resp.text
    assert resp.headers["content-type"].startswith("application/vnd.openxmlformats-officedocument.spreadsheetml.sheet")
    assert "attachment" in resp.headers["content-disposition"]

    wb = load_workbook(io.BytesIO(resp.content))
    assert tuple(wb.sheetnames) == SHEET_NAMES

    ws1 = wb["01_Asset_Flow_Registry"]
    assert ws1.max_row == 1 + 7 + 3
    types = [ws1.cell(row=r, column=1).value for r in range(2, ws1.max_row + 1)]
    assert types.count("ASSET") == 7
    assert types.count("FLOW") == 3
    for r in range(2, ws1.max_row + 1):
        assert ws1.cell(row=r, column=5).value == "OK"

    ws2 = wb["02_Design_Threats"]
    assert ws2.max_row == 1 + 10
    rule_ids = {ws2.cell(row=r, column=3).value for r in range(2, ws2.max_row + 1)}
    assert {"R1", "R5c", "R6", "R6-SNIPPET", "R7", "R8", "CIS-K8S-5.2.1"} <= rule_ids

    ws3 = wb["03_Correlated_VA_Findings"]
    assert ws3.max_row == 1 + 4
    cves = {ws3.cell(row=r, column=7).value for r in range(2, ws3.max_row + 1)}
    assert cves == {"CVE-2025-1001", "CVE-2025-2002", "CVE-2025-3003", "CVE-2025-4004"}

    ws4 = wb["04_Unmapped_Queue"]
    assert ws4.max_row == 2
    assert ws4["A2"].value == "registry.local/legacy-shadow-svc"
    assert ws4["B2"].value == 2

    ws5 = wb["05_Comodeling_Questions"]
    assert ws5.max_row == 1 + 4
    assert {ws5.cell(row=r, column=1).value for r in range(2, ws5.max_row + 1)} == {"R2", "R4", "R5b", "TCVN-A.12.4.1"}

    ws6 = wb["06_VEX_Suppressed"]
    assert ws6.max_row == 1 + 2
    assert {ws6.cell(row=r, column=1).value for r in range(2, ws6.max_row + 1)} == {"CVE-2025-1099", "CVE-2025-1098"}


def test_excel_export_never_contains_sac_only_payloads(client, make_token, admin_engine) -> None:
    pid = seed_project(admin_engine, TENANT_A, "Secret Export Project")
    sac = make_token("VA_LEAD", TENANT_A, [str(pid)])
    body = {
        "fingerprint": fingerprint_for(pid, "Secret finding"),
        "jira_tag": "TM-Design",
        "owner_type": "APP",
        "owner_team": "Team-Payment",
        "severity": "High",
        "title": "Secret finding",
        "rule_id": "R1",
        "evidence_summary": "idempotency_implemented=VERIFIED_FALSE",
        "recommendation": "Use idempotency keys",
        "affected_asset_keys": [],
        "sac_exploit_notes": "SECRET-EXPLOIT-NOTE-XYZ",
        "va_raw_evidence": "RAW-EVIDENCE-SECRET",
    }
    assert client.post(f"{API}/projects/{pid}/findings", json=body, headers=auth(sac)).status_code == 201
    resp = client.post(f"{API}/projects/{pid}/reports/excel", headers=auth(sac))
    assert resp.status_code == 200
    wb = load_workbook(io.BytesIO(resp.content))
    for ws in wb.worksheets:
        for row in ws.iter_rows(values_only=True):
            for value in row:
                if isinstance(value, str):
                    assert "SECRET-EXPLOIT-NOTE-XYZ" not in value
                    assert "RAW-EVIDENCE-SECRET" not in value
    # DEV_INFRA (read role) may export too, but still gets no SAC-only payloads.
    dev = make_token("DEV_INFRA", TENANT_A, [str(pid)])
    assert client.post(f"{API}/projects/{pid}/reports/excel", headers=auth(dev)).status_code == 200
