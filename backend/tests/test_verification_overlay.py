from __future__ import annotations

import io
from uuid import uuid4

import pytest
from docx import Document
from openpyxl import load_workbook
from sqlalchemy import text
from sqlalchemy.exc import DBAPIError

from app.core.config import Settings
from app.core.db import rls_session
from app.engines.verification_engine import (
    VerificationValidationError,
    compute_residual_risk,
    compute_verification_outcome,
    validate_verification_payload,
)
from tests.conftest import auth
from tests.helpers import TENANT_A, TENANT_B, seed_finding, seed_project

API = "/api/v1"


def _docx_text(data: bytes) -> str:
    doc = Document(io.BytesIO(data))
    parts = [p.text for p in doc.paragraphs]
    for table in doc.tables:
        for row in table.rows:
            for cell in row.cells:
                parts.append(cell.text)
    return "\n".join(parts)


def _payload(**overrides):
    base = {
        "source_domain": "VA",
        "finding_ref_id": "finding-ref-1",
        "original_severity": "HIGH",
        "verification_status": "UNVERIFIED",
        "compensating_control_type": None,
        "evidence_note": "",
        "evidence_ref": None,
    }
    base.update(overrides)
    return base


# --------------------------------------------------------------------------- engine


def test_engine_residual_risk_matrix_is_deterministic() -> None:
    # UNVERIFIED / CONFIRMED keep original severity.
    for status in ("UNVERIFIED", "CONFIRMED"):
        out = compute_verification_outcome(**_payload(original_severity="HIGH", verification_status=status))
        assert out["original_severity"] == "HIGH"
        assert out["residual_severity"] == "HIGH"
        assert out["lateral_movement_warning"] is False
        assert out["effective_exposure"] == "PUBLIC"

    # FALSE_POSITIVE / NOT_APPLICABLE keep original but residual INFO and exposure N/A.
    for status in ("FALSE_POSITIVE", "NOT_APPLICABLE"):
        out = compute_verification_outcome(
            **_payload(
                source_domain="NETWORK",
                original_severity="CRITICAL",
                verification_status=status,
                evidence_note="validated with packet capture",
            )
        )
        assert out["original_severity"] == "CRITICAL"
        assert out["residual_severity"] == "INFO"
        assert out["effective_exposure"] == "NOT_APPLICABLE"
        assert out["lateral_movement_warning"] is False

    # Strong isolation controls drop 2 steps when no lateral/privileged/critical signal.
    strong_expected = {
        "INTERNAL_ONLY": ("CRITICAL", "MEDIUM", "INTERNAL"),
        "SEGMENTATION": ("CRITICAL", "MEDIUM", "ISOLATED"),
        "K8S_NETWORK_POLICY": ("HIGH", "LOW", "ISOLATED"),
        "MTLS_AUTH": ("MEDIUM", "INFO", "FILTERED_INTERNAL"),
    }
    for control, (original, residual, exposure) in strong_expected.items():
        out = compute_residual_risk(
            **_payload(
                source_domain="NETWORK",
                original_severity=original,
                verification_status="MITIGATED_BY_CONTROL",
                compensating_control_type=control,
                evidence_note="control verified",
            )
        )
        assert out["residual_severity"] == residual, control
        assert out["effective_exposure"] == exposure, control
        assert out["lateral_movement_warning"] is False

    # Strong control with privileged/lateral signal only drops 1 step and warns.
    out = compute_residual_risk(
        **_payload(
            source_domain="AD",
            original_severity="CRITICAL",
            verification_status="MITIGATED_BY_CONTROL",
            compensating_control_type="SEGMENTATION",
            evidence_note="segmented",
            finding_context={"privileged": True},
        )
    )
    assert out["residual_severity"] == "HIGH"
    assert out["effective_exposure"] == "ISOLATED"
    assert out["lateral_movement_warning"] is True

    # Weak/perimeter controls drop 1 step normally, 0 with lateral warning.
    out = compute_residual_risk(
        **_payload(
            source_domain="NETWORK",
            original_severity="HIGH",
            verification_status="MITIGATED_BY_CONTROL",
            compensating_control_type="PERIMETER_FIREWALL",
            evidence_note="firewall rule reviewed",
        )
    )
    assert out["residual_severity"] == "MEDIUM"
    assert out["effective_exposure"] == "FILTERED_INTERNAL"
    assert out["lateral_movement_warning"] is False

    out = compute_residual_risk(
        **_payload(
            source_domain="NETWORK",
            original_severity="HIGH",
            verification_status="MITIGATED_BY_CONTROL",
            compensating_control_type="WAF",
            evidence_note="waf rule reviewed",
            finding_context={"any_any": True},
        )
    )
    assert out["residual_severity"] == "HIGH"
    assert out["effective_exposure"] == "FILTERED_INTERNAL"
    assert out["lateral_movement_warning"] is True

    # INFO never goes lower; deterministic repeated calls match.
    out = compute_residual_risk(
        **_payload(original_severity="INFO", verification_status="MITIGATED_BY_CONTROL", compensating_control_type="SEGMENTATION", evidence_note="ok")
    )
    assert out["residual_severity"] == "INFO"
    assert compute_residual_risk(**_payload()) == compute_residual_risk(**_payload())

    # Critical CVE + critical severity is treated as lateral-risk context.
    out = compute_residual_risk(
        **_payload(
            original_severity="CRITICAL",
            verification_status="MITIGATED_BY_CONTROL",
            compensating_control_type="WAF",
            evidence_note="waf blocks public exploit",
            finding_context={"is_cve": True, "cve_id": "CVE-2026-9999"},
        )
    )
    assert out["lateral_movement_warning"] is True
    assert out["residual_severity"] == "CRITICAL"


def test_engine_validation_rejects_missing_evidence_and_control() -> None:
    cleaned = validate_verification_payload(
        source_domain=" network ",
        finding_ref_id="  ref-1 ",
        original_severity="high",
        verification_status="confirmed",
        evidence_note="  note ",
        evidence_ref="  ticket-1 ",
    )
    assert cleaned["source_domain"] == "NETWORK"
    assert cleaned["finding_ref_id"] == "ref-1"
    assert cleaned["original_severity"] == "HIGH"
    assert cleaned["verification_status"] == "CONFIRMED"
    assert cleaned["evidence_note"] == "note"
    assert cleaned["evidence_ref"] == "ticket-1"

    invalid_cases = [
        dict(source_domain="UNKNOWN", finding_ref_id="r", original_severity="HIGH", verification_status="CONFIRMED"),
        dict(source_domain="VA", finding_ref_id=" ", original_severity="HIGH", verification_status="CONFIRMED"),
        dict(source_domain="VA", finding_ref_id="r", original_severity="SEVERE", verification_status="CONFIRMED"),
        dict(source_domain="VA", finding_ref_id="r", original_severity="HIGH", verification_status="SAFE"),
        dict(
            source_domain="VA",
            finding_ref_id="r",
            original_severity="HIGH",
            verification_status="MITIGATED_BY_CONTROL",
            compensating_control_type="WAF",
            evidence_note=" ",
        ),
        dict(
            source_domain="VA",
            finding_ref_id="r",
            original_severity="HIGH",
            verification_status="MITIGATED_BY_CONTROL",
            compensating_control_type=None,
            evidence_note="evidence",
        ),
        dict(
            source_domain="VA",
            finding_ref_id="r",
            original_severity="HIGH",
            verification_status="MITIGATED_BY_CONTROL",
            compensating_control_type="NOT_A_CONTROL",
            evidence_note="evidence",
        ),
        dict(
            source_domain="VA",
            finding_ref_id="r",
            original_severity="HIGH",
            verification_status="FALSE_POSITIVE",
            evidence_note="   ",
        ),
    ]
    for kwargs in invalid_cases:
        with pytest.raises(VerificationValidationError):
            validate_verification_payload(**kwargs)


def test_feature_flag_defaults_false_and_config_endpoints(client, make_token, container) -> None:
    settings = Settings(_env_file=None)
    assert settings.enable_cloud_iac is False
    assert Settings(_env_file=None, enable_cloud_iac=True).enable_cloud_iac is True

    config = client.get(f"{API}/config")
    assert config.status_code == 200
    body = config.json()
    assert body["version"] == "v4.6.0"
    assert body["enable_cloud_iac"] is False
    assert body["features"]["enable_cloud_iac"] is False
    assert body["air_gapped"] is True

    caps = client.get(f"{API}/capabilities")
    assert caps.status_code == 200
    assert caps.json()["features"]["enable_cloud_iac"] is False

    token = make_token("VA_LEAD", TENANT_A, [])
    me = client.get(f"{API}/auth/me", headers=auth(token))
    assert me.status_code == 200
    assert me.json()["features"]["enable_cloud_iac"] is False

    container.settings.enable_cloud_iac = True
    try:
        assert client.get(f"{API}/config").json()["enable_cloud_iac"] is True
        assert client.get(f"{API}/auth/me", headers=auth(token)).json()["features"]["enable_cloud_iac"] is True
    finally:
        container.settings.enable_cloud_iac = False


# --------------------------------------------------------------------------- API + RBAC + exports


def _seed_api_project(admin_engine, tenant=TENANT_A, name="Verification Project"):
    pid = seed_project(admin_engine, tenant, name)
    finding_id = seed_finding(
        admin_engine,
        tenant,
        pid,
        title="Weak TLS configuration",
        jira_tag="VA-CVE",
        severity="Critical",
        rule_id="CVE-2026-4242",
        target_key="svc-edge",
    )
    return pid, finding_id


def test_verification_api_lifecycle_validation_rbac_and_audit(client, container, admin_engine, make_token) -> None:
    pid, finding_id = _seed_api_project(admin_engine)
    engineer = auth(make_token("VA_ENGINEER", TENANT_A, [str(pid)]))
    lead = auth(make_token("VA_LEAD", TENANT_A, [str(pid)]))
    dev = auth(make_token("DEV_INFRA", TENANT_A, [str(pid)]))
    admin = auth(make_token("PLATFORM_ADMIN", TENANT_A, []))

    # Create CONFIRMED overlay for a VA finding; auto context detects critical CVE.
    created = client.post(
        f"{API}/projects/{pid}/verifications",
        json={
            "source_domain": "VA",
            "finding_ref_id": str(finding_id),
            "original_severity": "CRITICAL",
            "verification_status": "CONFIRMED",
            "evidence_note": "validated with exploitability review",
            "evidence_ref": "VA-REVIEW-1",
        },
        headers=engineer,
    )
    assert created.status_code == 201, created.text
    body = created.json()
    verification_id = body["id"]
    assert body["verification_id"] == verification_id
    assert body["residual_severity"] == "CRITICAL"
    assert body["effective_exposure"] == "PUBLIC"
    assert body["lateral_movement_warning"] is False
    assert body["verified_by"] == "va_engineer"
    assert body["verified_at"] is not None

    # Same unique key upserts (200) and computes residual via deterministic engine.
    updated = client.post(
        f"{API}/projects/{pid}/verifications",
        json={
            "source_domain": "VA",
            "finding_ref_id": str(finding_id),
            "original_severity": "CRITICAL",
            "verification_status": "MITIGATED_BY_CONTROL",
            "compensating_control_type": "WAF",
            "evidence_note": "WAF rule 942100 blocks the exploit path",
            "evidence_ref": "SEC-42",
        },
        headers=engineer,
    )
    assert updated.status_code == 200, updated.text
    body = updated.json()
    assert body["id"] == verification_id
    assert body["verification_status"] == "MITIGATED_BY_CONTROL"
    assert body["residual_severity"] == "CRITICAL"  # critical CVE + lateral warning -> weak control drops 0
    assert body["effective_exposure"] == "FILTERED_INTERNAL"
    assert body["lateral_movement_warning"] is True

    # Validation errors -> 422 and no DB mutation.
    bad_payloads = [
        {
            "source_domain": "VA",
            "finding_ref_id": str(finding_id),
            "original_severity": "HIGH",
            "verification_status": "MITIGATED_BY_CONTROL",
            "compensating_control_type": "WAF",
            "evidence_note": "   ",
        },
        {
            "source_domain": "VA",
            "finding_ref_id": str(finding_id),
            "original_severity": "HIGH",
            "verification_status": "MITIGATED_BY_CONTROL",
            "evidence_note": "missing control",
        },
        {
            "source_domain": "VA",
            "finding_ref_id": str(finding_id),
            "original_severity": "HIGH",
            "verification_status": "FALSE_POSITIVE",
            "evidence_note": "",
        },
        {
            "source_domain": "BAD_DOMAIN",
            "finding_ref_id": str(finding_id),
            "original_severity": "HIGH",
            "verification_status": "CONFIRMED",
        },
    ]
    for payload in bad_payloads:
        response = client.post(f"{API}/projects/{pid}/verifications", json=payload, headers=engineer)
        assert response.status_code == 422, response.text
    with admin_engine.connect() as conn:
        assert conn.execute(
            text("SELECT count(*) FROM finding_verifications WHERE project_id = :p"), {"p": pid}
        ).scalar() == 1

    # Read endpoints.
    listing = client.get(f"{API}/projects/{pid}/verifications", headers=dev)
    assert listing.status_code == 200
    assert [row["id"] for row in listing.json()] == [verification_id]
    assert client.get(f"{API}/projects/{pid}/verifications?source_domain=VA&verification_status=MITIGATED_BY_CONTROL", headers=dev).status_code == 200
    assert client.get(f"{API}/projects/{pid}/verifications?source_domain=BAD", headers=dev).status_code == 422
    by_id = client.get(f"{API}/projects/{pid}/verifications/{verification_id}", headers=dev)
    assert by_id.status_code == 200 and by_id.json()["id"] == verification_id
    by_ref = client.get(f"{API}/projects/{pid}/verifications/by-ref/VA/{finding_id}", headers=dev)
    assert by_ref.status_code == 200 and by_ref.json()["id"] == verification_id
    finding_alias = client.get(f"{API}/projects/{pid}/findings/{finding_id}/verification", headers=dev)
    assert finding_alias.status_code == 200 and finding_alias.json()["id"] == verification_id
    summary = client.get(f"{API}/projects/{pid}/verifications/summary", headers=dev)
    assert summary.status_code == 200
    summary_body = summary.json()
    assert summary_body["total"] == 1
    assert summary_body["by_status"]["MITIGATED_BY_CONTROL"] == 1
    assert summary_body["lateral_movement_warnings"] == 1

    # PATCH to FALSE_POSITIVE requires evidence and recomputes residual to INFO.
    patched = client.patch(
        f"{API}/projects/{pid}/verifications/{verification_id}",
        json={"verification_status": "FALSE_POSITIVE", "evidence_note": "duplicate of another finding"},
        headers=lead,
    )
    assert patched.status_code == 200, patched.text
    assert patched.json()["residual_severity"] == "INFO"
    assert patched.json()["effective_exposure"] == "NOT_APPLICABLE"
    assert patched.json()["lateral_movement_warning"] is False
    bad_patch = client.patch(
        f"{API}/projects/{pid}/verifications/{verification_id}",
        json={"verification_status": "FALSE_POSITIVE", "evidence_note": " "},
        headers=lead,
    )
    assert bad_patch.status_code == 422

    # RBAC: DEV_INFRA read-only; PLATFORM_ADMIN zero access.
    assert client.post(f"{API}/projects/{pid}/verifications", json=_payload(), headers=dev).status_code == 403
    assert client.patch(f"{API}/projects/{pid}/verifications/{verification_id}", json={"evidence_note": "x"}, headers=dev).status_code == 403
    assert client.delete(f"{API}/projects/{pid}/verifications/{verification_id}", headers=dev).status_code == 403
    assert client.get(f"{API}/projects/{pid}/verifications", headers=admin).status_code == 403
    assert client.post(f"{API}/projects/{pid}/verifications", json=_payload(), headers=admin).status_code == 403

    # Audit trail.
    events = [e["event"] for e in container.audit_sink.read_events(limit=200)]
    recorded = [e for e in events if e["event_type"] == "verification.recorded"]
    assert len(recorded) >= 3
    assert recorded[0]["metadata"]["action"] == "updated"
    assert recorded[0]["metadata"]["residual_severity"] == "INFO"

    # Delete by VA_LEAD.
    deleted = client.delete(f"{API}/projects/{pid}/verifications/{verification_id}", headers=lead)
    assert deleted.status_code == 204
    assert client.get(f"{API}/projects/{pid}/verifications/{verification_id}", headers=lead).status_code == 404
    events = [e["event"] for e in container.audit_sink.read_events(limit=200)]
    assert any(e["event_type"] == "verification.deleted" for e in events)


def test_verification_api_cross_tenant_and_rls_two_tenants(client, admin_engine, make_token) -> None:
    pid_a, finding_a = _seed_api_project(admin_engine, TENANT_A, "Verification A")
    pid_b, finding_b = _seed_api_project(admin_engine, TENANT_B, "Verification B")
    lead_a = auth(make_token("VA_LEAD", TENANT_A, [str(pid_a)]))
    lead_b = auth(make_token("VA_LEAD", TENANT_B, [str(pid_b)]))
    eng_a = auth(make_token("VA_ENGINEER", TENANT_A, [str(pid_a)]))
    dev_a = auth(make_token("DEV_INFRA", TENANT_A, [str(pid_a)]))

    for headers, pid, finding in ((lead_a, pid_a, finding_a), (lead_b, pid_b, finding_b)):
        response = client.post(
            f"{API}/projects/{pid}/verifications",
            json={
                "source_domain": "NETWORK",
                "finding_ref_id": str(finding),
                "original_severity": "HIGH",
                "verification_status": "MITIGATED_BY_CONTROL",
                "compensating_control_type": "SEGMENTATION",
                "evidence_note": "segment isolation verified",
            },
            headers=headers,
        )
        assert response.status_code == 201, response.text

    # Cross-tenant API read returns 404 (RLS hides project); list from tenant A sees only A.
    assert client.get(f"{API}/projects/{pid_b}/verifications", headers=lead_a).status_code == 404
    assert client.post(
        f"{API}/projects/{pid_b}/verifications",
        json=_payload(source_domain="NETWORK", finding_ref_id="evil"),
        headers=lead_a,
    ).status_code == 404
    assert [row["project_id"] for row in client.get(f"{API}/projects/{pid_a}/verifications", headers=lead_a).json()] == [str(pid_a)]

    # Direct DB-layer RLS: DEV_INFRA reads own but cannot write; PLATFORM_ADMIN sees zero; cross-tenant invisible.
    with rls_session(tenant_id=TENANT_A, role="DEV_INFRA", project_scope=str(pid_a), subject="user-dev") as session:
        assert session.execute(text("SELECT count(*) FROM finding_verifications")).scalar() == 1
        assert session.execute(text("SELECT project_id FROM finding_verifications")).scalars().all() == [pid_a]
        assert session.execute(
            text("UPDATE finding_verifications SET evidence_note = 'hacked' WHERE project_id = :p"), {"p": pid_a}
        ).rowcount == 0
        assert session.execute(
            text("DELETE FROM finding_verifications WHERE project_id = :p"), {"p": pid_a}
        ).rowcount == 0
        with pytest.raises(DBAPIError):
            with session.begin_nested():
                session.execute(
                    text(
                        "INSERT INTO finding_verifications (tenant_id, project_id, source_domain, finding_ref_id, original_severity, "
                        "verification_status, evidence_note, residual_severity, effective_exposure) "
                        "VALUES (:t, :p, 'VA', 'dev-write', 'HIGH', 'CONFIRMED', 'e', 'HIGH', 'PUBLIC')"
                    ),
                    {"t": TENANT_A, "p": pid_a},
                )

    with rls_session(tenant_id=TENANT_A, role="VA_ENGINEER", project_scope=str(pid_a), subject="user-eng") as session:
        assert session.execute(text("SELECT count(*) FROM finding_verifications WHERE project_id = :p"), {"p": pid_b}).scalar() == 0
        assert session.execute(
            text("UPDATE finding_verifications SET evidence_note = 'x' WHERE project_id = :p"), {"p": pid_b}
        ).rowcount == 0
        # DB-level invariants reject missing evidence/control even if API validation is bypassed.
        for sql in (
            "INSERT INTO finding_verifications (tenant_id, project_id, source_domain, finding_ref_id, original_severity, "
            "verification_status, evidence_note, residual_severity, effective_exposure) "
            "VALUES (:t, :p, 'VA', 'no-evidence', 'HIGH', 'MITIGATED_BY_CONTROL', '', 'MEDIUM', 'FILTERED_INTERNAL')",
            "INSERT INTO finding_verifications (tenant_id, project_id, source_domain, finding_ref_id, original_severity, "
            "verification_status, evidence_note, residual_severity, effective_exposure) "
            "VALUES (:t, :p, 'VA', 'no-control', 'HIGH', 'MITIGATED_BY_CONTROL', 'evidence', 'MEDIUM', 'FILTERED_INTERNAL')",
        ):
            with pytest.raises(DBAPIError):
                with session.begin_nested():
                    session.execute(text(sql), {"t": TENANT_A, "p": pid_a})

    with rls_session(tenant_id=TENANT_A, role="PLATFORM_ADMIN", project_scope="*", subject="user-admin") as session:
        assert session.execute(text("SELECT count(*) FROM finding_verifications")).scalar() == 0

    # DEV_INFRA HTTP write is denied; read still works.
    assert client.post(
        f"{API}/projects/{pid_a}/verifications",
        json=_payload(source_domain="NETWORK", finding_ref_id="dev-ref"),
        headers=dev_a,
    ).status_code == 403
    assert client.get(f"{API}/projects/{pid_a}/verifications", headers=eng_a).status_code == 200


def test_word_excel_preview_show_three_layer_residual_risk(client, admin_engine, make_token) -> None:
    pid = seed_project(admin_engine, TENANT_A, "Three Layer Report")
    finding_id = seed_finding(
        admin_engine,
        TENANT_A,
        pid,
        title="Exposed admin endpoint",
        jira_tag="VA-CVE",
        severity="High",
        rule_id="CVE-2026-1111",
        target_key="svc-admin",
    )
    lead = auth(make_token("VA_LEAD", TENANT_A, [str(pid)]))
    response = client.post(
        f"{API}/projects/{pid}/verifications",
        json={
            "source_domain": "VA",
            "finding_ref_id": str(finding_id),
            "original_severity": "HIGH",
            "verification_status": "MITIGATED_BY_CONTROL",
            "compensating_control_type": "SEGMENTATION",
            "evidence_note": "Management VLAN segmented and verified by firewall audit",
            "evidence_ref": "NET-SEG-2026-01",
            "finding_context": {"is_privileged_or_critical_lateral": False, "is_cve": False},
        },
        headers=lead,
    )
    assert response.status_code == 201, response.text
    body = response.json()
    assert body["residual_severity"] == "LOW"
    assert body["effective_exposure"] == "ISOLATED"
    assert body["lateral_movement_warning"] is False

    preview = client.get(f"{API}/projects/{pid}/reports/word/preview", headers=lead)
    assert preview.status_code == 200, preview.text
    preview_body = preview.json()
    assert len(preview_body["verifications"]) == 1
    assert preview_body["verification_summary"]["total"] == 1
    assert preview_body["verification_summary"]["by_status"]["MITIGATED_BY_CONTROL"] == 1
    va_rows = preview_body["va_findings"]["APP"]
    assert len(va_rows) == 1
    assert va_rows[0]["original_severity"] == "HIGH"
    assert va_rows[0]["verification_status"] == "MITIGATED_BY_CONTROL"
    assert va_rows[0]["residual_severity"] == "LOW"
    assert va_rows[0]["effective_exposure"] == "ISOLATED"
    assert va_rows[0]["evidence_note"].startswith("Management VLAN segmented")

    word = client.post(f"{API}/projects/{pid}/reports/word", headers=lead)
    assert word.status_code == 200, word.text
    text_content = _docx_text(word.content)
    assert "10. Xác minh bằng chứng & Rủi ro tồn dư (3 lớp)" in text_content
    for expected in (
        "original_severity",
        "verification_status",
        "MITIGATED_BY_CONTROL",
        "SEGMENTATION",
        "residual_severity",
        "effective_exposure",
        "ISOLATED",
        "NET-SEG-2026-01",
        "Management VLAN segmented",
    ):
        assert expected in text_content, f"missing {expected}"

    excel = client.post(f"{API}/projects/{pid}/reports/excel", headers=lead)
    assert excel.status_code == 200, excel.text
    wb = load_workbook(io.BytesIO(excel.content))
    assert "07_Verification_Residual_Risk" in wb.sheetnames
    ws3 = wb["03_Correlated_VA_Findings"]
    headers3 = [cell.value for cell in ws3[1]]
    assert "Original Severity" in headers3
    assert "Verification Status" in headers3
    assert "Residual Severity" in headers3
    assert "Effective Exposure" in headers3
    row3 = {headers3[i]: ws3.cell(row=2, column=i + 1).value for i in range(len(headers3))}
    assert row3["CVE / Finding ID"] == "CVE-2026-1111"
    assert row3["Original Severity"] == "HIGH"
    assert row3["Verification Status"] == "MITIGATED_BY_CONTROL"
    assert row3["Compensating Control"] == "SEGMENTATION"
    assert row3["Residual Severity"] == "LOW"
    assert row3["Effective Exposure"] == "ISOLATED"

    ws7 = wb["07_Verification_Residual_Risk"]
    headers7 = [cell.value for cell in ws7[1]]
    row7 = {headers7[i]: ws7.cell(row=2, column=i + 1).value for i in range(len(headers7))}
    assert row7["Source Domain"] == "VA"
    assert row7["Finding Ref"] == str(finding_id)
    assert row7["Original Severity"] == "HIGH"
    assert row7["Residual Severity"] == "LOW"
    assert row7["Effective Exposure"] == "ISOLATED"
    assert row7["Evidence Note"].startswith("Management VLAN segmented")
    assert row7["Evidence Ref"] == "NET-SEG-2026-01"
    assert row7["Lateral Movement Warning"] is False
