from __future__ import annotations

import io
from pathlib import Path

import pytest

from app.adapters.va_auto import AutoVaIngestor
from app.adapters.va_nessus import NessusVaIngestor
from app.engines.va_correlator import correlate_va_findings
from tests.conftest import auth
from tests.helpers import TENANT_A, seed_asset, seed_project

API = "/api/v1"
SAMPLE_DIR = Path(__file__).parent / "fixtures" / "sample_data"

NESSUS_XML = b"""<?xml version="1.0" encoding="UTF-8"?>
<NessusClientData_v2 xmlns:cm="http://www.nessus.org/cm">
<Report name="Demo">
<ReportHost name="100.126.196.30">
<HostProperties><tag name="host-ip">100.126.196.30</tag></HostProperties>
<ReportItem pluginID="21157" pluginName="Unix Compliance Checks" severity="3" port="0" protocol="tcp">
<cm:compliance-check-name>LNX-AUTH-02 SSH khong cho phep root dang nhap truc tiep</cm:compliance-check-name>
<cm:compliance-check-id>c9fce24d36581f8acc3dece6e0fa5a79aeb8562dd0d6b34ed01768dff091c6c8</cm:compliance-check-id>
<cm:compliance-functional-id>29df68c92f</cm:compliance-functional-id>
</ReportItem>
<ReportItem pluginID="21157" pluginName="Unix Compliance Checks" severity="2" port="0" protocol="tcp">
<cm:compliance-check-name>TCVN checklist warning</cm:compliance-check-name>
<cm:compliance-check-id>c6ffdf3a6d2a426b10c12b479de8ffd5d6473dd026079cbd077d42d28c45b464</cm:compliance-check-id>
<cm:compliance-functional-id>f90a660fa2</cm:compliance-functional-id>
</ReportItem>
<ReportItem pluginID="14272" pluginName="Netstat Portscanner (SSH)" severity="0" port="22" protocol="tcp" />
</ReportHost>
<ReportHost name="qwen2api.docker.container">
<ReportItem pluginID="21157" pluginName="Unix Compliance Checks" severity="2" port="0" protocol="tcp">
<cm:compliance-check-name>TCVN checklist warning</cm:compliance-check-name>
<cm:compliance-check-id>c6ffdf3a6d2a426b10c12b479de8ffd5d6473dd026079cbd077d42d28c45b464</cm:compliance-check-id>
<cm:compliance-functional-id>f90a660fa2</cm:compliance-functional-id>
</ReportItem>
</ReportHost>
<ReportHost name="host-cve">
<HostProperties><tag name="host-ip">10.0.0.5</tag></HostProperties>
<ReportItem pluginID="12345" pluginName="CVE Plugin" severity="4" port="443" protocol="tcp">
<cve>CVE-2026-0001</cve>
<cve>CVE-2026-0002</cve>
</ReportItem>
<ReportItem pluginID="12345" pluginName="CVE Plugin" severity="4" port="8443" protocol="tcp">
<cve>CVE-2026-0001</cve>
</ReportItem>
</ReportHost>
</Report>
</NessusClientData_v2>
"""


def test_nessus_parser_maps_cves_compliance_checks_and_skips_info() -> None:
    records = NessusVaIngestor().parse(NESSUS_XML)
    assert len(records) == 5
    by_id = {r.cve_id or r.finding_id: r for r in records}
    assert set(by_id) == {
        "NESSUS-21157-c9fce24d3658",
        "NESSUS-21157-c6ffdf3a6d2a",
        "CVE-2026-0001",
        "CVE-2026-0002",
    }
    high = by_id["NESSUS-21157-c9fce24d3658"]
    assert high.severity == "High"
    assert high.host == "100.126.196.30"
    assert high.title == "LNX-AUTH-02 SSH khong cho phep root dang nhap truc tiep"
    assert high.cve_id == ""
    medium = by_id["NESSUS-21157-c6ffdf3a6d2a"]
    assert medium.severity == "Medium"
    assert medium.host == "qwen2api.docker.container"
    cve = by_id["CVE-2026-0001"]
    assert cve.severity == "Critical"
    assert cve.host == "10.0.0.5"
    assert cve.title == "CVE Plugin"


def test_auto_va_ingestor_dispatches_csv_and_nessus() -> None:
    ingestor = AutoVaIngestor()
    csv_records = ingestor.parse((SAMPLE_DIR / "sample_va_findings.csv").read_bytes())
    assert len(csv_records) == 8
    xml_records = ingestor.parse(NESSUS_XML)
    assert len(xml_records) == 5


def test_nessus_parser_rejects_dtd_and_invalid_xml() -> None:
    with pytest.raises(ValueError):
        NessusVaIngestor().parse(b'<!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]><NessusClientData_v2/>')
    with pytest.raises(ValueError):
        NessusVaIngestor().parse(b"<NessusClientData_v2><Report>")
    with pytest.raises(ValueError):
        NessusVaIngestor().parse(b"<OtherRoot/>")


def test_nessus_records_correlate_to_assets_by_ip_and_fqdn() -> None:
    assets = {
        "host-ubuntu": {"owner_team": "Team-Infra", "selectors": {"ips": ["100.126.196.30"]}},
        "qwen2api": {"owner_team": "Team-AI", "selectors": {"fqdns": ["qwen2api.docker.container"]}},
        "host-cve": {"owner_team": "Team-App", "selectors": {"ips": ["10.0.0.5"]}},
    }
    result = correlate_va_findings(
        "11111111-1111-1111-1111-111111111111",
        NessusVaIngestor().parse(NESSUS_XML),
        assets,
        {"workloads": [], "shared_base_repos": set()},
        None,
    )
    assert len(result.correlated) == 5
    assert result.unmapped == []
    by_id = {item["cve_id"]: item for item in result.correlated}
    assert by_id["NESSUS-21157-c9fce24d3658"]["asset_keys"] == ["host-ubuntu"]
    assert by_id["NESSUS-21157-c6ffdf3a6d2a"]["asset_keys"] == ["qwen2api"]
    assert by_id["CVE-2026-0001"]["asset_keys"] == ["host-cve"]


def test_nessus_ingest_api_creates_findings(client, make_token, admin_engine) -> None:
    pid = seed_project(admin_engine, TENANT_A, "Nessus Demo")
    seed_asset(admin_engine, TENANT_A, pid, "host-ubuntu", owner_team="Team-Infra", zone="APP", selectors={"ips": ["100.126.196.30"]})
    seed_asset(admin_engine, TENANT_A, pid, "qwen2api", owner_team="Team-AI", zone="APP", selectors={"fqdns": ["qwen2api.docker.container"]})
    seed_asset(admin_engine, TENANT_A, pid, "host-cve", owner_team="Team-App", zone="APP", selectors={"ips": ["10.0.0.5"]})
    sac = make_token("VA_LEAD", TENANT_A, [str(pid)])

    resp = client.post(f"{API}/projects/{pid}/ingest/va", json={"csv_text": NESSUS_XML.decode("utf-8")}, headers=auth(sac))
    assert resp.status_code == 200, resp.text
    body = resp.json()
    assert body["records"] == 5
    assert body["correlated"] == 5
    assert body["unmapped_groups"] == 0
    assert body["findings"]["created"] == 5
    findings = client.get(f"{API}/projects/{pid}/findings", headers=auth(sac)).json()
    assert {f["rule_id"] for f in findings} == {
        "NESSUS-21157-c9fce24d3658",
        "NESSUS-21157-c6ffdf3a6d2a",
        "CVE-2026-0001",
        "CVE-2026-0002",
    }
    assert all(f["jira_tag"] == "VA-CVE" for f in findings)


def _compliance_xml(items: list[str], host: str = "10.0.0.5") -> bytes:
    return (
        '<?xml version="1.0" encoding="UTF-8"?>\n'
        '<NessusClientData_v2 xmlns:cm="http://www.nessus.org/cm">\n'
        "<Report name=\"Compliance Demo\">\n"
        f'<ReportHost name="{host}">\n'
        f'<HostProperties><tag name="host-ip">{host}</tag></HostProperties>\n'
        + "\n".join(items)
        + "\n</ReportHost>\n</Report>\n</NessusClientData_v2>\n"
    ).encode("utf-8")


def _compliance_item(
    *,
    plugin_id: str = "21157",
    severity: str = "3",
    result: str = "FAILED",
    check_id: str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
    check_name: str = "LNX-AUTH-02 PermitRootLogin no",
    extra: str = "",
) -> str:
    return (
        f'<ReportItem pluginID="{plugin_id}" pluginName="Unix Compliance Checks" severity="{severity}" port="0" protocol="tcp">'
        f"<plugin_type>local</plugin_type>"
        f"<cm:compliance-check-name>{check_name}</cm:compliance-check-name>"
        f"<cm:compliance-check-id>{check_id}</cm:compliance-check-id>"
        f"<cm:compliance-functional-id>func{check_id[:8]}</cm:compliance-functional-id>"
        f"<cm:compliance-result>{result}</cm:compliance-result>"
        f"{extra}"
        "</ReportItem>"
    )


def test_nessus_compliance_separated_from_va_cve_and_cvss_metadata() -> None:
    xml = _compliance_xml(
        [
            _compliance_item(
                severity="3",
                result="FAILED",
                check_id="failedcheck000000000000000000000000000000000000000000000000000000",
                check_name="LNX-AUTH-02 PermitRootLogin no",
            ),
            _compliance_item(
                severity="2",
                result="WARNING",
                check_id="warningcheck0000000000000000000000000000000000000000000000000000000",
                check_name="LNX-AUTH-14 Manual MFA check",
            ),
            _compliance_item(
                severity="0",
                result="PASSED",
                check_id="passedcheck00000000000000000000000000000000000000000000000000000000",
                check_name="LNX-IPS-01 Tường lửa host đang hoạt động",
            ),
            '<ReportItem pluginID="90001" pluginName="Remote CVE Plugin" severity="4" port="443" protocol="tcp">'
            "<plugin_type>remote</plugin_type>"
            "<cve>CVE-2026-1111</cve>"
            "<cvss3_vector>CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H</cvss3_vector>"
            "<cvss3_base_score>9.8</cvss3_base_score>"
            "<exploit_available>true</exploit_available>"
            "<cisa-known-exploited>true</cisa-known-exploited>"
            "</ReportItem>",
            '<ReportItem pluginID="90002" pluginName="Local Priv Esc Plugin" severity="2" port="22" protocol="tcp">'
            "<plugin_type>local</plugin_type>"
            "<cvss3_vector>CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H</cvss3_vector>"
            "<cvss3_base_score>7.8</cvss3_base_score>"
            "<exploit_available>false</exploit_available>"
            "</ReportItem>",
            '<ReportItem pluginID="90003" pluginName="Legacy V2 Plugin" severity="3" port="80" protocol="tcp">'
            "<plugin_type>remote</plugin_type>"
            "<cvss_vector>CVSS2#AV:N/AC:L/Au:S/C:P/I:P/A:P</cvss_vector>"
            "<cvss_base_score>6.5</cvss_base_score>"
            "</ReportItem>",
            '<ReportItem pluginID="90004" pluginName="No Vector Plugin" severity="1" port="8080" protocol="tcp">'
            "<plugin_type>remote</plugin_type>"
            "</ReportItem>",
        ]
    )
    records = NessusVaIngestor().parse(xml)
    assert len(records) == 7
    by_id = {r.cve_id or r.finding_id: r for r in records}
    failed = by_id["NESSUS-21157-failedcheck0"]
    assert failed.jira_tag == "COMPLIANCE"
    assert failed.status == "OPEN"
    assert failed.severity == "High"
    assert failed.evidence_only is False
    assert failed.va_metadata["compliance_result"] == "FAILED"
    warning = by_id["NESSUS-21157-warningcheck"]
    assert warning.jira_tag == "COMPLIANCE"
    assert warning.status == "NEEDS_CHECK"
    assert warning.severity == "Low"
    assert warning.evidence_only is False
    passed = by_id["NESSUS-21157-passedcheck0"]
    assert passed.jira_tag == "COMPLIANCE"
    assert passed.status == "PASSED"
    assert passed.evidence_only is True
    assert passed.evidence_flags["has_host_firewall"] is True
    assert failed.evidence_flags["runs_as_root_or_privileged"] is True

    cve = by_id["CVE-2026-1111"]
    assert cve.jira_tag == "VA-CVE"
    assert cve.va_metadata["attack_vector"] == "N"
    assert cve.va_metadata["privileges_required"] == "N"
    assert cve.va_metadata["cvss3_base_score"] == 9.8
    assert cve.va_metadata["exploit_available"] is True
    assert cve.va_metadata["cisa_known_exploited"] is True
    local = by_id["NESSUS-90002"]
    assert local.va_metadata["attack_vector"] == "L"
    assert local.va_metadata["privileges_required"] == "L"
    assert local.va_metadata["cvss3_base_score"] == 7.8
    assert local.va_metadata["exploit_available"] is False
    v2 = by_id["NESSUS-90003"]
    assert v2.va_metadata["cvss_source"] == "cvss2"
    assert v2.va_metadata["attack_vector"] == "N"
    assert v2.va_metadata["privileges_required"] == "L"
    assert v2.va_metadata["cvss3_base_score"] == 6.5
    no_vector = by_id["NESSUS-90004"]
    assert no_vector.va_metadata["attack_vector"] is None
    assert no_vector.va_metadata["privileges_required"] is None
    assert no_vector.va_metadata["cvss3_base_score"] is None
    assert no_vector.va_metadata["cvss_source"] is None


def test_compliance_does_not_trigger_tc04_or_attack_simulator_and_kpi_separates(client, make_token, admin_engine) -> None:
    pid = seed_project(admin_engine, TENANT_A, "Compliance Separation")
    seed_asset(
        admin_engine,
        TENANT_A,
        pid,
        "ing-public",
        zone="DMZ",
        selectors={"component_type": "ingress_gateway", "ips": ["10.0.0.5"]},
        exposure_flags={"is_public_ingress": True, "has_network_policy_ingress": False},
    )
    sac = make_token("VA_LEAD", TENANT_A, [str(pid)])
    compliance_only = _compliance_xml(
        [
            _compliance_item(
                severity="3",
                result="FAILED",
                check_id="tc04check000000000000000000000000000000000000000000000000000000000",
                check_name="LNX-AUTH-02 PermitRootLogin no",
            ),
            _compliance_item(
                severity="2",
                result="WARNING",
                check_id="tc04warn0000000000000000000000000000000000000000000000000000000000",
                check_name="LNX-AUTH-14 Manual MFA check",
            ),
        ]
    )
    resp = client.post(
        f"{API}/projects/{pid}/ingest/va/upload",
        files={"file": ("compliance.nessus", compliance_only, "application/xml")},
        headers=auth(sac),
    )
    assert resp.status_code == 200, resp.text
    body = resp.json()
    assert body["records"] == 2
    assert body["correlated"] == 2
    assert body["compliance_failed"] == 1
    assert body["compliance_warning"] == 1
    assert body["compliance_passed"] == 0
    assert body["findings"]["created"] == 2

    findings = client.get(f"{API}/projects/{pid}/findings", headers=auth(sac)).json()
    assert {f["jira_tag"] for f in findings} == {"COMPLIANCE"}
    statuses = {f["status"] for f in findings}
    assert statuses == {"OPEN", "NEEDS_CHECK"}
    assert all(f["va_metadata"]["compliance_result"] in ("FAILED", "WARNING") for f in findings)

    posture = client.post(f"{API}/projects/{pid}/simulations/posture-check", headers=auth(sac))
    assert posture.status_code == 200, posture.text
    tc04 = next(c for c in posture.json()["toxic_combinations"] if c["id"] == "TC-04")
    assert tc04["status"] == "PASS"

    kpi = client.get(f"{API}/projects/{pid}/kpi", headers=auth(sac)).json()["findings"]
    assert kpi["va_cve"]["total"] == 0
    assert kpi["compliance"]["total"] == 2
    assert kpi["compliance"]["needs_check"] == 1
    assert kpi["by_jira_tag"]["COMPLIANCE"] == 2

    # A real VA-CVE finding on the same public ingress asset does trigger TC-04.
    va_xml = _compliance_xml(
        [
            '<ReportItem pluginID="90010" pluginName="Real CVE" severity="4" port="443" protocol="tcp">'
            "<cve>CVE-2026-2222</cve>"
            "<cvss3_vector>CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H</cvss3_vector>"
            "<cvss3_base_score>9.8</cvss3_base_score>"
            "</ReportItem>"
        ]
    )
    va_resp = client.post(
        f"{API}/projects/{pid}/ingest/va/upload",
        files={"file": ("va.nessus", va_xml, "application/xml")},
        headers=auth(sac),
    )
    assert va_resp.status_code == 200, va_resp.text
    assert va_resp.json()["findings"]["created"] == 1
    posture_after = client.post(f"{API}/projects/{pid}/simulations/posture-check", headers=auth(sac)).json()
    tc04_after = next(c for c in posture_after["toxic_combinations"] if c["id"] == "TC-04")
    assert tc04_after["status"] == "FAIL"
    kpi_after = client.get(f"{API}/projects/{pid}/kpi", headers=auth(sac)).json()["findings"]
    assert kpi_after["va_cve"]["total"] == 1
    assert kpi_after["compliance"]["total"] == 2

    # Attack simulator finding_match VA-CVE ignores compliance findings.
    assets = [
        {
            "asset_id": "a-ing",
            "asset_key": "ing-public",
            "zone": "DMZ",
            "selectors": {"component_type": "ingress_gateway"},
            "exposure_flags": {"is_public_ingress": True, "has_network_policy_ingress": False},
        }
    ]
    risks = [
        {
            "risk_id": "r-tc04",
            "target_type": "NODE",
            "asset_id": "a-ing",
            "rule_id": "TC04-TEST",
            "title": "Public ingress CVE",
            "severity": "High",
            "review_status": "PENDING",
            "required_privilege": "ANONYMOUS",
            "granted_privilege": "OPERATOR",
            "condition_tree": {
                "op": "AND",
                "children": [
                    {"type": "exposure_flag", "flag": "is_public_ingress", "value": True},
                    {"type": "finding_match", "jira_tag": "VA-CVE", "severities": ["Critical", "High"]},
                ],
            },
            "exploit_action_template": "Khai thác CVE",
        }
    ]
    compliance_findings = [
        {
            "finding_id": "f-comp",
            "jira_tag": "COMPLIANCE",
            "severity": "High",
            "status": "OPEN",
            "rule_id": "NESSUS-21157-failedcheck0",
            "target_key": "ing-public",
            "affected_asset_keys": ["ing-public"],
        }
    ]
    from app.engines.attack_simulator import simulate_attack

    blocked = simulate_attack(assets, [], risks, compliance_findings, entry_asset_id="a-ing")
    assert blocked["summary"]["exploited_nodes"] == 0
    va_findings = [
        {
            "finding_id": "f-va",
            "jira_tag": "VA-CVE",
            "severity": "Critical",
            "status": "OPEN",
            "rule_id": "CVE-2026-2222",
            "target_key": "ing-public",
            "affected_asset_keys": ["ing-public"],
        }
    ]
    exploited = simulate_attack(assets, [], risks, va_findings, entry_asset_id="a-ing")
    assert exploited["summary"]["exploited_nodes"] == 1


def test_nessus_multipart_upload_streaming_xxe_and_idempotent(client, make_token, admin_engine) -> None:
    pid = seed_project(admin_engine, TENANT_A, "Multipart Streaming")
    seed_asset(
        admin_engine,
        TENANT_A,
        pid,
        "host-ubuntu",
        zone="APP",
        selectors={"component_type": "service_api", "ips": ["100.126.196.30"]},
        exposure_flags={"is_public_ingress": True, "has_network_policy_ingress": False},
    )
    sac = make_token("VA_LEAD", TENANT_A, [str(pid)])
    xml = _compliance_xml(
        [
            _compliance_item(
                severity="3",
                result="FAILED",
                check_id="multipartfailed00000000000000000000000000000000000000000000000000000",
                check_name="LNX-AUTH-02 PermitRootLogin no",
            ),
            _compliance_item(
                severity="2",
                result="WARNING",
                check_id="multipartwarning0000000000000000000000000000000000000000000000000000",
                check_name="LNX-AUTH-14 Manual MFA check",
            ),
            _compliance_item(
                severity="0",
                result="PASSED",
                check_id="multipartpassed00000000000000000000000000000000000000000000000000000",
                check_name="LNX-IPS-01 Tường lửa host đang hoạt động",
            ),
        ],
        host="100.126.196.30",
    )
    first = client.post(
        f"{API}/projects/{pid}/ingest/va/upload",
        files={"file": ("scan.nessus", xml, "application/xml")},
        headers=auth(sac),
    )
    assert first.status_code == 200, first.text
    body = first.json()
    assert body["records"] == 3
    assert body["correlated"] == 2
    assert body["compliance_failed"] == 1
    assert body["compliance_warning"] == 1
    assert body["compliance_passed"] == 1
    assert body["findings"]["created"] == 2
    assert body["evidence_flags_updated"] == ["host-ubuntu"]
    assets = {a["asset_key"]: a for a in client.get(f"{API}/projects/{pid}/assets", headers=auth(sac)).json()}
    sources = assets["host-ubuntu"]["selectors"]["_flag_sources"]
    assert sources["has_host_firewall"] == "VERIFIED_INGEST"
    assert sources["runs_as_root_or_privileged"] == "VERIFIED_INGEST"
    assert assets["host-ubuntu"]["exposure_flags"]["has_host_firewall"] is True

    again = client.post(
        f"{API}/projects/{pid}/ingest/va/upload",
        files={"file": ("scan.nessus", xml, "application/xml")},
        headers=auth(sac),
    )
    assert again.status_code == 200, again.text
    assert again.json()["findings"]["created"] == 0
    assert again.json()["findings"]["unchanged"] == 2
    assert len(client.get(f"{API}/projects/{pid}/findings", headers=auth(sac)).json()) == 2

    xxe = b'<!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]><NessusClientData_v2/>'
    rejected = client.post(
        f"{API}/projects/{pid}/ingest/va/upload",
        files={"file": ("xxe.nessus", xxe, "application/xml")},
        headers=auth(sac),
    )
    assert rejected.status_code == 422
    assert "DTD/ENTITY" in rejected.json()["detail"]

    # Streaming parser reads in bounded chunks and handles a 5-10MB synthetic report.
    class TrackingStream:
        def __init__(self, data: bytes) -> None:
            self._stream = io.BytesIO(data)
            self.max_read = 0
            self.total_read = 0

        def read(self, size: int = -1) -> bytes:
            self.max_read = max(self.max_read, size if size and size > 0 else 0)
            chunk = self._stream.read(size)
            self.total_read += len(chunk)
            return chunk

    padding = "x" * 400
    items = [
        f'<ReportItem pluginID="{index}" pluginName="Synthetic Plugin" severity="2" port="443" protocol="tcp">'
        f"<plugin_type>remote</plugin_type><plugin_output>{padding}</plugin_output></ReportItem>"
        for index in range(9000)
    ]
    large_xml = _compliance_xml(items, host="10.9.9.9")
    assert 5_000_000 <= len(large_xml) <= 10_000_000
    stream = TrackingStream(large_xml)
    large_records = NessusVaIngestor().parse_stream(stream)
    assert len(large_records) == 9000
    assert stream.max_read <= 65536
    assert stream.total_read == len(large_xml)

    # DTD/ENTITY appearing after the first chunk is still rejected by the streaming scanner.
    late_dtd = b"<NessusClientData_v2>" + b" " * 5000 + b"<!DOCTYPE foo><Report/></NessusClientData_v2>"
    with pytest.raises(ValueError):
        NessusVaIngestor().parse_stream(io.BytesIO(late_dtd))
    late_entity = b"<NessusClientData_v2>" + b" " * 5000 + b"<!ENTITY xxe SYSTEM 'file:///etc/passwd'><Report/></NessusClientData_v2>"
    with pytest.raises(ValueError):
        NessusVaIngestor().parse_stream(io.BytesIO(late_entity))


def test_verified_ingest_flags_raise_model_confidence_and_cvss_match_condition(client, make_token, admin_engine) -> None:
    from app.engines.condition_eval import FALSE, TRUE, UNKNOWN, evaluate_condition
    from app.engines.risk_generator import generate_risks
    from app.knowledge.loader import KnowledgePackError, validate_condition_tree

    pid = seed_project(admin_engine, TENANT_A, "Verified Ingest Confidence")
    sac = make_token("VA_LEAD", TENANT_A, [str(pid)])
    created = client.post(
        f"{API}/projects/{pid}/assets",
        json={
            "asset_key": "host-ubuntu",
            "owner_team": "Team-Infra",
            "zone": "APP",
            "selectors": {"component_type": "service_api", "ips": ["100.126.196.30"]},
            "exposure_flags": {
                "is_public_ingress": True,
                "has_network_policy_ingress": False,
                "has_mfa": False,
                "has_pam_jit": False,
                "endpoint_edr": False,
            },
        },
        headers=auth(sac),
    )
    assert created.status_code == 201, created.text
    before = client.post(f"{API}/projects/{pid}/simulations/posture-check", headers=auth(sac)).json()
    before_verified = before["confidence"]["components"]["flag_evidence"]["verified"]

    xml = _compliance_xml(
        [
            _compliance_item(
                severity="3",
                result="FAILED",
                check_id="confidencefail000000000000000000000000000000000000000000000000000000",
                check_name="LNX-AUTH-02 PermitRootLogin no",
            ),
            _compliance_item(
                severity="0",
                result="PASSED",
                check_id="confidencepass000000000000000000000000000000000000000000000000000000",
                check_name="LNX-IPS-01 Tường lửa host đang hoạt động",
            ),
            _compliance_item(
                severity="0",
                result="PASSED",
                check_id="confidencemfa0000000000000000000000000000000000000000000000000000000",
                check_name="LNX-AUTH-14 MFA enforced for SSH",
            ),
            _compliance_item(
                severity="3",
                result="FAILED",
                check_id="confidenceedr0000000000000000000000000000000000000000000000000000000",
                check_name="LNX-MAL-01 EDR/AV running",
            ),
            _compliance_item(
                severity="0",
                result="PASSED",
                check_id="confidencetls0000000000000000000000000000000000000000000000000000000",
                check_name="LNX-SVC-07 TLS cipher strong",
            ),
        ],
        host="100.126.196.30",
    )
    ingested = client.post(
        f"{API}/projects/{pid}/ingest/va/upload",
        files={"file": ("confidence.nessus", xml, "application/xml")},
        headers=auth(sac),
    )
    assert ingested.status_code == 200, ingested.text
    after = client.post(f"{API}/projects/{pid}/simulations/posture-check", headers=auth(sac)).json()
    after_verified = after["confidence"]["components"]["flag_evidence"]["verified"]
    assert after_verified > before_verified
    # 0 flows caps model confidence at 65% even when every exposure flag is VERIFIED_INGEST.
    assert before["confidence"]["score"] == 65
    assert after["confidence"]["score"] == 65
    assert after["confidence"]["components"]["flow_verification_cap"]["penalty"] > 0
    assert any("chưa có luồng" in reason and "65%" in reason for reason in after["confidence"]["reasons"])
    assets = {a["asset_key"]: a for a in client.get(f"{API}/projects/{pid}/assets", headers=auth(sac)).json()}
    sources = assets["host-ubuntu"]["selectors"]["_flag_sources"]
    for flag in ("has_host_firewall", "runs_as_root_or_privileged", "has_mfa", "endpoint_edr", "has_weak_tls_or_cleartext"):
        assert sources[flag] == "VERIFIED_INGEST"
    assert sources["is_public_ingress"] == "MANUAL"

    finding = {
        "finding_id": "f-cvss",
        "jira_tag": "VA-CVE",
        "severity": "High",
        "status": "OPEN",
        "rule_id": "CVE-2026-3333",
        "target_key": "host-ubuntu",
        "affected_asset_keys": ["host-ubuntu"],
        "va_metadata": {
            "attack_vector": "N",
            "privileges_required": "L",
            "cvss3_base_score": 8.1,
            "exploit_available": True,
            "cisa_known_exploited": True,
        },
    }
    leaf = {
        "type": "cvss_match",
        "attack_vector": ["N"],
        "privileges_required": ["N", "L"],
        "min_cvss3_score": 7.0,
        "exploit_available": True,
        "cisa_known_exploited": True,
        "zones": ["APP"],
        "privilege_tiers": ["STANDARD_USER", "OPERATOR"],
    }
    ctx = {"asset": {"zone": "APP", "privilege_tier": "STANDARD_USER"}, "findings": [finding]}
    assert evaluate_condition(leaf, ctx).value == TRUE
    assert evaluate_condition(leaf, {**ctx, "asset": {"zone": "EXTERNAL", "privilege_tier": "STANDARD_USER"}}).value == FALSE
    assert evaluate_condition(leaf, {**ctx, "asset": {"zone": "APP", "privilege_tier": "PRIVILEGED_ADMIN"}}).value == FALSE
    missing_meta = {**finding, "va_metadata": {"attack_vector": "N"}}
    assert evaluate_condition(leaf, {**ctx, "findings": [missing_meta]}).value == UNKNOWN
    compliance = {**finding, "jira_tag": "COMPLIANCE"}
    assert evaluate_condition(leaf, {**ctx, "findings": [compliance]}).value == FALSE

    validate_condition_tree({"op": "AND", "children": [leaf]})
    with pytest.raises(KnowledgePackError):
        validate_condition_tree({"op": "AND", "children": [{**leaf, "attack_vector": ["X"]}]})

    rule = {
        "rule_id": "CVSS-TEST",
        "title": "CVSS match risk",
        "scope": "NODE",
        "sources": ["VA"],
        "mitre_tactic": "Initial Access",
        "mitre_technique": "T1190",
        "severity": "High",
        "match": {"zones": ["APP"]},
        "required_privilege": "ANONYMOUS",
        "granted_privilege": "OPERATOR",
        "default_condition": {"op": "AND", "children": [leaf]},
        "exploit_action_template": "Khai thác CVE theo CVSS",
    }
    generated = generate_risks(
        [
            {
                "asset_key": "host-ubuntu",
                "zone": "APP",
                "selectors": {"component_type": "service_api", "privilege_tier": "STANDARD_USER"},
                "exposure_flags": {},
            }
        ],
        [],
        [finding],
        rules=[rule],
    )
    assert generated["create"][0]["confidence"] == "VERIFIED"

    from app.engines.attack_simulator import simulate_attack

    sim_assets = [
        {
            "asset_id": "a-host",
            "asset_key": "host-ubuntu",
            "zone": "APP",
            "selectors": {"component_type": "service_api", "privilege_tier": "STANDARD_USER"},
            "exposure_flags": {},
        }
    ]
    sim_risks = [
        {
            "risk_id": "r-cvss",
            "target_type": "NODE",
            "asset_id": "a-host",
            "rule_id": "CVSS-TEST",
            "title": "CVSS match risk",
            "severity": "High",
            "review_status": "PENDING",
            "required_privilege": "ANONYMOUS",
            "granted_privilege": "OPERATOR",
            "condition_tree": {"op": "AND", "children": [leaf]},
            "exploit_action_template": "Khai thác CVE theo CVSS",
        }
    ]
    exploited = simulate_attack(sim_assets, [], sim_risks, [finding], entry_asset_id="a-host")
    assert exploited["summary"]["exploited_nodes"] == 1
    blocked = simulate_attack(sim_assets, [], sim_risks, [compliance], entry_asset_id="a-host")
    assert blocked["summary"]["exploited_nodes"] == 0


def test_migration_0006_and_dev_infra_cannot_mutate_va_metadata(admin_engine) -> None:
    from sqlalchemy import text
    from sqlalchemy.exc import DBAPIError

    from app.core.db import rls_session
    from tests.helpers import seed_finding

    pid = seed_project(admin_engine, TENANT_A, "Migration 0006")
    fid = seed_finding(
        admin_engine,
        TENANT_A,
        pid,
        title="Compliance finding",
        jira_tag="COMPLIANCE",
        status="OPEN",
        severity="High",
        rule_id="NESSUS-21157-migration",
    )
    with admin_engine.connect() as conn:
        columns = {
            row.column_name
            for row in conn.execute(
                text("SELECT column_name FROM information_schema.columns WHERE table_name = 'findings'")
            )
        }
        assert "va_metadata" in columns
        defs = {
            row.conname: row.definition
            for row in conn.execute(
                text(
                    "SELECT conname, pg_get_constraintdef(oid) AS definition FROM pg_constraint "
                    "WHERE conname IN ('ck_findings_jira_tag_valid','ck_findings_status_valid','ck_findings_va_metadata_object')"
                )
            )
        }
        assert "COMPLIANCE" in defs["ck_findings_jira_tag_valid"]
        assert "NEEDS_CHECK" in defs["ck_findings_status_valid"]
        assert "va_metadata" in defs["ck_findings_va_metadata_object"]

    with rls_session(tenant_id=TENANT_A, role="DEV_INFRA", project_scope=str(pid), subject="user-dev") as session:
        assert session.execute(
            text("UPDATE findings SET status = 'IN_PROGRESS' WHERE finding_id = :f"), {"f": fid}
        ).rowcount == 1
    with pytest.raises(DBAPIError):
        with rls_session(tenant_id=TENANT_A, role="DEV_INFRA", project_scope=str(pid), subject="user-dev") as session:
            session.execute(
                text("UPDATE findings SET va_metadata = CAST(:m AS jsonb) WHERE finding_id = :f"),
                {"f": fid, "m": '{"attack_vector":"N"}'},
            )
