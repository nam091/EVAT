from __future__ import annotations

import hashlib
import io
import json
import re
from collections import Counter

from openpyxl import load_workbook

from tests.conftest import create_project, ingest_full_sample, login, sample_bytes, simple_nessus, upload


def test_stride_matrix_guided_prompts_and_manual_notes(client):
    lead = login(client, "lead")
    engineer = login(client, "engineer")
    dev = login(client, "dev")
    pid = create_project(client, lead, name="STRIDE", code="STR-1", crown_jewel_roles=["Database"])
    ingest_full_sample(client, lead, pid)

    matrix = client.get(f"/api/v1/projects/{pid}/stride", headers=lead)
    assert matrix.status_code == 200
    data = matrix.json()
    summary = data["summary"]
    assert summary["node_rows"] > 10 and summary["flow_rows"] > 0
    assert summary["auto_cells"] > 0 and summary["empty_cells"] > 0
    assert summary["findings_mapped"] == 43 and summary["unmapped_count"] == 0

    web_row = next(r for r in data["rows"] if r["target_type"] == "NODE_CLUSTER" and r["label"].lower() == "web-01")
    assert web_row["cells"]["T"]["status"] == "AUTO"
    assert any("CVE-2021-44228" in (a.get("cve") or "") for a in web_row["cells"]["T"]["auto"])
    assert web_row["cells"]["S"]["status"] == "EMPTY"
    assert len(web_row["cells"]["S"]["guided_prompts"]) >= 2
    assert web_row["cells"]["S"]["guided_prompts"][0]

    flow_row = next(
        r
        for r in data["rows"]
        if r["target_type"] == "FLOW"
        and (r["cells"]["I"]["auto"] or r["cells"]["T"]["auto"] or r["cells"]["S"]["auto"])
    )
    assert flow_row["cells"]["I"]["auto"] or flow_row["cells"]["T"]["auto"] or flow_row["cells"]["S"]["auto"]
    assert len(flow_row["cells"]["R"]["guided_prompts"]) >= 2

    saved = client.put(
        f"/api/v1/projects/{pid}/stride/notes",
        headers=lead,
        json={
            "target_type": "NODE_CLUSTER",
            "target_key": web_row["target_key"],
            "stride_category": "S",
            "manual_note": "Đã kiểm tra: xác thực phiên qua SSO, không có cơ chế giả mạo nội bộ.",
            "manual_result": "Đạt yêu cầu",
        },
    )
    assert saved.status_code == 200, saved.text
    assert saved.json()["cell"]["status"] == "MANUAL"
    assert saved.json()["summary"]["manual_cells"] == 1
    matrix2 = client.get(f"/api/v1/projects/{pid}/stride", headers=lead).json()
    web_row2 = next(r for r in matrix2["rows"] if r["target_key"] == web_row["target_key"])
    assert web_row2["cells"]["S"]["manual_note"].startswith("Đã kiểm tra")
    assert web_row2["cells"]["S"]["manual_result"] == "Đạt yêu cầu"

    assert client.put(f"/api/v1/projects/{pid}/stride/notes", headers=dev, json={"target_type": "NODE_CLUSTER", "target_key": web_row["target_key"], "stride_category": "S", "manual_note": "x"}).status_code == 403
    assert client.put(f"/api/v1/projects/{pid}/stride/notes", headers=lead, json={"target_type": "NODE_CLUSTER", "target_key": web_row["target_key"], "stride_category": "Z", "manual_note": "x"}).status_code == 422
    assert client.put(f"/api/v1/projects/{pid}/stride/notes", headers=lead, json={"target_type": "NODE_CLUSTER", "target_key": "missing", "stride_category": "S", "manual_note": "x"}).status_code == 404

    cleared = client.put(
        f"/api/v1/projects/{pid}/stride/notes",
        headers=engineer,
        json={"target_type": "NODE_CLUSTER", "target_key": web_row["target_key"], "stride_category": "S", "manual_note": ""},
    )
    assert cleared.status_code == 200
    assert cleared.json()["cell"]["status"] == "EMPTY"


def test_stride_unmapped_and_ai_advisory_flag(client):
    lead = login(client, "lead")
    admin = login(client, "admin")
    pid = create_project(client, lead, name="Unmapped", code="STR-UNM")
    nessus = simple_nessus(
        [
            {
                "ip": "10.30.0.5",
                "name": "mystery",
                "items": [
                    {
                        "attrs": {"port": "0", "protocol": "tcp", "severity": "2", "pluginID": "55555", "pluginFamily": "Misc"},
                        "plugin_name": "Odd banner detected",
                        "risk_factor": "Medium",
                    }
                ],
            }
        ]
    )
    assert upload(client, lead, pid, "nessus", "odd.nessus", nessus).status_code == 200
    matrix = client.get(f"/api/v1/projects/{pid}/stride", headers=lead).json()
    assert matrix["summary"]["unmapped_count"] == 1
    assert matrix["unmapped_findings"][0]["vuln_id"] == "NESSUS-55555"
    row = matrix["rows"][0]
    assert row["cells"]["T"]["status"] == "EMPTY"

    advisory = client.post(
        f"/api/v1/projects/{pid}/stride/advisory",
        headers=lead,
        json={"target_type": "NODE_CLUSTER", "target_key": row["target_key"], "stride_category": "S"},
    )
    assert advisory.status_code == 403 and advisory.json()["detail"]["code"] == "AI_ADVISORY_DISABLED"

    settings = client.get("/api/v1/admin/settings", headers=admin).json()
    assert settings["flags"]["enable_cloud_iac"] is False and settings["flags"]["enable_ai_advisory"] is False
    locked = client.put("/api/v1/admin/settings", headers=admin, json={"enable_cloud_iac": True})
    assert locked.status_code == 422 and locked.json()["detail"]["code"] == "CLOUD_IAC_LOCKED"
    enabled = client.put("/api/v1/admin/settings", headers=admin, json={"enable_ai_advisory": True})
    assert enabled.status_code == 200 and enabled.json()["flags"]["enable_ai_advisory"] is True
    not_configured = client.post(
        f"/api/v1/projects/{pid}/stride/advisory",
        headers=lead,
        json={"target_type": "NODE_CLUSTER", "target_key": row["target_key"], "stride_category": "S"},
    )
    assert not_configured.status_code == 422 and not_configured.json()["detail"]["code"] == "AI_NOT_CONFIGURED"
    client.put("/api/v1/admin/settings", headers=admin, json={"enable_ai_advisory": False})


def test_kpi_snapshot_retest_diff(client):
    lead = login(client, "lead")
    pid = create_project(client, lead, name="Retest", code="RET-1", crown_jewel_roles=["Database"])
    ingest_full_sample(client, lead, pid)

    kpi_before = client.get(f"/api/v1/projects/{pid}/kpi", headers=lead).json()
    assert kpi_before["summary"]["total_findings"] == 43
    assert kpi_before["summary"]["original_counts"]["CRITICAL"] == 2
    assert kpi_before["attack"]["total_paths"] == 10
    assert kpi_before["attack"]["top_choke_points"]
    assert kpi_before["graph"]["crown_jewels"] >= 3

    baseline = client.post(f"/api/v1/projects/{pid}/snapshots", headers=lead, json={"label": "Đợt 1 — Baseline", "kind": "BASELINE"})
    assert baseline.status_code == 201, baseline.text
    baseline_id = baseline.json()["id"]
    assert baseline.json()["summary"]["findings"] == 43
    assert baseline.json()["summary"]["paths"] == 10
    listed = client.get(f"/api/v1/projects/{pid}/snapshots", headers=lead).json()["snapshots"]
    assert len(listed) == 1 and listed[0]["label"].startswith("Đợt 1")

    # Retest scan: web-01 now clean (its 2 findings disappear), web-02 has a new HIGH finding.
    retest = simple_nessus(
        [
            {"ip": "10.10.2.11", "fqdn": "web-01.prod.evat.local", "name": "web-01", "items": []},
            {
                "ip": "10.10.2.12",
                "fqdn": "web-02.prod.evat.local",
                "name": "web-02",
                "items": [
                    {
                        "attrs": {"port": "443", "protocol": "tcp", "severity": "3", "pluginID": "99001", "pluginFamily": "Web Servers"},
                        "plugin_name": "OpenSSL New Regression",
                        "risk_factor": "High",
                        "cves": ["CVE-2024-9999"],
                        "cwes": ["200"],
                        "cvss3_base_score": "7.5",
                    }
                ],
            },
        ]
    )
    ingest = upload(client, lead, pid, "nessus", "retest.nessus", retest)
    assert ingest.status_code == 200, ingest.text
    assert ingest.json()["stats"]["findings_deactivated"] == 3
    assert ingest.json()["stats"]["findings_created"] == 1

    diff = client.get(f"/api/v1/projects/{pid}/retest-diff?baseline_id={baseline_id}", headers=lead)
    assert diff.status_code == 200, diff.text
    body = diff.json()
    assert body["summary"]["fixed"] == 3
    assert body["summary"]["new"] == 1
    assert body["summary"]["still_open"] == 40
    assert body["summary"]["paths_blocked"] >= 1
    assert body["summary"]["paths_still_open"] >= 1
    fixed_refs = {f["vuln_id"] for f in body["findings"]["fixed"]}
    assert "NESSUS-155999" in fixed_refs and "NESSUS-104743" in fixed_refs
    assert body["findings"]["new"][0]["cve"] == "CVE-2024-9999"
    assert body["paths"]["blocked"]

    kpi_after = client.get(f"/api/v1/projects/{pid}/kpi", headers=lead).json()
    assert kpi_after["summary"]["total_findings"] == 41
    assert kpi_after["attack"]["total_paths"] < 10
    assert client.get(f"/api/v1/projects/{pid}/retest-diff?baseline_id=00000000-0000-0000-0000-000000000000", headers=lead).status_code == 404


def test_exports_json_excel_drawio(client):
    lead = login(client, "lead")
    dev = login(client, "dev")
    pid = create_project(client, lead, name="Xuất dữ liệu", code="EXP-1", crown_jewel_roles=["Database"])
    ingest_full_sample(client, lead, pid)
    findings = client.get(f"/api/v1/projects/{pid}/findings", headers=lead).json()["findings"]
    first = findings[0]
    client.post(
        f"/api/v1/projects/{pid}/verifications",
        headers=lead,
        json={"finding_ref_id": first["finding_ref_id"], "status": "MITIGATED_BY_CONTROL", "compensating_control_type": "SEGMENTATION", "evidence_note": "Đã cách ly theo vùng."},
    )

    exported = client.get(f"/api/v1/projects/{pid}/export/findings.json", headers=dev)
    assert exported.status_code == 200
    data = json.loads(exported.text)
    assert data["schema"] == "evat.export.v2"
    assert len(data["findings"]) == 43
    row = next(f for f in data["findings"] if f["finding_ref_id"] == first["finding_ref_id"])
    assert row["original_severity"] == first["severity"]
    assert row["verification_status"] == "MITIGATED_BY_CONTROL"
    assert row["compensating_control_label"]
    assert row["tcvn_11930"].startswith("Mức")
    assert "three_layers" in data["summary"] and data["attack_paths"]["paths"]
    assert "tcvn_11930_2017" in data["mappings"]

    xlsx = client.get(f"/api/v1/projects/{pid}/export/findings.xlsx", headers=lead)
    assert xlsx.status_code == 200
    assert xlsx.headers["content-type"].startswith("application/vnd.openxmlformats")
    workbook = load_workbook(io.BytesIO(xlsx.content))
    assert workbook.sheetnames == [
        "Tổng quan",
        "Bảng 3 lớp",
        "Đường tấn công",
        "STRIDE",
        "06_TCVN_11930_Summary",
        "07_Attack_Paths_Choke_Points",
    ]
    sheet = workbook["Bảng 3 lớp"]
    headers = [cell.value for cell in sheet[1]]
    assert headers[:8] == ["STT", "Mã CVE / Rule", "Miền", "Tên tài sản", "CWE", "Tiêu đề", "Mức gốc", "CVSS"]
    assert "Trạng thái xác minh" in headers and "Mức tồn dư" in headers
    assert any("Nhóm TCVN 11930" in str(h) and "Ánh xạ tham chiếu kỹ thuật (sơ bộ)" in str(h) for h in headers)
    assert sheet.max_row == 44
    attack_sheet = workbook["Đường tấn công"]
    assert attack_sheet.max_row > 5

    drawio = client.get(f"/api/v1/projects/{pid}/export/diagram.drawio", headers=dev)
    assert drawio.status_code == 200
    assert drawio.text.lstrip().startswith("<?xml")
    assert "<mxfile" in drawio.text and "Web Server ×3" in drawio.text and "zone-" in drawio.text
    assert "edge-" in drawio.text
    assert client.get(f"/api/v1/projects/{pid}/export/findings.json").status_code == 401


def test_health_admin_and_audit(client):
    lead = login(client, "lead")
    admin = login(client, "admin")
    health = client.get("/api/v1/health")
    assert health.status_code == 200
    body = health.json()
    assert body["status"] == "ok" and body["db"] is True
    assert body["rls_forced_all"] is True and body["rls_enabled_tables"] == 10
    assert body["flags"]["enable_cloud_iac"] is False

    users = client.get("/api/v1/admin/users", headers=admin).json()["users"]
    assert {u["role"] for u in users} == {"PLATFORM_ADMIN", "VA_LEAD", "VA_ENGINEER", "DEV_INFRA"}
    dev_user = next(u for u in users if u["username"] == "dev")
    assert client.patch(f"/api/v1/admin/users/{dev_user['id']}", headers=admin, json={"is_active": False}).status_code == 200
    assert client.post("/api/v1/auth/login", json={"username": "dev", "password": "Evat@2026"}).status_code == 401
    assert client.patch(f"/api/v1/admin/users/{dev_user['id']}", headers=admin, json={"is_active": True}).status_code == 200
    assert client.post("/api/v1/auth/login", json={"username": "dev", "password": "Evat@2026"}).status_code == 200

    pid = create_project(client, lead, name="Audit", code="AUD-1")
    upload(client, lead, pid, "nessus", "scan.nessus", sample_bytes("nessus/scan.nessus"))
    logs = client.get("/api/v1/admin/audit-logs", headers=admin).json()["logs"]
    actions = {log["action"] for log in logs}
    assert {"auth.login", "project.created", "ingest.completed"} <= actions
    assert client.get("/api/v1/admin/audit-logs", headers=lead).status_code == 403


RENAME_PAIRS = [
    ("evat.local", "renamed.test"),
    ("EVAT.LOCAL", "RENAMED.TEST"),
    ("10.10.", "172.30."),
    ("web-01", "fe-01"),
    ("web-02", "fe-02"),
    ("web-03", "fe-03"),
    ("web-04", "fe-04"),
    ("WEB-01", "FE-01"),
    ("api-01", "svc-01"),
    ("api-02", "svc-02"),
    ("api-03", "svc-03"),
    ("api-04", "svc-04"),
    ("API-01", "SVC-01"),
    ("API-02", "SVC-02"),
    ("db-01", "store-01"),
    ("DB-01", "STORE-01"),
    ("dc-01", "ad-01"),
    ("DC01", "AD01"),
    ("fw-edge", "border-fw"),
    ("public-gateway", "edge-gw"),
    ("web-svc", "front-svc"),
    ("legacy-admin", "old-admin"),
    ("node-agent", "host-agent"),
]


def _rename(text: str) -> str:
    for old, new in RENAME_PAIRS:
        text = text.replace(old, new)
    text = re.sub(r"\bweb\b", "frontend", text)
    text = re.sub(r"\bWeb\b", "Frontend", text)
    text = re.sub(r"\bapi\b", "backend", text)
    text = re.sub(r"\bAPI\b", "BACKEND", text)
    text = re.sub(r"\bpostgres\b", "pgmain", text)
    text = re.sub(r"\bAPI_URL\b", "BACKEND_URL", text)
    text = re.sub(r"\bDB_HOST\b", "STORE_HOST", text)
    return text


def _structural_signature(client, headers, project_id: str) -> dict:
    graph = client.get(f"/api/v1/projects/{project_id}/graph", headers=headers).json()
    findings = client.get(f"/api/v1/projects/{project_id}/findings", headers=headers).json()["findings"]
    stride = client.get(f"/api/v1/projects/{project_id}/stride", headers=headers).json()
    paths = graph["attack_paths"]["paths"]
    return {
        "findings_by_domain_severity": Counter((f["source_domain"], f["severity"]) for f in findings),
        "findings_by_vuln": Counter(f["vuln_id"] for f in findings),
        "cluster_member_counts": Counter((c["layer"], c["member_count"]) for c in graph["nodes"]),
        "outliers": sum(1 for c in graph["nodes"] if c["outlier"]),
        "crown_jewels": sum(1 for c in graph["nodes"] if c["is_crown_jewel"]),
        "path_costs": Counter(p["cost"] for p in paths),
        "path_layer_seqs": Counter(tuple(p["layers"]) for p in paths),
        "choke_reduction": Counter(cp["exposure_reduction_pct"] for cp in graph["attack_paths"]["choke_points"]),
        "stride_summary": {k: stride["summary"][k] for k in ("node_rows", "flow_rows", "auto_cells", "empty_cells", "findings_mapped")},
    }


def _canonical(value):
    if isinstance(value, Counter):
        pairs = []
        for key, count in value.items():
            normalized_key = list(key) if isinstance(key, tuple) else key
            pairs.append([normalized_key, int(count)])
        return sorted(pairs, key=lambda item: json.dumps(item[0], ensure_ascii=False, sort_keys=True))
    if isinstance(value, dict):
        return {str(key): _canonical(item) for key, item in sorted(value.items())}
    if isinstance(value, (list, tuple)):
        return [_canonical(item) for item in value]
    return value


def _structural_sha256(signature: dict) -> str:
    payload = json.dumps(_canonical(signature), ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(payload).hexdigest()


def test_blind_rename_structural_equivalence(client):
    lead = login(client, "lead")
    pid_a = create_project(client, lead, name="Gốc", code="BLIND-A", crown_jewel_roles=["Database"])
    ingest_full_sample(client, lead, pid_a)
    pid_b = create_project(client, lead, name="Đổi tên", code="BLIND-B", crown_jewel_roles=["Database"])
    for kind, relative in (
        ("network", "network/enterprise-network.yaml"),
        ("nessus", "nessus/scan.nessus"),
        ("k8s", "k8s/live_snapshot.json"),
        ("ad", "ad/bloodhound.json"),
    ):
        renamed = _rename(sample_bytes(relative).decode("utf-8")).encode("utf-8")
        response = upload(client, lead, pid_b, kind, "renamed-" + relative.split("/")[-1], renamed)
        assert response.status_code == 200, f"{kind}: {response.text}"

    sig_a = _structural_signature(client, lead, pid_a)
    sig_b = _structural_signature(client, lead, pid_b)
    for key in sig_a:
        assert sig_a[key] == sig_b[key], f"structural mismatch on {key}: {sig_a[key]} != {sig_b[key]}"
    digest_a = _structural_sha256(sig_a)
    digest_b = _structural_sha256(sig_b)
    assert digest_a == digest_b, "blind rename pass changed the locked structural signature"
    assert digest_a == "d7e08d88e74d1628c0c2d6cbc5f27240117b5a6b64c9ab0b91094c55b9a58d2b"
