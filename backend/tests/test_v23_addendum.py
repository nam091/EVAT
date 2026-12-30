from __future__ import annotations

import base64
import hashlib
import io
import zipfile
from urllib.parse import quote

from openpyxl import load_workbook

from tests.conftest import create_project, ingest_full_sample, login, sample_bytes, simple_nessus, upload

PNG_BYTES = base64.b64decode(
    "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mP8/x8AAwMCAO+/p9sAAAAASUVORK5CYII="
)


def _rewrite_zip(raw: bytes, mutate) -> bytes:
    with zipfile.ZipFile(io.BytesIO(raw), "r") as source:
        entries = {name: source.read(name) for name in source.namelist()}
    mutate(entries)
    output = io.BytesIO()
    with zipfile.ZipFile(output, "w", zipfile.ZIP_DEFLATED) as target:
        for name, data in entries.items():
            target.writestr(name, data)
    return output.getvalue()


def _workbook_bytes(workbook) -> bytes:
    buffer = io.BytesIO()
    workbook.save(buffer)
    return buffer.getvalue()


def test_level0_boundaries_and_deduped_boundary_stubs(client):
    lead = login(client, "lead")
    pid = create_project(client, lead, name="Level0 v23", code="L0-23", crown_jewel_roles=["Database"])
    ingest_full_sample(client, lead, pid)
    graph = client.get(f"/api/v1/projects/{pid}/graph", headers=lead).json()
    level0 = graph["level0"]
    assert level0["frameless"] is False
    assert level0["boundaries"]
    block_ids = {node["id"] for node in level0["nodes"]}
    for boundary in level0["boundaries"]:
        assert boundary["name"] == boundary["trust_boundary"]
        assert boundary["cluster_ids"] and set(boundary["cluster_ids"]).issubset(block_ids)
        assert boundary["cluster_count"] == len(boundary["cluster_ids"])
    assert {boundary["name"] for boundary in level0["boundaries"]} == {node["trust_boundary"] for node in level0["nodes"]}

    checked = 0
    for cluster in graph["nodes"][:14]:
        response = client.get(f"/api/v1/projects/{pid}/graph/clusters/{quote(str(cluster['id']), safe=':')}", headers=lead)
        if response.status_code != 200:
            continue
        stubs = response.json().get("boundary_stubs") or []
        if not stubs:
            continue
        checked += 1
        keys = [stub["node_key"] for stub in stubs]
        assert len(keys) == len(set(keys)), "boundary_stubs must dedupe per outside node"
        assert all(stub["count"] >= 1 for stub in stubs)
        assert all(isinstance(stub.get("edge_labels"), list) for stub in stubs)
        if checked >= 3:
            break
    assert checked >= 1


def test_portable_bundle_roundtrip_integrity_rbac_and_delete_cleanup(client):
    lead = login(client, "lead")
    engineer = login(client, "engineer")
    dev = login(client, "dev")
    admin = login(client, "admin")

    pid = create_project(client, lead, name="Bundle gốc", code="BND-1", crown_jewel_roles=["Database"])
    ingest_full_sample(client, lead, pid)
    graph = client.get(f"/api/v1/projects/{pid}/graph", headers=lead).json()
    raw_key = next(k for cluster in graph["nodes"] for k in cluster.get("member_keys", []))
    override = client.patch(
        f"/api/v1/projects/{pid}/graph/nodes/{quote(raw_key, safe=':')}",
        headers=lead,
        json={"is_crown_jewel": True, "trust_boundary": "DMZ", "zone": "DMZ-Zone"},
    )
    assert override.status_code == 200, override.text

    findings = client.get(f"/api/v1/projects/{pid}/findings", headers=lead).json()["findings"]
    chosen = findings[0]
    verification = client.post(
        f"/api/v1/projects/{pid}/verifications",
        headers=lead,
        json={
            "finding_ref_id": chosen["finding_ref_id"],
            "status": "MITIGATED_BY_CONTROL",
            "evidence_note": "Đã kiểm tra phân vùng cách ly thực tế",
            "compensating_control_type": "SEGMENTATION",
        },
    )
    assert verification.status_code == 200, verification.text
    evidence = client.post(
        f"/api/v1/projects/{pid}/evidences",
        headers=lead,
        files={"file": ("bundle-proof.png", PNG_BYTES, "image/png")},
        data={"finding_ref_id": chosen["finding_ref_id"]},
    )
    assert evidence.status_code == 201, evidence.text
    evidence_body = evidence.json()
    assert evidence_body["sha256"] == hashlib.sha256(PNG_BYTES).hexdigest()

    matrix = client.get(f"/api/v1/projects/{pid}/stride", headers=lead).json()
    stride_row = matrix["rows"][0]
    stride_note = client.put(
        f"/api/v1/projects/{pid}/stride/notes",
        headers=lead,
        json={
            "target_type": stride_row["target_type"],
            "target_key": stride_row["target_key"],
            "stride_category": "S",
            "manual_note": "Ghi chú STRIDE bundle kiểm thử",
            "manual_result": "Cần theo dõi",
        },
    )
    assert stride_note.status_code == 200, stride_note.text
    stride_id = stride_note.json()["cell"]["assessment_id"]
    assert stride_id
    stride_evidence = client.post(
        f"/api/v1/projects/{pid}/evidences",
        headers=lead,
        files={"file": ("bundle-stride-proof.png", PNG_BYTES, "image/png")},
        data={"stride_assessment_id": stride_id},
    )
    assert stride_evidence.status_code == 201, stride_evidence.text
    snapshot = client.post(f"/api/v1/projects/{pid}/snapshots", headers=lead, json={"label": "Baseline bundle", "kind": "BASELINE"})
    assert snapshot.status_code == 201, snapshot.text
    original_snapshot_count = len(client.get(f"/api/v1/projects/{pid}/snapshots", headers=lead).json()["snapshots"])

    exported = client.get(f"/api/v1/projects/{pid}/bundle", headers=lead)
    assert exported.status_code == 200, exported.text
    assert exported.headers["content-type"].startswith("application/zip")
    assert ".evat.zip" in exported.headers["content-disposition"]
    assert client.get(f"/api/v1/projects/{pid}/bundle", headers=dev).status_code == 200
    assert client.get(f"/api/v1/projects/{pid}/bundle", headers=admin).status_code == 403
    bundle_bytes = exported.content

    with zipfile.ZipFile(io.BytesIO(bundle_bytes)) as archive:
        names = set(archive.namelist())
        assert {"manifest.json", "project.json"}.issubset(names)
        manifest = __import__("json").loads(archive.read("manifest.json"))
        project_doc = __import__("json").loads(archive.read("project.json"))
        assert manifest["schema"] == "evat.bundle.v1"
        assert project_doc["schema"] == "evat.bundle.project.v1"
        assert manifest["files"]
        for entry in manifest["files"]:
            data = archive.read(entry["path"])
            assert hashlib.sha256(data).hexdigest() == entry["sha256"]
            assert len(data) == entry["size_bytes"]
        evidence_entries = [name for name in names if name.startswith("evidences/")]
        assert len(evidence_entries) == 2
        assert all(archive.read(name) == PNG_BYTES for name in evidence_entries)
        assert project_doc["manual_overrides"]

    assert client.post(
        "/api/v1/projects/import-bundle",
        headers=dev,
        files={"file": ("bundle.evat.zip", bundle_bytes, "application/zip")},
    ).status_code == 403
    assert client.post(
        "/api/v1/projects/import-bundle",
        headers=admin,
        files={"file": ("bundle.evat.zip", bundle_bytes, "application/zip")},
    ).status_code == 403

    imported = client.post(
        "/api/v1/projects/import-bundle",
        headers=engineer,
        files={"file": ("bundle.evat.zip", bundle_bytes, "application/zip")},
    )
    assert imported.status_code == 201, imported.text
    imported_body = imported.json()
    new_pid = imported_body["project"]["id"]
    assert new_pid != pid
    assert imported_body["project"]["status"] == "DRAFT"
    assert imported_body["project"]["code"].startswith("BND-1")
    assert imported_body["project"]["code"] != "BND-1"
    assert imported_body["project"]["crown_jewel_roles"] == ["Database"]
    counts = imported_body["imported"]
    assert counts["findings"] == len(findings) == 43
    assert counts["nodes"] == len(project_doc["nodes"])
    assert counts["edges"] == len(project_doc["edges"])
    assert counts["verifications"] == 1
    assert counts["snapshots"] == original_snapshot_count
    assert counts["evidences"] == 2

    imported_findings = client.get(f"/api/v1/projects/{new_pid}/findings", headers=lead).json()["findings"]
    assert len(imported_findings) == len(findings)
    imported_chosen = next(item for item in imported_findings if item["finding_ref_id"] == chosen["finding_ref_id"])
    assert imported_chosen["verification_status"] == "MITIGATED_BY_CONTROL"
    assert imported_chosen["verification"]["evidence_note"] == "Đã kiểm tra phân vùng cách ly thực tế"
    assert imported_chosen["verification"]["compensating_control_type"] == "SEGMENTATION"
    original_after = client.get(f"/api/v1/projects/{pid}/findings", headers=lead).json()["findings"]
    original_chosen = next(item for item in original_after if item["finding_ref_id"] == chosen["finding_ref_id"])
    assert imported_chosen["residual_severity"] == original_chosen["residual_severity"]
    assert imported_chosen["effective_exposure"] == original_chosen["effective_exposure"]
    assert imported_chosen["verification_status"] == original_chosen["verification_status"]

    imported_graph = client.get(f"/api/v1/projects/{new_pid}/graph", headers=lead).json()
    imported_cluster = next(cluster for cluster in imported_graph["nodes"] if raw_key in (cluster.get("member_keys") or []))
    detail = client.get(f"/api/v1/projects/{new_pid}/graph/node", headers=lead, params={"key": raw_key}).json()["node"]
    assert detail["trust_boundary"] == "DMZ" and detail["zone"] == "DMZ-Zone"
    assert "trust_boundary" in (imported_cluster.get("manual_overrides") or detail.get("manual_overrides") or [])

    imported_matrix = client.get(f"/api/v1/projects/{new_pid}/stride", headers=lead).json()
    imported_row = next(row for row in imported_matrix["rows"] if row["target_key"] == stride_row["target_key"] and row["target_type"] == stride_row["target_type"])
    assert imported_row["cells"]["S"]["manual_note"] == "Ghi chú STRIDE bundle kiểm thử"
    assert imported_row["cells"]["S"]["manual_result"] == "Cần theo dõi"

    imported_snapshots = client.get(f"/api/v1/projects/{new_pid}/snapshots", headers=lead).json()["snapshots"]
    assert len(imported_snapshots) == original_snapshot_count
    assert any(item["label"] == "Baseline bundle" for item in imported_snapshots)

    imported_evidences = client.get(f"/api/v1/projects/{new_pid}/evidences", headers=lead).json()["evidences"]
    assert len(imported_evidences) == 2
    imported_by_name = {item["filename"]: item for item in imported_evidences}
    assert set(imported_by_name) == {"bundle-proof.png", "bundle-stride-proof.png"}
    assert all(item["sha256"] == hashlib.sha256(PNG_BYTES).hexdigest() for item in imported_evidences)
    assert imported_by_name["bundle-stride-proof.png"]["stride_assessment_id"]
    assert imported_by_name["bundle-stride-proof.png"]["stride_assessment_id"] == imported_row["cells"]["S"]["assessment_id"]
    assert imported_by_name["bundle-stride-proof.png"]["stride_assessment_id"] != stride_id
    for item in imported_evidences:
        downloaded = client.get(item["content_url"], headers=lead)
        assert downloaded.status_code == 200 and downloaded.content == PNG_BYTES

    logs = client.get(f"/api/v1/projects/{new_pid}/audit-logs", headers=lead).json()["logs"]
    assert any(log["action"] == "project.bundle_imported" for log in logs)

    # Tampered content vs manifest SHA-256 is rejected without creating a project.
    projects_before = len(client.get("/api/v1/projects", headers=lead).json()["projects"])

    def tamper(entries):
        entries["project.json"] = entries["project.json"] + b" "

    tampered = _rewrite_zip(bundle_bytes, tamper)
    rejected = client.post(
        "/api/v1/projects/import-bundle",
        headers=lead,
        files={"file": ("tampered.evat.zip", tampered, "application/zip")},
    )
    assert rejected.status_code == 422
    assert rejected.json()["detail"]["code"] == "BUNDLE_INTEGRITY_ERROR"

    def add_traversal(entries):
        entries["../evil.txt"] = b"escape"

    traversal = _rewrite_zip(bundle_bytes, add_traversal)
    rejected_path = client.post(
        "/api/v1/projects/import-bundle",
        headers=lead,
        files={"file": ("traversal.evat.zip", traversal, "application/zip")},
    )
    assert rejected_path.status_code == 422
    assert rejected_path.json()["detail"]["code"] == "BUNDLE_INVALID"
    assert len(client.get("/api/v1/projects", headers=lead).json()["projects"]) == projects_before

    # Imported DRAFT project deletes cleanly: zero rows and no orphan evidence file.
    deleted = client.delete(f"/api/v1/projects/{new_pid}", headers=lead)
    assert deleted.status_code == 200, deleted.text
    assert sum(deleted.json()["remaining_rows"].values()) == 0
    assert deleted.json()["remaining_rows"]["evidence_attachments"] == 0
    for item in imported_evidences:
        assert client.get(item["content_url"], headers=lead).status_code == 404
    assert client.get(evidence_body["content_url"], headers=lead).content == PNG_BYTES


def test_retest_diff_excel_snapshot_to_snapshot_and_exports(client):
    lead = login(client, "lead")
    dev = login(client, "dev")
    pid = create_project(client, lead, name="Retest Excel", code="RT-XLS", crown_jewel_roles=["Database"])
    ingest_full_sample(client, lead, pid)
    baseline = client.post(f"/api/v1/projects/{pid}/snapshots", headers=lead, json={"label": "Baseline Q4", "kind": "BASELINE"}).json()
    baseline_id = baseline["id"]

    findings = client.get(f"/api/v1/projects/{pid}/findings", headers=lead).json()["findings"]
    high = next(item for item in findings if item["severity"] in {"CRITICAL", "HIGH"})
    mitigated = client.post(
        f"/api/v1/projects/{pid}/verifications",
        headers=lead,
        json={
            "finding_ref_id": high["finding_ref_id"],
            "status": "MITIGATED_BY_CONTROL",
            "evidence_note": "Kiểm soát phân vùng đã xác nhận",
            "compensating_control_type": "SEGMENTATION",
        },
    )
    assert mitigated.status_code == 200, mitigated.text
    retest = client.post(f"/api/v1/projects/{pid}/snapshots", headers=lead, json={"label": "Retest sau vá", "kind": "RETEST"})
    assert retest.status_code == 201, retest.text
    current_id = retest.json()["id"]

    diff = client.get(f"/api/v1/projects/{pid}/retest-diff", headers=lead, params={"baseline_id": baseline_id, "current_id": current_id})
    assert diff.status_code == 200, diff.text
    body = diff.json()
    assert body["current"]["label"] == "Retest sau vá" and body["current"]["kind"] == "RETEST"
    assert body["summary"]["still_open"] >= 1
    assert any(item["finding_ref_id"] == high["finding_ref_id"] for item in body["findings"]["still_open"])
    assert client.get(
        f"/api/v1/projects/{pid}/retest-diff",
        headers=lead,
        params={"baseline_id": baseline_id, "current_id": "00000000-0000-0000-0000-000000000000"},
    ).status_code == 404

    for path in (
        f"/api/v1/projects/{pid}/export/retest-diff.xlsx",
        f"/api/v1/projects/{pid}/retest-diff.xlsx",
    ):
        response = client.get(path, headers=dev, params={"baseline_id": baseline_id, "current_id": current_id})
        assert response.status_code == 200, response.text
        assert response.headers["content-type"].startswith("application/vnd.openxmlformats")
        assert "retest-diff.xlsx" in response.headers["content-disposition"]
        workbook = load_workbook(io.BytesIO(response.content))
        assert workbook.sheetnames == [
            "Tổng quan Retest",
            "Đã khắc phục",
            "Còn tồn tại",
            "Phát sinh mới",
            "Đường tấn công đã chặn",
        ]
        overview_values = [str(cell.value) for row in workbook["Tổng quan Retest"].iter_rows() for cell in row if cell.value is not None]
        assert any("Baseline Q4" in value for value in overview_values)
        assert any("Retest sau vá" in value for value in overview_values)
        assert workbook["Còn tồn tại"].max_row >= 2
        assert workbook["Đã khắc phục"].max_row >= 1
        assert workbook["Phát sinh mới"].max_row >= 1
        assert workbook["Đường tấn công đã chặn"].max_row >= 1

    # Retest scan creates fixed/new findings + blocked paths, export again.
    retest_scan = simple_nessus(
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
    assert upload(client, lead, pid, "nessus", "retest.nessus", retest_scan).status_code == 200
    live_diff = client.get(f"/api/v1/projects/{pid}/retest-diff", headers=lead, params={"baseline_id": baseline_id}).json()
    assert live_diff["summary"]["fixed"] == 3 and live_diff["summary"]["new"] == 1
    xlsx = client.get(f"/api/v1/projects/{pid}/export/retest-diff.xlsx", headers=lead, params={"baseline_id": baseline_id})
    assert xlsx.status_code == 200
    wb = load_workbook(io.BytesIO(xlsx.content))
    fixed_rows = wb["Đã khắc phục"].max_row
    assert fixed_rows == live_diff["summary"]["fixed"] + 1
    assert wb["Phát sinh mới"].max_row == live_diff["summary"]["new"] + 1
    assert wb["Đường tấn công đã chặn"].max_row == live_diff["summary"]["paths_blocked"] + 1
    assert client.get(f"/api/v1/projects/{pid}/export/retest-diff.xlsx", headers=lead).status_code == 422
    assert client.get(
        f"/api/v1/projects/{pid}/export/retest-diff.xlsx",
        headers=lead,
        params={"baseline_id": "00000000-0000-0000-0000-000000000000"},
    ).status_code == 404


def test_verification_excel_roundtrip_validation_rbac_and_finalized(client):
    lead = login(client, "lead")
    engineer = login(client, "engineer")
    dev = login(client, "dev")
    pid = create_project(client, lead, name="Roundtrip Excel", code="RT-IMP", crown_jewel_roles=["Database"])
    ingest_full_sample(client, lead, pid)

    exported = client.get(f"/api/v1/projects/{pid}/export/findings.xlsx", headers=lead)
    assert exported.status_code == 200
    wb = load_workbook(io.BytesIO(exported.content))
    ws = wb["Bảng 3 lớp"]
    headers = [cell.value for cell in ws[1]]
    assert headers[-1] == "finding_ref_id" and len(headers) == 19
    assert ws.column_dimensions["S"].hidden is True
    unverified_rows = [row for row in range(2, ws.max_row + 1) if str(ws.cell(row=row, column=10).value or "") == "Chưa xác minh"]
    assert len(unverified_rows) >= 3
    row_a, row_b, row_c = unverified_rows[0], unverified_rows[1], unverified_rows[2]
    ref_a = str(ws.cell(row=row_a, column=19).value)
    ref_b = str(ws.cell(row=row_b, column=19).value)
    ws.cell(row=row_a, column=10, value="Giảm thiểu bằng kiểm soát")
    ws.cell(row=row_a, column=11, value="Đã kiểm tra cấu hình phân vùng cách ly thực tế")
    ws.cell(row=row_a, column=12, value="Phân vùng cách ly")
    ws.cell(row=row_b, column=10, value="Đã xác nhận")
    ws.cell(row=row_b, column=11, value="Đã đối chiếu log thực tế trên thiết bị")
    ws.cell(row=row_b, column=12, value="")
    modified = _workbook_bytes(wb)

    assert client.post(
        f"/api/v1/projects/{pid}/verifications/import-excel",
        headers=dev,
        files={"file": ("verifications.xlsx", modified, "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet")},
    ).status_code == 403

    imported = client.post(
        f"/api/v1/projects/{pid}/verifications/import-excel",
        headers=engineer,
        files={"file": ("verifications.xlsx", modified, "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet")},
    )
    assert imported.status_code == 200, imported.text
    body = imported.json()
    assert body["updated_count"] == 2 and body["created_count"] == 2 and body["changed_existing_count"] == 0
    assert body["unchanged_count"] >= 41
    assert set(body["finding_ref_ids"]) == {ref_a, ref_b}

    findings = {item["finding_ref_id"]: item for item in client.get(f"/api/v1/projects/{pid}/findings", headers=lead).json()["findings"]}
    assert findings[ref_a]["verification_status"] == "MITIGATED_BY_CONTROL"
    assert findings[ref_a]["verification"]["compensating_control_type"] == "SEGMENTATION"
    assert findings[ref_a]["verification"]["evidence_note"] == "Đã kiểm tra cấu hình phân vùng cách ly thực tế"
    assert findings[ref_b]["verification_status"] == "CONFIRMED"
    assert findings[ref_b]["verification"]["compensating_control_type"] is None

    logs = client.get(f"/api/v1/projects/{pid}/audit-logs", headers=lead).json()["logs"]
    import_logs = [log for log in logs if log["action"] == "verification.excel_imported"]
    assert len(import_logs) == 1
    assert import_logs[0]["detail"]["updated_count"] == 2

    again = client.post(
        f"/api/v1/projects/{pid}/verifications/import-excel",
        headers=lead,
        files={"file": ("verifications.xlsx", modified, "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet")},
    )
    assert again.status_code == 200, again.text
    assert again.json()["updated_count"] == 0 and again.json()["unchanged_count"] == 43

    # Invalid workbook: one valid change + two invalid rows => 422, all-or-nothing.
    fresh_export = client.get(f"/api/v1/projects/{pid}/export/findings.xlsx", headers=lead)
    wb2 = load_workbook(io.BytesIO(fresh_export.content))
    ws2 = wb2["Bảng 3 lớp"]
    open_rows = [row for row in range(2, ws2.max_row + 1) if str(ws2.cell(row=row, column=10).value or "") == "Chưa xác minh"]
    valid_row, missing_note_row, bad_control_row = open_rows[0], open_rows[1], open_rows[2]
    valid_ref = str(ws2.cell(row=valid_row, column=19).value)
    ws2.cell(row=valid_row, column=10, value="Đã xác nhận")
    ws2.cell(row=valid_row, column=11, value="Dòng hợp lệ nhưng phải rollback cùng workbook")
    ws2.cell(row=missing_note_row, column=10, value="Đã xác nhận")
    ws2.cell(row=missing_note_row, column=11, value="")
    ws2.cell(row=bad_control_row, column=10, value="Giảm thiểu bằng kiểm soát")
    ws2.cell(row=bad_control_row, column=11, value="Có ghi chú nhưng sai loại kiểm soát")
    ws2.cell(row=bad_control_row, column=12, value="Kiểm soát không tồn tại")
    invalid_bytes = _workbook_bytes(wb2)
    rejected = client.post(
        f"/api/v1/projects/{pid}/verifications/import-excel",
        headers=lead,
        files={"file": ("invalid.xlsx", invalid_bytes, "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet")},
    )
    assert rejected.status_code == 422, rejected.text
    detail = rejected.json()["detail"]
    assert detail["code"] == "EXCEL_IMPORT_INVALID"
    assert detail["details"]["error_count"] == 2
    assert "2 dòng lỗi" in detail["message"]
    error_rows = {item["row"] for item in detail["details"]["errors"]}
    assert error_rows == {missing_note_row, bad_control_row}
    findings_after = {item["finding_ref_id"]: item for item in client.get(f"/api/v1/projects/{pid}/findings", headers=lead).json()["findings"]}
    assert findings_after[valid_ref]["verification_status"] == "UNVERIFIED"

    # Missing hidden finding_ref_id column is rejected clearly.
    wb3 = load_workbook(io.BytesIO(fresh_export.content))
    wb3["Bảng 3 lớp"].cell(row=1, column=19, value="ref")
    missing_col = client.post(
        f"/api/v1/projects/{pid}/verifications/import-excel",
        headers=lead,
        files={"file": ("missing-col.xlsx", _workbook_bytes(wb3), "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet")},
    )
    assert missing_col.status_code == 422
    assert missing_col.json()["detail"]["code"] == "INVALID_EXCEL"
    assert "finding_ref_id" in missing_col.json()["detail"]["message"]

    # Finalized project rejects import.
    finalized_pid = create_project(client, lead, name="Finalized Excel", code="FIN-IMP")
    assert client.post(f"/api/v1/projects/{finalized_pid}/status", headers=lead, json={"status": "FINALIZED"}).status_code == 200
    blocked = client.post(
        f"/api/v1/projects/{finalized_pid}/verifications/import-excel",
        headers=lead,
        files={"file": ("verifications.xlsx", modified, "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet")},
    )
    assert blocked.status_code == 409
    assert blocked.json()["detail"]["code"] == "PROJECT_FINALIZED"
