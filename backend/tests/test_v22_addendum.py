from __future__ import annotations

import io
import json
import re
from pathlib import Path
from urllib.parse import quote

import yaml
from openpyxl import load_workbook

from app.engines.attack_simulator import simulate_attack_paths
from app.engines.remediation_planner import EFFORT_LABELS, EFFORT_WEIGHT, build_remediation_plan
from tests.conftest import create_project, ingest_full_sample, login, sample_bytes, upload

KNOWLEDGE_DIR = Path(__file__).resolve().parents[1] / "app" / "knowledge"


def _node(key: str, *, name: str | None = None, kind: str = "HOST", layer: str = "NETWORK", boundary: str = "DMZ", role: str = "Web Server", attributes: dict | None = None) -> dict:
    return {
        "node_key": key,
        "layer": layer,
        "kind": kind,
        "name": name or key.upper(),
        "role_tech": role,
        "zone": boundary,
        "trust_boundary": boundary,
        "machine_segregation": "EXTERNAL" if kind == "EXTERNAL_ENTITY" else "INTERNAL",
        "source_domain": "ARCH",
        "attributes": attributes or {},
    }


def _finding(ref: str, asset_key: str, severity: str, *, cve: str | None = None, flags: dict | None = None, title: str | None = None) -> dict:
    return {
        "finding_ref_id": ref,
        "source_domain": "VA",
        "asset_key": asset_key,
        "asset_name": asset_key,
        "vuln_id": ref,
        "title": title or ref,
        "severity": severity,
        "cve": cve,
        "structured_flags": flags or {},
        "stride_labels": ["T"],
        "is_active": True,
    }


def _edge(key: str, src: str, dst: str, *, kind: str = "FLOW", label: str = "HTTPS", tls: bool = True, auth: bool = True) -> dict:
    return {
        "id": key,
        "edge_key": key,
        "layer": "NETWORK",
        "source_key": src,
        "target_key": dst,
        "kind": kind,
        "label": label,
        "provenance": "OBSERVED",
        "status": "ACTIVE",
        "is_boundary_crossing": True,
        "has_tls": tls,
        "has_auth": auth,
        "attributes": {},
    }


def _pivot_graph() -> tuple[list[dict], list[dict]]:
    nodes = [
        _node("ext", name="Internet", kind="EXTERNAL_ENTITY", boundary="External", role="Internet"),
        _node("fw", name="FW-EDGE", kind="FIREWALL", boundary="Perimeter", role="Firewall"),
        _node("web", name="WEB-01", kind="HOST", boundary="DMZ", role="Web Server"),
        _node("db", name="DB-01", kind="DATA_STORE", boundary="DATA", role="Database"),
    ]
    edges = [
        _edge("e:ext-fw", "ext", "fw", label="TCP/443"),
        _edge("e:fw-web", "fw", "web", label="TCP/443"),
        _edge("e:web-db", "web", "db", label="TCP/5432"),
    ]
    return nodes, edges


def test_exploitable_pivot_requires_high_or_flag_not_medium_tls():
    nodes, edges = _pivot_graph()
    tls_medium = _finding("f:tls", "web", "MEDIUM", cve="CVE-2011-3389", title="TLS 1.0 enabled")
    result = simulate_attack_paths(nodes=nodes, edges=edges, findings=[tls_medium], verifications=[], crown_jewel_roles=["Database"])
    assert result["paths"] == []
    assert result["summary"]["topology_status"] == "OK"
    assert result["summary"]["exploitable_nodes"] == []

    log4shell = _finding("f:log4j", "web", "CRITICAL", cve="CVE-2021-44228", title="Log4Shell")
    result_high = simulate_attack_paths(
        nodes=nodes,
        edges=edges,
        findings=[tls_medium, log4shell],
        verifications=[],
        crown_jewel_roles=["Database"],
    )
    assert len(result_high["paths"]) == 1
    path = result_high["paths"][0]
    assert "WEB-01 [CVE-2021-44228 +1]" in path["narrative"]
    assert path["exploitable_counts"]["web"] == 2
    web_detail = next(item for item in path["node_details"] if item["node_key"] == "web")
    assert web_detail["exploitable"] is True and web_detail["exploitable_count"] == 2
    assert any(item["key"] == "web" and item["exploitable_count"] == 2 for item in result_high["summary"]["exploitable_nodes"])
    # The MEDIUM TLS finding never becomes a pivot on its own.
    assert result_high["summary"]["exploitable_nodes"][0]["key"] == "web"

    # A HIGH finding alone is enough to pivot.
    high_only = _finding("f:high", "web", "HIGH", title="High severity web bug")
    result_high_only = simulate_attack_paths(
        nodes=nodes, edges=edges, findings=[high_only], verifications=[], crown_jewel_roles=["Database"]
    )
    assert len(result_high_only["paths"]) == 1

    # A structural exploit flag without any finding is also a valid pivot.
    flag_nodes = [dict(node) for node in nodes]
    for node in flag_nodes:
        if node["node_key"] == "web":
            node["attributes"] = {"privileged": True}
    result_flag = simulate_attack_paths(
        nodes=flag_nodes, edges=edges, findings=[], verifications=[], crown_jewel_roles=["Database"]
    )
    assert len(result_flag["paths"]) == 1
    assert "PIVOT_FLAG" in result_flag["paths"][0]["narrative"]
    assert result_flag["paths"][0]["exploitable_counts"]["web"] == 1

    # Crown jewel itself is never counted as an exploitable pivot even with findings.
    crown_finding = _finding("f:db", "db", "CRITICAL", cve="CVE-2024-0001", title="DB bug")
    result_crown = simulate_attack_paths(
        nodes=nodes,
        edges=edges,
        findings=[high_only, crown_finding],
        verifications=[],
        crown_jewel_roles=["Database"],
    )
    assert len(result_crown["paths"]) == 1
    assert result_crown["paths"][0]["exploitable_counts"]["db"] == 0
    assert all(item["key"] != "db" for item in result_crown["summary"]["exploitable_nodes"])


def test_topology_insufficient_status_and_remediation_message(client):
    lead = login(client, "lead")
    pid = create_project(client, lead, name="Topology thiếu", code="TOPO-1")
    arch = b"""
nodes:
  - key: db
    name: Customer DB
    kind: DATA_STORE
    layer: APP_K8S
    trust_boundary: Data
    role_tech: Database
    crown_jewel: true
edges: []
"""
    assert upload(client, lead, pid, "architecture", "minimal.yaml", arch).status_code == 200
    graph = client.get(f"/api/v1/projects/{pid}/graph", headers=lead).json()
    assert graph["topology_status"] == "INSUFFICIENT_TOPOLOGY"
    assert graph["attack_paths"]["summary"]["topology_status"] == "INSUFFICIENT_TOPOLOGY"
    reasons = graph["attack_paths"]["summary"]["topology_insufficient_reasons"]
    assert "NO_EXTERNAL_ENTRY" in reasons and "NO_FLOW_EDGES" in reasons
    assert graph["attack_paths"]["paths"] == []

    plan = client.post(f"/api/v1/projects/{pid}/simulate/remediation-plan", headers=lead)
    assert plan.status_code == 200, plan.text
    body = plan.json()
    assert body["topology_status"] == "INSUFFICIENT_TOPOLOGY"
    assert body["steps"] == []
    assert body["paths_before"] == 0 and body["paths_after"] == 0
    assert body["message"] == "Chưa đủ dữ liệu topology để mô phỏng đường tấn công."

    what_if = client.post(f"/api/v1/projects/{pid}/simulate/what-if", headers=lead, json={"actions": [{"type": "BLOCK_EDGE", "edge_key": "missing"}]})
    # Validation of missing edge still returns 422; topology status is surfaced for valid actions.
    assert what_if.status_code == 422
    assert body["topology_insufficient_reasons"]


def test_remediation_planner_groups_exploits_and_never_touches_transit_or_crown():
    nodes = [
        _node("ext", name="Internet", kind="EXTERNAL_ENTITY", boundary="External", role="Internet"),
        _node("fw", name="FW-EDGE", kind="FIREWALL", boundary="Perimeter", role="Firewall"),
        _node("web", name="WEB-01", kind="HOST", boundary="DMZ", role="Web Server"),
        _node("dc", name="DC-01", kind="DOMAIN", boundary="CORP", role="Domain Controller"),
        _node("db", name="DB-01", kind="DATA_STORE", boundary="DATA", role="Database"),
    ]
    edges = [
        _edge("e:ext-fw", "ext", "fw", label="TCP/443"),
        _edge("e:fw-web", "fw", "web", label="TCP/443"),
        _edge("e:web-dc", "web", "dc", label="TCP/445"),
        _edge("e:dc-db", "dc", "db", kind="ADMIN_TO", label="GenericAll"),
    ]
    findings = [
        _finding("f:web-1", "web", "CRITICAL", cve="CVE-2021-44228", title="Log4Shell", flags={"critical_cve": True}),
        _finding("f:web-2", "web", "HIGH", cve="CVE-2024-1111", title="Web bug"),
        _finding("f:web-3", "web", "MEDIUM", title="TLS 1.0"),
        _finding("f:fw", "fw", "HIGH", title="Firewall bug"),
        _finding("f:dc", "dc", "HIGH", title="Domain bug"),
        _finding("f:db", "db", "CRITICAL", cve="CVE-2024-9999", title="DB bug"),
    ]
    plan = build_remediation_plan(
        nodes=nodes, edges=edges, findings=findings, verifications=[], crown_jewel_roles=["Database"]
    )
    assert EFFORT_WEIGHT == {"LOW": 1, "MEDIUM": 2, "HIGH": 3}
    assert EFFORT_LABELS == {"LOW": "Thấp", "MEDIUM": "Trung bình", "HIGH": "Cao"}
    assert plan["topology_status"] == "OK"
    assert plan["paths_before"] == 1 and plan["paths_after"] == 0
    assert 1 <= len(plan["steps"]) <= 5
    assert plan["exposure_reduction_pct"] == 100.0
    assert "giảm 100%" in plan["message"]

    allowed_types = {"BLOCK_EDGE", "PATCH_NODE_EXPLOITS", "PATCH_CVE", "APPLY_CONTROL"}
    for step in plan["steps"]:
        assert step["action"]["type"] in allowed_types
        assert step["action"]["type"] != "BLOCK_NODE"
        assert step["effort"] in {"LOW", "MEDIUM", "HIGH"}
        assert step["effort_label"] == EFFORT_LABELS[step["effort"]]
        assert step["effort_weight"] == EFFORT_WEIGHT[step["effort"]]
        if step["action"]["type"] == "PATCH_NODE_EXPLOITS":
            assert step["action"]["node_key"] not in {"fw", "dc", "db"}

    first = plan["steps"][0]
    assert first["action"]["type"] == "PATCH_NODE_EXPLOITS"
    assert first["action"]["node_key"] == "web"
    assert first["metadata"]["finding_count"] == 3
    assert "CVE-2021-44228" in first["metadata"]["finding_refs"]
    assert first["cumulative_reduction_pct"] == 100.0

    # Deterministic output on repeated calls.
    again = build_remediation_plan(
        nodes=nodes, edges=edges, findings=findings, verifications=[], crown_jewel_roles=["Database"]
    )
    assert again == plan


def test_remediation_plan_api_is_stateless_and_applies_to_what_if(client):
    lead = login(client, "lead")
    dev = login(client, "dev")
    pid = create_project(client, lead, name="Lộ trình", code="PLAN-1", crown_jewel_roles=["Database"])
    ingest_full_sample(client, lead, pid)

    first = client.post(f"/api/v1/projects/{pid}/simulate/remediation-plan", headers=lead)
    assert first.status_code == 200, first.text
    plan = first.json()
    second = client.post(f"/api/v1/projects/{pid}/simulate/remediation-plan", headers=dev)
    assert second.status_code == 200, second.text
    assert second.json() == plan
    assert plan["topology_status"] == "OK"
    assert plan["paths_before"] == 4
    assert plan["paths_after"] == 0
    assert plan["total_paths_eliminated"] == 4
    assert plan["exposure_reduction_pct"] == 100.0
    assert 1 <= len(plan["steps"]) <= 5
    assert "giảm 100%" in plan["message"]
    assert plan["remaining_paths"] == []
    assert plan["max_steps"] == 5

    allowed_types = {"BLOCK_EDGE", "PATCH_NODE_EXPLOITS", "PATCH_CVE", "APPLY_CONTROL"}
    cumulative = []
    for step in plan["steps"]:
        assert step["action"]["type"] in allowed_types
        assert step["action"]["type"] != "BLOCK_NODE"
        assert step["effort_label"] == EFFORT_LABELS[step["effort"]]
        assert step["paths_eliminated"] > 0
        cumulative.append(step["cumulative_reduction_pct"])
        if step["action"]["type"] == "PATCH_NODE_EXPLOITS":
            assert step["metadata"]["finding_count"] >= 1
    assert cumulative == sorted(cumulative)
    assert cumulative[-1] == 100.0
    assert any(step["action_type"] == "BLOCK_EDGE" and step["effort"] == "LOW" for step in plan["steps"])

    applied = client.post(
        f"/api/v1/projects/{pid}/simulate/what-if",
        headers=lead,
        json={"actions": [step["action"] for step in plan["steps"]]},
    )
    assert applied.status_code == 200, applied.text
    result = applied.json()
    assert result["paths_after"] == plan["paths_after"] == 0
    assert result["paths_before"] == 4
    assert result["changed_counts"]["patched_findings"] >= 1
    assert result["topology_status"] == "OK"
    assert "scenario_id" not in result
    assert client.get(f"/api/v1/projects/{pid}/simulate/what-if/scenarios", headers=lead).status_code == 404

    # A PATCH_NODE_EXPLOITS action clears pivot flags of patched findings.
    patch_step = next((step for step in plan["steps"] if step["action_type"] == "PATCH_NODE_EXPLOITS"), None)
    if patch_step is not None:
        patched = client.post(
            f"/api/v1/projects/{pid}/simulate/what-if",
            headers=lead,
            json={"actions": [patch_step["action"]]},
        )
        assert patched.status_code == 200, patched.text
        normalized = patched.json()["actions"][0]
        assert normalized["type"] == "PATCH_NODE_EXPLOITS"
        assert "cleared_flags" in normalized and isinstance(normalized["cleared_flags"], list)


def test_excel_v22_five_sheets_conditional_formatting_and_tcvn(client):
    lead = login(client, "lead")
    pid = create_project(client, lead, name="Excel v22", code="XLS-22", crown_jewel_roles=["Database"])
    ingest_full_sample(client, lead, pid)
    response = client.get(f"/api/v1/projects/{pid}/export/findings.xlsx", headers=lead)
    assert response.status_code == 200
    workbook = load_workbook(io.BytesIO(response.content))
    assert workbook.sheetnames == [
        "Tổng quan",
        "Bảng 3 lớp",
        "Đường tấn công & Choke Point",
        "STRIDE",
        "TCVN 11930 (Sơ bộ)",
    ]
    sheet = workbook["Bảng 3 lớp"]
    assert sheet.max_row == 44
    cf_ranges = {str(cf.sqref) for cf in sheet.conditional_formatting}
    assert cf_ranges == {f"G2:G{sheet.max_row}", f"M2:M{sheet.max_row}"}
    assert sheet.cell(row=1, column=19).value == "finding_ref_id"
    assert sheet.column_dimensions["S"].hidden is True
    assert all("H" not in rng.split(":")[0] for rng in cf_ranges)
    cf_colors = set()
    cf_formulas = set()
    for cf in sheet.conditional_formatting:
        for rule in cf.rules:
            if rule.dxf and rule.dxf.fill and rule.dxf.fill.fgColor:
                cf_colors.add(str(rule.dxf.fill.fgColor.rgb).upper())
            for formula in rule.formula or []:
                cf_formulas.add(str(formula))
    assert any("8B0000" in color for color in cf_colors)
    assert any("CRITICAL" in formula for formula in cf_formulas)
    validations = sheet.data_validations.dataValidation
    assert len(validations) == 2
    validation_ranges = {str(dv.sqref) for dv in validations}
    assert validation_ranges == {f"J2:J{sheet.max_row}", f"L2:L{sheet.max_row}"}
    formulas = " ".join(str(dv.formula1) for dv in validations)
    assert "Chưa xác minh" in formulas and "Phân vùng cách ly" in formulas

    tcvn_sheet = workbook["TCVN 11930 (Sơ bộ)"]
    tcvn_values = [str(cell.value) for row in tcvn_sheet.iter_rows() for cell in row if cell.value is not None]
    for level in ("Cấp 1", "Cấp 2", "Cấp 3", "Cấp 4", "Cấp 5"):
        assert any(value.startswith(level) for value in tcvn_values), level
    assert any("Ánh xạ tham chiếu kỹ thuật (sơ bộ)" in value for value in tcvn_values)

    overview_values = [str(cell.value) for row in workbook["Tổng quan"].iter_rows() for cell in row if cell.value is not None]
    assert not any("tuân thủ TCVN 11930" in value.lower() for value in overview_values + tcvn_values)
    uuid_re = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", re.I)
    for ws in workbook.worksheets:
        for row in ws.iter_rows():
            for cell in row:
                if isinstance(cell.value, str):
                    assert not uuid_re.search(cell.value), f"raw UUID in {ws.title}!{cell.coordinate}"
    assert workbook["Đường tấn công & Choke Point"].max_row > 5

    tcvn_api = client.get(f"/api/v1/projects/{pid}/tcvn", headers=lead).json()
    assert [level["name"] for level in tcvn_api["levels"]] == ["Cấp 1", "Cấp 2", "Cấp 3", "Cấp 4", "Cấp 5"]
    assert "Ánh xạ tham chiếu kỹ thuật (sơ bộ)" in tcvn_api["disclaimer"]

    # HOST_AUDIT gets its own Vietnamese domain label in the Excel export.
    audit_pid = create_project(client, lead, name="Host audit", code="XLS-HA")
    assert upload(client, lead, audit_pid, "host-audit", "hardeningkitty.json", sample_bytes("host_audit/hardeningkitty.json")).status_code == 200
    audit_export = client.get(f"/api/v1/projects/{audit_pid}/export/findings.xlsx", headers=lead)
    assert audit_export.status_code == 200
    audit_wb = load_workbook(io.BytesIO(audit_export.content))
    audit_sheet = audit_wb["Bảng 3 lớp"]
    domains = [str(audit_sheet.cell(row=row, column=3).value or "") for row in range(2, audit_sheet.max_row + 1)]
    assert any(domain == "Kiểm tra cấu hình host" for domain in domains)
    assert all(domain != "HOST_AUDIT" for domain in domains)


def test_evat_arch_v1_schema_sample_prompt_and_validation(client):
    lead = login(client, "lead")
    dev = login(client, "dev")
    pid = create_project(client, lead, name="Arch v1", code="ARCH-V1")

    sample = client.get("/api/v1/architecture/sample", headers=lead)
    assert sample.status_code == 200
    assert "attachment" in sample.headers["content-disposition"]
    assert "schema_version: evat.arch.v1" in sample.text
    assert client.get("/api/v1/architecture/sample", headers=dev).status_code == 200
    assert client.get("/api/v1/architecture/sample").status_code == 401

    prompt = client.get("/api/v1/architecture/extraction-prompt", headers=lead)
    assert prompt.status_code == 200
    assert "KHÔNG bịa IP" in prompt.text and "has_tls" in prompt.text and "provenance: INFERRED" in prompt.text
    assert client.get("/api/v1/architecture/extraction-prompt").status_code == 401

    sample_yaml = (KNOWLEDGE_DIR / "evat-arch-v1.sample.yaml").read_text(encoding="utf-8")
    ingested = upload(client, lead, pid, "architecture", "evat-arch-v1.sample.yaml", sample_yaml.encode("utf-8"))
    assert ingested.status_code == 200, ingested.text
    body = ingested.json()
    assert body["source_mode"] == "DIAGRAM_IMPORTED"
    assert body["stats"]["schema_version"] == "evat.arch.v1"
    assert body["stats"]["origin"] == "DIAGRAM_IMPORTED"
    assert body["stats"]["nodes"] == 5 and body["stats"]["edges"] == 4
    assert any(
        warning["code"] == "EXTRACTED_DATA_NEEDS_CONFIRMATION"
        and warning["message"] == "Dữ liệu trích xuất từ sơ đồ — cần xác nhận thực tế"
        for warning in body["warnings"]
    )
    graph = client.get(f"/api/v1/projects/{pid}/graph", headers=lead).json()
    assert graph["stats"]["raw_nodes"] == 5 and graph["stats"]["raw_edges"] == 4
    labels = {node["label"]: node for node in graph["nodes"]}
    assert labels["db-a"]["is_crown_jewel"] is True
    edge_provenances = {edge["provenance"] for edge in graph["edges"]}
    assert "INFERRED" in edge_provenances and "MANUAL_VERIFIED" in edge_provenances

    parsed = yaml.safe_load(sample_yaml)

    def invalid_doc(mutator):
        doc = json.loads(json.dumps(parsed))
        mutator(doc)
        return yaml.safe_dump(doc, allow_unicode=True, sort_keys=False).encode("utf-8")

    cases = [
        (lambda d: d["components"][0].pop("role_tech"), "/components/0/role_tech"),
        (lambda d: d["components"][2].__setitem__("trust_boundary", "missing"), "/components/2/trust_boundary"),
        (lambda d: d["components"][1].__setitem__("id", "internet"), "/components/1/id"),
        (lambda d: d["dataflows"][0].__setitem__("source", "ghost"), "/dataflows/0/source"),
        (lambda d: d["dataflows"][0].__setitem__("target", "internet"), "/dataflows/0/target"),
        (lambda d: d["components"][0].__setitem__("ips", ["999.1.1.1"]), "/components/0/ips/0"),
        (lambda d: d["components"][0].__setitem__("cidrs", ["10.0.0.0/99"]), "/components/0/cidrs/0"),
        (lambda d: d["dataflows"][0].__setitem__("provenance", "OBSERVED"), "/dataflows/0/provenance"),
    ]
    for mutator, expected_path in cases:
        response = upload(client, lead, pid, "architecture", "invalid.yaml", invalid_doc(mutator))
        assert response.status_code == 422, response.text
        detail = response.json()["detail"]
        assert detail["code"] == "ARCHITECTURE_SCHEMA_INVALID"
        assert any(item["path"] == expected_path for item in detail["details"]), (expected_path, detail["details"])

    # AI_EXTRACTED origin requires INFERRED (unless MANUAL_VERIFIED), and emits the confirmation warning.
    ai_doc = json.loads(json.dumps(parsed))
    ai_doc["origin"] = "AI_EXTRACTED"
    ai_doc["dataflows"][0]["provenance"] = "OBSERVED"
    ai_bad = upload(
        client, lead, pid, "architecture", "ai-bad.yaml",
        yaml.safe_dump(ai_doc, allow_unicode=True, sort_keys=False).encode("utf-8"),
    )
    assert ai_bad.status_code == 422
    assert ai_bad.json()["detail"]["code"] == "ARCHITECTURE_SCHEMA_INVALID"
    assert any(item["path"] == "/dataflows/0/provenance" for item in ai_bad.json()["detail"]["details"])

    ai_ok_doc = json.loads(json.dumps(parsed))
    ai_ok_doc["origin"] = "AI_EXTRACTED"
    for flow in ai_ok_doc["dataflows"]:
        flow["provenance"] = "INFERRED"
    ai_ok_doc["dataflows"][1]["provenance"] = "MANUAL_VERIFIED"
    ai_ok = upload(
        client, lead, pid, "architecture", "ai-ok.yaml",
        yaml.safe_dump(ai_ok_doc, allow_unicode=True, sort_keys=False).encode("utf-8"),
    )
    assert ai_ok.status_code == 200, ai_ok.text
    assert ai_ok.json()["source_mode"] == "AI_EXTRACTED"
    assert any(warning["code"] == "EXTRACTED_DATA_NEEDS_CONFIRMATION" for warning in ai_ok.json()["warnings"])

    # MANUAL_VERIFIED origin does not emit the extracted-data warning.
    manual_pid = create_project(client, lead, name="Arch manual", code="ARCH-MAN")
    manual_doc = json.loads(json.dumps(parsed))
    manual_doc["origin"] = "MANUAL_VERIFIED"
    manual_doc["dataflows"][0]["provenance"] = "MANUAL_VERIFIED"
    manual_doc["dataflows"][1]["provenance"] = "MANUAL_VERIFIED"
    manual_doc["dataflows"][2]["provenance"] = "MANUAL_VERIFIED"
    manual_doc["dataflows"][3]["provenance"] = "MANUAL_VERIFIED"
    manual = upload(
        client, lead, manual_pid, "architecture", "manual.yaml",
        yaml.safe_dump(manual_doc, allow_unicode=True, sort_keys=False).encode("utf-8"),
    )
    assert manual.status_code == 200, manual.text
    assert manual.json()["source_mode"] == "MANUAL_VERIFIED"
    assert manual.json()["warnings"] == []


def test_level0_payload_complex_blocks_and_boundary_stubs(client):
    lead = login(client, "lead")
    pid = create_project(client, lead, name="Level0", code="L0-1", crown_jewel_roles=["Database"])
    ingest_full_sample(client, lead, pid)
    graph = client.get(f"/api/v1/projects/{pid}/graph", headers=lead).json()
    assert graph["topology_status"] == "OK"
    level0 = graph["level0"]
    assert level0["frameless"] is False
    assert level0["nodes"] and level0["edges"]
    assert level0["boundaries"] and all(boundary["trust_boundary"] for boundary in level0["boundaries"])
    boundary_names = {boundary["name"] for boundary in level0["boundaries"]}
    assert boundary_names == {node["trust_boundary"] for node in level0["nodes"]}
    ids = {node["id"] for node in level0["nodes"]}
    complex_blocks = [node for node in level0["nodes"] if node.get("is_complex")]
    assert len(complex_blocks) >= 2
    for block in complex_blocks:
        assert block["is_cluster"] is True
        assert block["has_subdiagram"] is True
        assert block["child_cluster_count"] >= 2
        assert len(block["cluster_ids"]) == block["child_cluster_count"]
        assert block["member_count"] >= 1
        assert block["attack_path_count"] >= 1
    for edge in level0["edges"]:
        assert edge["source"] in ids and edge["target"] in ids and edge["source"] != edge["target"]
    assert graph["stats"]["level0_blocks"] == len(level0["nodes"])
    assert graph["stats"]["complex_blocks"] == len(complex_blocks)
    assert graph["stats"]["topology_status"] == "OK"
    corp = next((block for block in level0["nodes"] if "CORP" in str(block.get("label", "")).upper()), None)
    assert corp is not None and corp.get("is_complex") is True
    assert corp["attack_path_count"] >= 3

    # Cluster subdiagram carries boundary stubs for crossing flows.
    found_stubs = False
    for cluster in graph["nodes"][:12]:
        response = client.get(
            f"/api/v1/projects/{pid}/graph/clusters/{quote(str(cluster['id']), safe=':')}",
            headers=lead,
        )
        if response.status_code != 200:
            continue
        payload = response.json()
        assert "boundary_stubs" in payload and isinstance(payload["boundary_stubs"], list)
        if payload["boundary_stubs"]:
            found_stubs = True
            stub = payload["boundary_stubs"][0]
            assert {"node_key", "label", "direction", "edge_label"}.issubset(stub.keys())
            break
    assert found_stubs, "expected at least one cluster subdiagram with boundary stubs"
