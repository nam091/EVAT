from __future__ import annotations

import pytest

from app.engines.clustering import compute_clusters, lint_diagram
from app.engines.verification import VerificationValidationError, compute_residual, infer_lateral_movement_warning, validate_verification_payload
from tests.conftest import create_project, ingest_full_sample, login, upload


def _node(key: str, **extra):
    base = {
        "node_key": key,
        "layer": "NETWORK",
        "kind": "HOST",
        "name": key,
        "role_tech": "Web Server",
        "zone": "DMZ",
        "trust_boundary": "DMZ",
        "machine_segregation": "INTERNAL",
        "source_domain": "VA",
        "attributes": {},
    }
    base.update(extra)
    return base


def _finding(ref: str, asset_key: str, severity: str = "MEDIUM", flags: dict | None = None, **extra):
    base = {
        "finding_ref_id": ref,
        "source_domain": "VA",
        "asset_key": asset_key,
        "asset_name": asset_key,
        "vuln_id": ref,
        "title": ref,
        "severity": severity,
        "structured_flags": flags or {},
        "stride_labels": ["T"],
        "is_active": True,
    }
    base.update(extra)
    return base


def test_security_equivalence_clustering_and_outlier_breakout():
    nodes = [_node(f"web-{i}") for i in range(1, 5)]
    nodes.append(_node("api-1", role_tech="Core API", trust_boundary="APP", zone="APP"))
    nodes.append(_node("db-1", role_tech="Database", trust_boundary="DATA", zone="DATA"))
    findings = [
        _finding("f-crit", "web-1", "CRITICAL", {"critical_cve": True}),
        _finding("f-med", "web-2", "MEDIUM"),
        _finding("f-med3", "web-3", "MEDIUM"),
        _finding("f-med4", "web-4", "MEDIUM"),
    ]
    result = compute_clusters(nodes=nodes, edges=[], findings=findings, verifications=[], crown_jewel_roles=["Database"])
    clusters = {c["label"]: c for c in result["clusters"]}
    assert "Web Server ×3" in clusters and clusters["Web Server ×3"]["member_count"] == 3
    assert clusters["Web Server ×3"]["member_keys"] == ["web-2", "web-3", "web-4"]
    assert clusters["Web Server ×3"]["severity"] == "MEDIUM"
    assert "web-1" in clusters and clusters["web-1"]["outlier"] is True
    assert "CRITICAL_CVE" in clusters["web-1"]["outlier_reasons"]
    assert clusters["db-1"]["is_crown_jewel"] is True and clusters["db-1"]["outlier"] is True

    # Deterministic: same input -> same cluster ids.
    again = compute_clusters(nodes=nodes, edges=[], findings=findings, verifications=[], crown_jewel_roles=["Database"])
    assert [(c["id"], c["label"]) for c in result["clusters"]] == [(c["id"], c["label"]) for c in again["clusters"]]

    # Verification removing the critical CVE flag lets web-1 rejoin the equivalence cluster (now ×4).
    verifications = [{"finding_ref_id": "f-crit", "status": "FALSE_POSITIVE", "residual_severity": "NONE", "effective_exposure": "NOT_APPLICABLE", "lateral_movement_warning": False}]
    mitigated = compute_clusters(nodes=nodes, edges=[], findings=findings, verifications=verifications, crown_jewel_roles=["Database"])
    labels = {c["label"]: c for c in mitigated["clusters"]}
    assert "web-1" not in labels
    assert labels["Web Server ×4"]["member_count"] == 4
    assert labels["Web Server ×4"]["outlier"] is False
    assert "web-1" in labels["Web Server ×4"]["member_keys"]


def test_privileged_host_network_and_attack_path_nodes_never_merge():
    nodes = [
        _node("p1", attributes={"privileged": True}),
        _node("p2", attributes={"host_network": True}),
        _node("p3"),
        _node("p4"),
    ]
    findings = [_finding("f1", "p1", "HIGH", {"privileged": True}), _finding("f2", "p2", "HIGH", {"host_network": True}), _finding("f3", "p3", "LOW")]
    # Being merely on a path no longer breaks out a node; only an actually exploited asset on a path does.
    transit = compute_clusters(nodes=nodes, edges=[], findings=findings, verifications=[], on_attack_path_keys={"p4"}, crown_jewel_roles=[])
    transit_labels = {c["label"]: c for c in transit["clusters"]}
    assert "Web Server ×2" in transit_labels and "p3" in transit_labels["Web Server ×2"]["member_keys"] and "p4" in transit_labels["Web Server ×2"]["member_keys"]
    assert transit_labels["Web Server ×2"]["outlier"] is False

    result = compute_clusters(
        nodes=nodes, edges=[], findings=findings, verifications=[], on_attack_path_keys={"p4"}, exploited_keys={"p4"}, crown_jewel_roles=[]
    )
    clusters = {c["label"]: c for c in result["clusters"]}
    assert clusters["p1"]["outlier"] and "PRIVILEGED" in clusters["p1"]["outlier_reasons"]
    assert clusters["p2"]["outlier"] and "HOST_NETWORK" in clusters["p2"]["outlier_reasons"]
    assert clusters["p4"]["outlier"] and "EXPLOIT_ON_ATTACK_PATH" in clusters["p4"]["outlier_reasons"]
    assert all(c["member_count"] == 1 for c in clusters.values())


def test_subdiagram_and_lint_api(client):
    lead = login(client, "lead")
    pid = create_project(client, lead, name="DFD", code="DFD-1", crown_jewel_roles=["Database"])
    ingest_full_sample(client, lead, pid)
    graph = client.get(f"/api/v1/projects/{pid}/graph", headers=lead).json()
    cluster = next(c for c in graph["nodes"] if c["label"] == "Web Server ×3")
    sub = client.get(f"/api/v1/projects/{pid}/graph/clusters/{cluster['id']}", headers=lead)
    assert sub.status_code == 200
    body = sub.json()
    assert len(body["nodes"]) == 3
    assert body["cluster"]["member_count"] == 3
    assert {n["label"].lower() for n in body["nodes"]} == {"web-02", "web-03", "web-04"}
    assert client.get(f"/api/v1/projects/{pid}/graph/clusters/unknown", headers=lead).status_code == 404

    codes = {item["code"] for item in graph["lint"]}
    assert "INFERRED_FLOW_PENDING" in codes
    assert "BOUNDARY_FLOW_NO_TLS" in codes
    assert "BOUNDARY_FLOW_NO_AUTH" in codes

    # Report view is strictly more compact and keeps crown jewels.
    report = client.get(f"/api/v1/projects/{pid}/graph?view=report", headers=lead).json()
    assert report["stats"]["clusters"] <= graph["stats"]["clusters"]
    assert any(c["is_crown_jewel"] for c in report["nodes"])
    assert all(set(b["layers"]) for b in report["boundaries"])

    # Layer filter keeps only requested layer clusters.
    k8s = client.get(f"/api/v1/projects/{pid}/graph?layers=app_k8s", headers=lead).json()
    assert k8s["nodes"] and all(c["layer"] == "APP_K8S" for c in k8s["nodes"])


def test_isolated_process_lint():
    clusters = [{"id": "nd:a", "label": "Orphan", "kind": "PROCESS", "severity": "LOW"}]
    issues = lint_diagram(clusters, [])
    assert issues and issues[0]["code"] == "ISOLATED_PROCESS"


def test_residual_risk_matrix_strict_rules():
    assert compute_residual(original_severity="CRITICAL", status="CONFIRMED", compensating_control_type=None, lateral_movement_warning=True) == ("CRITICAL", "PUBLIC")
    assert compute_residual(original_severity="CRITICAL", status="FALSE_POSITIVE", compensating_control_type=None, lateral_movement_warning=False) == ("NONE", "NOT_APPLICABLE")
    assert compute_residual(original_severity="HIGH", status="NOT_APPLICABLE", compensating_control_type=None, lateral_movement_warning=False) == ("NONE", "NOT_APPLICABLE")

    # Strong isolation: drop up to 2 steps, or only 1 with lateral warning.
    assert compute_residual(original_severity="CRITICAL", status="MITIGATED_BY_CONTROL", compensating_control_type="SEGMENTATION", lateral_movement_warning=False) == ("MEDIUM", "ISOLATED")
    assert compute_residual(original_severity="CRITICAL", status="MITIGATED_BY_CONTROL", compensating_control_type="SEGMENTATION", lateral_movement_warning=True) == ("HIGH", "FILTERED_INTERNAL")
    assert compute_residual(original_severity="HIGH", status="MITIGATED_BY_CONTROL", compensating_control_type="K8S_NETWORK_POLICY", lateral_movement_warning=False) == ("LOW", "ISOLATED")
    assert compute_residual(original_severity="HIGH", status="MITIGATED_BY_CONTROL", compensating_control_type="K8S_NETWORK_POLICY", lateral_movement_warning=True) == ("MEDIUM", "FILTERED_INTERNAL")

    # Perimeter / internal controls: drop at most 1 step, or 0 with lateral warning.
    for control in ("PERIMETER_FIREWALL", "WAF", "MTLS_AUTH", "INTERNAL_ONLY", "OTHER"):
        assert compute_residual(original_severity="CRITICAL", status="MITIGATED_BY_CONTROL", compensating_control_type=control, lateral_movement_warning=False) == ("HIGH", "FILTERED_INTERNAL")
        assert compute_residual(original_severity="CRITICAL", status="MITIGATED_BY_CONTROL", compensating_control_type=control, lateral_movement_warning=True) == ("CRITICAL", "FILTERED_INTERNAL")
        assert compute_residual(original_severity="HIGH", status="MITIGATED_BY_CONTROL", compensating_control_type=control, lateral_movement_warning=False) == ("MEDIUM", "FILTERED_INTERNAL")
        assert compute_residual(original_severity="HIGH", status="MITIGATED_BY_CONTROL", compensating_control_type=control, lateral_movement_warning=True) == ("HIGH", "FILTERED_INTERNAL")
    assert compute_residual(original_severity="LOW", status="MITIGATED_BY_CONTROL", compensating_control_type="SEGMENTATION", lateral_movement_warning=False) == ("INFO", "ISOLATED")

    with pytest.raises(VerificationValidationError):
        compute_residual(original_severity="HIGH", status="MITIGATED_BY_CONTROL", compensating_control_type=None, lateral_movement_warning=False)
    with pytest.raises(VerificationValidationError):
        compute_residual(original_severity="HIGH", status="MITIGATED_BY_CONTROL", compensating_control_type="INTERNAL_ONLY_STRONG", lateral_movement_warning=False)


def test_lateral_warning_only_from_structured_flags():
    assert infer_lateral_movement_warning(finding_flags={"critical_cve": True}) is True
    assert infer_lateral_movement_warning(finding_flags={"privileged": True}) is True
    assert infer_lateral_movement_warning(finding_flags={"host_network": True}) is True
    assert infer_lateral_movement_warning(finding_flags={"any_any": True}) is True
    assert infer_lateral_movement_warning(finding_flags={"dcsync": True}) is True
    assert infer_lateral_movement_warning(finding_flags={"cleartext_secret": True}) is True
    assert infer_lateral_movement_warning(node_attributes={"host_network": True}) is True
    # Free-text words like "password"/"secret" in recommendation must never trigger the warning.
    finding_with_text = {"title": "Weak config", "recommendation": "Rotate password and secret tokens; remove cleartext password", "description": "privileged domain admin dcsync"}
    assert infer_lateral_movement_warning(finding_flags=finding_with_text, node_attributes={"description": "password secret"}) is False


def test_verification_validation_rules():
    with pytest.raises(VerificationValidationError):
        validate_verification_payload(status="SAFE", evidence_note="note", compensating_control_type=None)
    with pytest.raises(VerificationValidationError):
        validate_verification_payload(status="CONFIRMED", evidence_note="  ", compensating_control_type=None)
    with pytest.raises(VerificationValidationError):
        validate_verification_payload(status="MITIGATED_BY_CONTROL", evidence_note="ok note", compensating_control_type=None)
    status, note, control = validate_verification_payload(status="MITIGATED_BY_CONTROL", evidence_note="  ok note  ", compensating_control_type="internal_only")
    assert (status, note, control) == ("MITIGATED_BY_CONTROL", "ok note", "INTERNAL_ONLY")
    status, note, control = validate_verification_payload(status="CONFIRMED", evidence_note="ok note", compensating_control_type="WAF")
    assert control is None


def _find(findings: list[dict], *, vuln_prefix: str, asset_contains: str) -> dict:
    match = [f for f in findings if f["vuln_id"].startswith(vuln_prefix) and asset_contains in f["asset_name"].lower()]
    assert match, f"finding not found: {vuln_prefix} on {asset_contains}"
    return match[0]


def test_verification_api_matrix_feedback_and_audit(client):
    lead = login(client, "lead")
    engineer = login(client, "engineer")
    dev = login(client, "dev")
    pid = create_project(client, lead, name="Xác minh", code="VER-1", crown_jewel_roles=["Database"])
    ingest_full_sample(client, lead, pid)

    findings = client.get(f"/api/v1/projects/{pid}/findings", headers=lead).json()["findings"]
    db_finding = _find(findings, vuln_prefix="NESSUS-182500", asset_contains="db-01")
    web_crit = _find(findings, vuln_prefix="NESSUS-155999", asset_contains="web-01")
    web_tls = _find(findings, vuln_prefix="NESSUS-104743", asset_contains="web-01")
    assert web_crit["severity"] == "CRITICAL" and web_crit["lateral_movement_warning"] is True
    # Fix 4: HIGH+ finding on a Crown Jewel node raises lateral movement warning dynamically.
    assert db_finding["severity"] == "HIGH" and db_finding["lateral_movement_warning"] is True

    # 422 business validation
    assert client.post(f"/api/v1/projects/{pid}/verifications", headers=lead, json={"finding_ref_id": db_finding["finding_ref_id"], "status": "MITIGATED_BY_CONTROL", "evidence_note": "Có firewall"}).status_code == 422
    assert client.post(f"/api/v1/projects/{pid}/verifications", headers=lead, json={"finding_ref_id": db_finding["finding_ref_id"], "status": "CONFIRMED", "evidence_note": ""}).status_code == 422
    assert client.post(f"/api/v1/projects/{pid}/verifications", headers=lead, json={"finding_ref_id": db_finding["finding_ref_id"], "status": "SAFE", "evidence_note": "abc"}).status_code == 422
    assert client.post(f"/api/v1/projects/{pid}/verifications", headers=dev, json={"finding_ref_id": db_finding["finding_ref_id"], "status": "CONFIRMED", "evidence_note": "abc"}).status_code == 403

    # INTERNAL_ONLY drops at most 1 step; original_severity comes from DB even if client lies.
    saved = client.post(
        f"/api/v1/projects/{pid}/verifications",
        headers=lead,
        json={
            "finding_ref_id": db_finding["finding_ref_id"],
            "status": "MITIGATED_BY_CONTROL",
            "compensating_control_type": "INTERNAL_ONLY",
            "evidence_note": "DB chỉ nghe nội bộ qua security group, đã kiểm chứng bằng nmap từ ngoài.",
            "original_severity": "LOW",
        },
    )
    assert saved.status_code == 200, saved.text
    body = saved.json()
    assert body["verification"]["original_severity"] == "HIGH"
    assert body["verification"]["residual_severity"] == "HIGH"
    assert body["verification"]["effective_exposure"] == "FILTERED_INTERNAL"
    assert body["verification"]["lateral_movement_warning"] is True
    verification_id = body["verification"]["id"]

    # Strong isolation on a non-lateral finding drops 2 steps.
    patched = client.patch(
        f"/api/v1/projects/{pid}/verifications/{verification_id}",
        headers=engineer,
        json={"compensating_control_type": "SEGMENTATION", "evidence_note": "Đã tách VLAN riêng cho DB, kiểm chứng lại."},
    )
    assert patched.status_code == 200, patched.text
    assert patched.json()["verification"]["residual_severity"] == "MEDIUM"
    assert patched.json()["verification"]["effective_exposure"] == "FILTERED_INTERNAL"
    assert patched.json()["verification"]["lateral_movement_warning"] is True

    # Fix 4: editing recomputes lateral warning from current context instead of trusting the stale stored flag.
    from sqlalchemy import select

    from app.core.db import OwnerSessionLocal
    from app.models import FindingVerification

    owner = OwnerSessionLocal()
    try:
        row = owner.scalar(select(FindingVerification).where(FindingVerification.finding_ref_id == db_finding["finding_ref_id"]))
        row.lateral_movement_warning = False
        owner.commit()
    finally:
        owner.close()
    edited = client.patch(
        f"/api/v1/projects/{pid}/verifications/{verification_id}",
        headers=lead,
        json={"compensating_control_type": "SEGMENTATION", "evidence_note": "Sửa ghi chú, tính lại cờ lateral."},
    )
    assert edited.status_code == 200
    assert edited.json()["verification"]["lateral_movement_warning"] is True
    assert edited.json()["verification"]["residual_severity"] == "MEDIUM"
    assert edited.json()["verification"]["effective_exposure"] == "FILTERED_INTERNAL"

    # Reset db finding to FALSE_POSITIVE so later feedback checks start clean.
    assert client.patch(f"/api/v1/projects/{pid}/verifications/{verification_id}", headers=lead, json={"status": "FALSE_POSITIVE", "compensating_control_type": None, "evidence_note": "Bản ghi kiểm thử."}).status_code == 200

    # Feedback loop: under v2.2 exploitable-pivot rules, the MEDIUM TLS 1.0 finding on web-01 is not a pivot.
    # Mitigating TLS alone therefore leaves Log4Shell (CRITICAL) exploitable and eliminates no path.
    before = client.get(f"/api/v1/projects/{pid}/graph", headers=lead).json()["attack_paths"]["summary"]["total_paths"]
    tls = client.post(
        f"/api/v1/projects/{pid}/verifications",
        headers=lead,
        json={"finding_ref_id": web_tls["finding_ref_id"], "status": "MITIGATED_BY_CONTROL", "compensating_control_type": "SEGMENTATION", "evidence_note": "Đã cách ly web-01 bằng phân vùng mạng và tắt TLS 1.0."},
    )
    assert tls.status_code == 200, tls.text
    assert tls.json()["verification"]["residual_severity"] == "INFO"
    assert tls.json()["verification"]["effective_exposure"] == "ISOLATED"
    feedback_tls = tls.json()["feedback"]
    assert feedback_tls["paths_before"] == before
    assert feedback_tls["paths_after"] == before
    assert feedback_tls["eliminated_count"] == 0

    # FALSE_POSITIVE on Log4Shell removes the only pivot exploit on web-01 -> its 3 paths die; K8s path survives.
    fp = client.post(
        f"/api/v1/projects/{pid}/verifications",
        headers=lead,
        json={"finding_ref_id": web_crit["finding_ref_id"], "status": "FALSE_POSITIVE", "evidence_note": "Kiểm chứng phiên bản log4j đã được nâng cấp trên web-01."},
    )
    assert fp.status_code == 200, fp.text
    feedback = fp.json()["feedback"]
    assert feedback["paths_before"] == before
    assert feedback["paths_after"] == before - 3
    assert feedback["eliminated_count"] == 3
    assert feedback["bypass_detected"] is True
    assert "còn" in feedback["message"]
    after_fp = client.get(f"/api/v1/projects/{pid}/graph", headers=lead).json()["attack_paths"]["paths"]
    assert not any("web-01" in p["display_narrative"].lower() for p in after_fp)
    assert any("public-gateway" in p["display_narrative"] for p in after_fp)

    # Delete Log4Shell false positive -> web-01 pivot restored and eliminated paths come back.
    deleted = client.delete(f"/api/v1/projects/{pid}/verifications/{fp.json()['verification']['id']}", headers=lead)
    assert deleted.status_code == 200
    assert deleted.json()["feedback"]["paths_after"] == before
    assert deleted.json()["feedback"]["new_path_hashes"]
    # Delete TLS verification too so only the DB verification remains.
    assert client.delete(f"/api/v1/projects/{pid}/verifications/{tls.json()['verification']['id']}", headers=lead).status_code == 200

    # Summary 3 layers
    summary = client.get(f"/api/v1/projects/{pid}/verifications/summary", headers=lead).json()["summary"]
    assert summary["total_findings"] == 43
    assert summary["status_counts"]["FALSE_POSITIVE"] == 1
    assert summary["status_counts"]["MITIGATED_BY_CONTROL"] == 0
    assert summary["residual_counts"]["NONE"] == 1
    assert summary["reduction_pct"] > 0

    # Audit trail
    logs = client.get(f"/api/v1/projects/{pid}/audit-logs", headers=lead).json()["logs"]
    actions = [log["action"] for log in logs]
    assert "verification.recorded" in actions and "verification.deleted" in actions
    assert client.get(f"/api/v1/projects/{pid}/audit-logs", headers=dev).status_code == 403


def test_flow_provenance_confirm_and_dismiss(client):
    lead = login(client, "lead")
    dev = login(client, "dev")
    pid = create_project(client, lead, name="Luồng", code="FLOW-1", crown_jewel_roles=["Database"])
    ingest_full_sample(client, lead, pid)
    graph = client.get(f"/api/v1/projects/{pid}/graph", headers=lead).json()
    inferred = [e for e in graph["edges"] if e["provenance"] == "INFERRED"]
    assert len(inferred) >= 2
    target = inferred[0]
    assert client.post(f"/api/v1/projects/{pid}/flows/provenance", headers=dev, json={"edge_ids": target["raw_edge_ids"], "action": "CONFIRM"}).status_code == 403
    confirmed = client.post(f"/api/v1/projects/{pid}/flows/provenance", headers=lead, json={"edge_ids": target["raw_edge_ids"], "action": "CONFIRM", "note": "Đã xác nhận qua log"})
    assert confirmed.status_code == 200 and confirmed.json()["updated"] == len(target["raw_edge_ids"])

    graph2 = client.get(f"/api/v1/projects/{pid}/graph", headers=lead).json()
    matching = [e for e in graph2["edges"] if e["label"] == target["label"] and set(e["raw_source_keys"]) & set(target["raw_source_keys"])]
    assert matching and matching[0]["provenance"] == "OBSERVED" and matching[0]["status"] == "CONFIRMED"

    other = next(e for e in graph2["edges"] if e["provenance"] == "INFERRED")
    dismissed = client.post(f"/api/v1/projects/{pid}/flows/provenance", headers=lead, json={"edge_ids": other["raw_edge_ids"], "action": "DISMISS"})
    assert dismissed.status_code == 200
    graph3 = client.get(f"/api/v1/projects/{pid}/graph", headers=lead).json()
    remaining_ids = {eid for e in graph3["edges"] for eid in e["raw_edge_ids"]}
    assert not (set(other["raw_edge_ids"]) & remaining_ids)
    logs = client.get(f"/api/v1/projects/{pid}/audit-logs", headers=lead).json()["logs"]
    assert any(log["action"] == "flow.provenance_updated" for log in logs)
