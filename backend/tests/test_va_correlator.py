from __future__ import annotations

import json
import re
from pathlib import Path

import yaml

from app.adapters.va_csv import CsvVaIngestor
from app.engines.fingerprint import make_fingerprint
from app.engines.k8s_analyzer import analyze_k8s
from app.engines.va_correlator import correlate_va_findings

FIXTURES = Path(__file__).parent / "fixtures"
SAMPLE_DIR = FIXTURES / "sample_data"
HEX64 = re.compile(r"^[0-9a-f]{64}$")
PROJECT_ID = "11111111-1111-1111-1111-111111111111"


def _sample():
    assets = {a["asset_key"]: a for a in yaml.safe_load((FIXTURES / "assets.yaml").read_text())["assets"]}
    rules = yaml.safe_load((FIXTURES / "ownership_rules.yaml").read_text())
    sanitized = json.loads((SAMPLE_DIR / "k8s_pay-prod_sanitized.json").read_text())["items"]
    crb = json.loads((SAMPLE_DIR / "k8s_pay-prod_clusterrolebindings.json").read_text())["items"]
    roles = json.loads((SAMPLE_DIR / "k8s_pay-prod_rbac_roles.json").read_text())["items"]
    k8s_result = analyze_k8s(sanitized, crb, roles, assets, rules)
    records = CsvVaIngestor().parse((SAMPLE_DIR / "sample_va_findings.csv").read_bytes())
    return assets, rules, k8s_result, records


def test_sample_va_correlation_app_sidecar_shared_base_and_unmapped() -> None:
    assets, rules, k8s_result, records = _sample()
    assert len(records) == 8
    result = correlate_va_findings(PROJECT_ID, records, assets, k8s_result, rules)

    by_cve = {item["cve_id"]: item for item in result.correlated}
    assert set(by_cve) == {"CVE-2025-1001", "CVE-2025-2002", "CVE-2025-3003", "CVE-2025-4004"}

    app_item = by_cve["CVE-2025-1001"]
    assert app_item["owner_type"] == "APP"
    assert app_item["owner_team"] == "Team-Payment"
    assert app_item["asset_keys"] == ["svc-payment-gw"]
    assert app_item["fingerprint"] == make_fingerprint(PROJECT_ID, "svc-payment-gw", "CVE-2025-1001")

    sidecar = by_cve["CVE-2025-2002"]
    assert sidecar["owner_type"] == "INFRA_SIDECAR"
    assert sidecar["owner_team"] == "Platform-Infra"
    assert sidecar["asset_keys"] == ["svc-auth", "svc-payment-gw"]
    assert sidecar["fingerprint"] == make_fingerprint(PROJECT_ID, "INFRA_SIDECAR", "docker.io/istio/proxyv2", "CVE-2025-2002")

    shared = by_cve["CVE-2025-3003"]
    assert shared["owner_type"] == "SHARED_BASE"
    assert shared["owner_team"] == "Platform-BaseImage"
    assert shared["asset_keys"] == ["svc-worker-notify", "svc-worker-recon"]
    assert shared["fingerprint"] == make_fingerprint(PROJECT_ID, "SHARED_BASE", "registry.local/worker-base", "CVE-2025-3003")

    host_item = by_cve["CVE-2025-4004"]
    assert host_item["owner_type"] == "APP"
    assert host_item["owner_team"] == "DBA-Core"
    assert host_item["asset_keys"] == ["db-core"]
    assert host_item["source_ref"] == "10.20.30.50"

    for item in result.correlated:
        assert HEX64.match(item["fingerprint"])


def test_vex_not_affected_and_fixed_are_suppressed_never_unmapped() -> None:
    assets, rules, k8s_result, records = _sample()
    result = correlate_va_findings(PROJECT_ID, records, assets, k8s_result, rules)
    suppressed = {item["cve_id"]: item for item in result.suppressed}
    assert set(suppressed) == {"CVE-2025-1099", "CVE-2025-1098"}
    assert suppressed["CVE-2025-1099"]["vex_status"] == "NOT_AFFECTED"
    assert suppressed["CVE-2025-1099"]["status"] == "SUPPRESSED_BY_VEX"
    assert suppressed["CVE-2025-1099"]["jira_action"] == "SUPPRESSED_BY_VEX"
    assert suppressed["CVE-2025-1099"]["asset_keys"] == ["svc-payment-gw"]
    assert suppressed["CVE-2025-1098"]["vex_status"] == "FIXED"
    assert suppressed["CVE-2025-1098"]["asset_keys"] == ["svc-auth"]
    unmapped_cves = {r["cve_id"] for g in result.unmapped for r in g["records"]}
    assert "CVE-2025-1099" not in unmapped_cves
    assert "CVE-2025-1098" not in unmapped_cves


def test_unmapped_records_are_grouped_by_image_with_severity_breakdown() -> None:
    assets, rules, k8s_result, records = _sample()
    result = correlate_va_findings(PROJECT_ID, records, assets, k8s_result, rules)
    assert len(result.unmapped) == 1
    group = result.unmapped[0]
    assert group["unmapped_target"] == "registry.local/legacy-shadow-svc"
    assert group["target_kind"] == "IMAGE"
    assert group["total_findings"] == 2
    assert group["severity_breakdown"] == {"High": 1, "Medium": 1}
    assert group["sample_cves"] == ["CVE-2025-9999", "CVE-2025-9998"]
    assert len(group["records"]) == 2


def test_sidecar_and_shared_base_findings_dedupe_across_records() -> None:
    assets, rules, k8s_result, _ = _sample()
    records = [
        {"cve_id": "CVE-X", "severity": "High", "image_repo": "docker.io/istio/proxyv2:1.22.0", "vex_status": "AFFECTED", "title": "t"},
        {"cve_id": "CVE-X", "severity": "High", "image_repo": "docker.io/istio/proxyv2:1.22.1", "vex_status": "AFFECTED", "title": "t"},
    ]
    result = correlate_va_findings(PROJECT_ID, records, assets, k8s_result, rules)
    assert len(result.correlated) == 1
    assert result.correlated[0]["asset_keys"] == ["svc-auth", "svc-payment-gw"]
