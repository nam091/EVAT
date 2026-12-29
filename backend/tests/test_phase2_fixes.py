from __future__ import annotations

import io
import random
from types import SimpleNamespace

import pytest
import yaml

from app.adapters.va_auto import AutoVaIngestor
from app.adapters.va_csv import CsvVaIngestor
from app.engines.attack_simulator import simulate_attack
from app.engines.condition_eval import FALSE, TRUE, UNKNOWN, evaluate_condition_classified
from app.engines.k8s_analyzer import analyze_k8s
from app.engines.posture_suite import _adjacency, _reach, _reachability_bitsets, run_posture_suite
from app.engines.rule_engine import evaluate_design_rules
from app.services.architecture_diagram import build_architecture_diagram_xml, layout_diagram, route_diagram
from app.services.architecture_yaml_service import ArchitectureYamlTooLarge, parse_architecture_yaml


def _tenable_csv(header: str, rows: list[str], delimiter: str = ",") -> bytes:
    return ("\n".join([header, *rows]) + "\n").encode("utf-8")


def test_tenable_csv_headers_delimiters_skip_info_dedupe_and_cvss_metadata() -> None:
    raw = _tenable_csv(
        "\ufeffPlugin ID;CVE;Risk;Host;Name;Synopsis;CVSS v3.0 Vector;CVSS v3.0 Base Score;Exploit?",
        [
            "101;CVE-2026-1001;High;10.0.0.5;TLS issue;Weak TLS;CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H;9.8;true",
            "101;CVE-2026-1001;High;10.0.0.5;TLS issue duplicate;Weak TLS;CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H;9.8;true",
            "102;;Info;10.0.0.5;Informational;Noise;;;false",
            "103;CVE-2026-1002;Medium;10.0.0.6;Header missing;Missing header;CVSS:3.0/AV:N/AC:L/PR:L/UI:N/S:U/C:L/I:L/A:N;5.4;false",
        ],
        delimiter=";",
    )
    records = CsvVaIngestor().parse(raw)
    assert len(records) == 2
    first = records[0]
    assert first.cve_id == "CVE-2026-1001"
    assert first.severity == "High"
    assert first.host == "10.0.0.5"
    assert first.va_metadata["source"] == "tenable-csv"
    assert first.va_metadata["plugin_id"] == "101"
    assert first.va_metadata["attack_vector"] == "N"
    assert first.va_metadata["privileges_required"] == "N"
    assert first.va_metadata["cvss3_base_score"] == 9.8
    assert first.va_metadata["exploit_available"] is True
    assert records[1].cve_id == "CVE-2026-1002"
    assert records[1].severity == "Medium"


def test_tenable_csv_plugin_only_uses_finding_id_and_internal_csv_stays_compatible() -> None:
    tenable = _tenable_csv(
        "Plugin ID,CVE,Risk,Host,Name",
        ["555,,High,host-a,Plugin without CVE"],
    )
    records = CsvVaIngestor().parse(tenable)
    assert len(records) == 1
    assert records[0].cve_id == ""
    assert records[0].finding_id == "NESSUS-555"

    internal = _tenable_csv(
        "cve_id,finding_id,severity,host,title",
        ["CVE-2026-2000,,Critical,host-b,Internal CVE", ",F-1,Low,host-c,Internal finding"],
    )
    internal_records = CsvVaIngestor().parse(internal)
    assert [(r.cve_id, r.finding_id, r.severity) for r in internal_records] == [
        ("CVE-2026-2000", "", "Critical"),
        ("", "F-1", "Low"),
    ]


def test_auto_va_validation_rejects_empty_and_xml_wrong_root_but_keeps_missing_columns_compatible() -> None:
    auto = AutoVaIngestor()
    for raw in (b"", b"   \n\t", b"\xef\xbb\xbf  \n"):
        with pytest.raises(ValueError):
            auto.parse(raw)
    with pytest.raises(ValueError):
        auto.parse(b"<NotNessus><Report/></NotNessus>")
    with pytest.raises(ValueError):
        auto.parse(b"   <NotNessus/>")
    assert auto.parse(b"foo,bar\n1,2\n") == []
    assert auto.parse(b"cve_id,severity,host\nCVE-2026-3000,High,h1\n")[0].cve_id == "CVE-2026-3000"


def test_condition_classification_distinguishes_control_block_from_not_applicable() -> None:
    no_findings = {"exposure_flags": {"is_public_ingress": True}, "findings": [], "controls": {}, "actor_mode": None}
    finding_leaf = {"type": "finding_match", "jira_tag": "VA-CVE", "severities": ["Critical", "High"]}
    result, blocked = evaluate_condition_classified(finding_leaf, no_findings)
    assert result.value == FALSE and blocked is False

    control_leaf = {"type": "exposure_flag", "flag": "has_mfa", "value": True}
    result, blocked = evaluate_condition_classified(control_leaf, {"exposure_flags": {"has_mfa": False}})
    assert result.value == FALSE and blocked is True

    patched_ctx = {
        "findings": [{"finding_id": "f1", "jira_tag": "VA-CVE", "severity": "High", "status": "OPEN"}],
        "patched_finding_ids": ["f1"],
    }
    result, blocked = evaluate_condition_classified(finding_leaf, patched_ctx)
    assert result.value == FALSE and blocked is True

    and_leaf = {"op": "AND", "children": [{"type": "exposure_flag", "flag": "is_public_ingress", "value": True}, finding_leaf]}
    result, blocked = evaluate_condition_classified(and_leaf, no_findings)
    assert result.value == FALSE and blocked is False

    or_leaf = {"op": "OR", "children": [control_leaf, finding_leaf]}
    result, blocked = evaluate_condition_classified(or_leaf, {"exposure_flags": {"has_mfa": False}, "findings": []})
    assert result.value == FALSE and blocked is True

    unknown_leaf = {"type": "exposure_flag", "flag": "has_mfa", "value": True}
    result, blocked = evaluate_condition_classified(unknown_leaf, {"exposure_flags": {}})
    assert result.value == UNKNOWN and blocked is False


def test_attack_simulator_na_risk_does_not_block_path_or_count_as_exploit() -> None:
    assets = [
        {"asset_id": "a-ext", "asset_key": "ext", "zone": "EXTERNAL", "component_type": "external_user", "exposure_flags": {"is_public_ingress": False}, "selectors": {}},
        {"asset_id": "a-app", "asset_key": "app", "zone": "APP", "component_type": "service_api", "exposure_flags": {"is_public_ingress": True}, "selectors": {}},
        {"asset_id": "a-db", "asset_key": "db", "zone": "DATA", "component_type": "database", "exposure_flags": {}, "selectors": {}},
    ]
    flows = [
        {"flow_id": "f1", "flow_key": "ext->app:https", "source_asset_key": "ext", "target_asset_key": "app", "crosses_trust_boundary": True, "data_class": ["PII"], "auth_mode": "JWT", "op_type": "WRITE", "has_object_id_param": False, "idempotency_implemented": "VERIFIED_TRUE", "object_level_authz_verified": "VERIFIED_TRUE", "sensitive_logging_masked": "VERIFIED_TRUE", "rate_limit_and_lockout_verified": "VERIFIED_TRUE", "webhook_hmac_and_replay_verified": "VERIFIED_TRUE"},
        {"flow_id": "f2", "flow_key": "app->db:postgres-tls", "source_asset_key": "app", "target_asset_key": "db", "crosses_trust_boundary": True, "data_class": ["PII"], "auth_mode": "MTLS", "op_type": "WRITE", "has_object_id_param": False, "idempotency_implemented": "VERIFIED_TRUE", "object_level_authz_verified": "VERIFIED_TRUE", "sensitive_logging_masked": "VERIFIED_TRUE", "rate_limit_and_lockout_verified": "VERIFIED_TRUE", "webhook_hmac_and_replay_verified": "VERIFIED_TRUE"},
    ]
    risks = [
        {
            "risk_id": "r-na",
            "target_type": "NODE",
            "asset_id": "a-app",
            "flow_id": None,
            "rule_id": "FLOW-009",
            "title": "No CVE risk",
            "severity": "High",
            "review_status": "PENDING",
            "required_privilege": "ANONYMOUS",
            "granted_privilege": "OPERATOR",
            "condition_tree": {"op": "AND", "children": [{"type": "exposure_flag", "flag": "is_public_ingress", "value": True}, {"type": "finding_match", "jira_tag": "VA-CVE", "severities": ["Critical", "High"]}]},
            "compensating_control": None,
            "exploit_action_template": "x",
            "mitre_technique": None,
        }
    ]
    result = simulate_attack(assets, flows, risks, [], entry_asset_id="a-ext", target_asset_id="a-db")
    assert result["summary"]["target_reached"] is True
    assert result["summary"]["exploited_nodes"] == 2
    assert any(step["status"] == "NOT_APPLICABLE" for step in result["steps"])

    compliance = [{"finding_id": "f-comp", "jira_tag": "COMPLIANCE", "severity": "High", "status": "OPEN", "rule_id": "C-1", "target_key": "app", "affected_asset_keys": ["app"]}]
    blocked = simulate_attack(assets, flows, risks, compliance, entry_asset_id="a-app")
    assert blocked["summary"]["exploited_nodes"] == 1
    assert not any(step.get("asset_key") == "app" and step["status"] == "EXPLOITED" and step.get("phase") != "ENTRY" for step in blocked["steps"])
    assert any(step.get("asset_key") == "app" and step["status"] == "NOT_APPLICABLE" for step in blocked["steps"])
    blocked_isolated = simulate_attack(assets, [], risks, compliance, entry_asset_id="a-app")
    assert blocked_isolated["summary"]["exploited_nodes"] == 0


def test_k8s_analyzer_detects_pod_job_host_flags_capabilities_configmap_and_independent_rbac() -> None:
    assets = {"k8s-wl-pod-a": {"asset_key": "k8s-wl-pod-a", "owner_team": "Team-A"}}
    sanitized = [
        {
            "kind": "Pod",
            "metadata": {"name": "pod-a", "namespace": "ns-a"},
            "spec": {
                "hostNetwork": True,
                "hostPID": True,
                "hostIPC": True,
                "serviceAccountName": "sa-pod",
                "containers": [{"name": "app", "image": "repo/app:1", "securityContext": {"capabilities": {"add": ["SYS_ADMIN", "NET_ADMIN"]}}}],
            },
        },
        {
            "kind": "Job",
            "metadata": {"name": "job-a", "namespace": "ns-a"},
            "spec": {"template": {"spec": {"serviceAccountName": "sa-job", "containers": [{"name": "job", "image": "repo/job:1"}]}}},
        },
        {
            "kind": "ConfigMap",
            "metadata": {"name": "cm-a", "namespace": "ns-a"},
            "data": {"DB_PASSWORD": "plaintext-secret", "LOG_LEVEL": "info"},
        },
        {
            "kind": "RoleBinding",
            "metadata": {"name": "rb-anon", "namespace": "ns-a"},
            "subjects": [{"kind": "User", "name": "system:anonymous"}],
            "roleRef": {"kind": "Role", "name": "role-anon"},
        },
        {
            "kind": "ServiceAccount",
            "metadata": {"name": "sa-orphan", "namespace": "ns-a"},
        },
    ]
    roles = [
        {"kind": "Role", "metadata": {"name": "role-anon", "namespace": "ns-a"}, "rules": [{"verbs": ["get"], "resources": ["secrets"], "apiGroups": [""]}]},
        {"kind": "ClusterRole", "metadata": {"name": "role-orphan"}, "rules": [{"verbs": ["*"], "resources": ["*"], "apiGroups": ["*"]}]},
    ]
    result = analyze_k8s(sanitized, [], roles, assets)
    workloads = {wl["name"]: wl for wl in result["workloads"]}
    assert set(workloads) == {"pod-a", "job-a"}
    flags = workloads["pod-a"]["exposure_flags"]
    assert flags["has_host_network"] is True
    assert flags["has_host_pid"] is True
    assert flags["has_host_ipc"] is True
    assert flags["has_dangerous_capabilities"] is True
    assert workloads["job-a"]["exposure_flags"]["has_host_network"] is False
    assert result["configmap_findings"][0]["configmap"] == "cm-a"
    assert result["configmap_findings"][0]["sensitive_keys"] == ["DB_PASSWORD"]
    rbac_text = " ".join(f["reasons"] + " " + f["role_ref"] for f in result["rbac_findings"])
    assert "system:anonymous" in rbac_text
    assert "secrets" in rbac_text
    assert "Wildcard" in rbac_text
    assert any(f["service_account"] == "sa-orphan" for f in result["rbac_findings"])

    evaluation = evaluate_design_rules("p", assets, [], result)
    assert any(f["rule_id"] == "R8-CM" and f["target_key"] == "k8s-cm-cm-a" for f in evaluation.findings)


def test_posture_bitset_reachability_matches_bfs_and_5000_node_suite_is_fast_and_deterministic() -> None:
    for seed in range(10):
        rng = random.Random(seed)
        keys = [f"n{i}" for i in range(rng.randint(1, 30))]
        adjacency = {key: [] for key in keys}
        for _ in range(rng.randint(0, len(keys) * 3)):
            source = rng.choice(keys)
            target = rng.choice(keys)
            if target not in adjacency[source]:
                adjacency[source].append(target)
        reach_keys, index, component, bits = _reachability_bitsets(keys, adjacency)
        for key in keys:
            value = bits[component[index[key]]]
            got = {reach_keys[i] for i in range(len(reach_keys)) if (value >> i) & 1}
            expected, _ = _reach(adjacency, key)
            assert got == expected

    node_count = 5000
    assets = [
        {
            "asset_id": f"a-{i}",
            "asset_key": f"n-{i}",
            "zone": "EXTERNAL" if i == 0 else ("DATA" if i == node_count - 1 else ("DMZ" if i < 500 else "APP")),
            "component_type": "database" if i == node_count - 1 else "service_api",
            "exposure_flags": {"is_public_ingress": i < 5},
            "selectors": {},
        }
        for i in range(node_count)
    ]
    flows = []
    for j in range(15000):
        source = j % node_count
        target = (j * 7 + 3) % node_count
        if target == source:
            target = (target + 1) % node_count
        flows.append(
            {
                "flow_id": f"f-{j}",
                "flow_key": f"n-{source}->n-{target}:https",
                "source_asset_key": f"n-{source}",
                "target_asset_key": f"n-{target}",
                "crosses_trust_boundary": False,
                "data_class": [],
                "auth_mode": "JWT",
                "op_type": "WRITE",
                "has_object_id_param": False,
                "idempotency_implemented": "UNKNOWN",
                "object_level_authz_verified": "UNKNOWN",
                "sensitive_logging_masked": "UNKNOWN",
                "rate_limit_and_lockout_verified": "UNKNOWN",
                "webhook_hmac_and_replay_verified": "UNKNOWN",
            }
        )
    first = run_posture_suite(assets, flows, [], [])
    second = run_posture_suite(assets, flows, [], [])
    assert first == second
    assert first["blast_radius_total"] == 4998
    assert first["summary"]["total_checks"] == 7


def test_architecture_yaml_accepts_more_than_5000_nodes_and_keeps_safety_limits() -> None:
    assets = [
        {
            "asset_key": f"svc-{i}",
            "zone": "APP",
            "component_type": "service_api",
            "owner_team": "Team-A",
            "lifecycle": "ACTIVE",
            "exposure_flags": {"is_public_ingress": False, "has_network_policy_ingress": True},
            "selectors": {"tier": "backend"},
        }
        for i in range(350)
    ]
    flows = [
        {
            "source": f"svc-{i}",
            "target": f"svc-{(i + 1) % 350}",
            "protocol": "https",
            "port": 443,
            "auth_mode": "JWT",
            "data_classification": ["INTERNAL"],
            "verified": True,
            "op_type": "WRITE",
            "has_object_id_param": False,
        }
        for i in range(350)
    ]
    raw = yaml.safe_dump({"version": "1", "assets": assets, "flows": flows}, sort_keys=False).encode("utf-8")
    parsed = parse_architecture_yaml(raw)
    assert len(parsed.assets) == 350
    assert len(parsed.flows) == 350

    too_many = yaml.safe_dump({"version": "1", "assets": [{"asset_key": f"a{i}", "zone": "APP", "component_type": "service_api", "owner_team": "T", "lifecycle": "ACTIVE", "exposure_flags": {}, "selectors": {}} for i in range(5000)], "flows": []}).encode("utf-8")
    with pytest.raises(ValueError, match="node limit"):
        parse_architecture_yaml(too_many)
    with pytest.raises(ArchitectureYamlTooLarge):
        parse_architecture_yaml(b"a" * (2 * 1024 * 1024 + 1))
    aliases = ", ".join(["*a"] * 21)
    with pytest.raises(ValueError, match="alias limit"):
        parse_architecture_yaml(f"version: '1'\nassets: &a []\nflows: [{aliases}]\n".encode("utf-8"))


def test_architecture_diagram_wraps_long_names_and_groups_fanout_shared_trunk() -> None:
    def asset(key: str, zone: str, component_type: str) -> SimpleNamespace:
        return SimpleNamespace(
            asset_key=key,
            zone=zone,
            selectors={"component_type": component_type},
            exposure_flags={},
            lifecycle_status="ACTIVE",
            owner_team="Team-Test",
        )

    def flow(source: str, target: str) -> SimpleNamespace:
        return SimpleNamespace(
            flow_key=f"{source}->{target}:https",
            source_asset_key=source,
            target_asset_key=target,
            crosses_trust_boundary=True,
            auth_mode="JWT",
            data_class=["PII"],
            op_type="WRITE",
            has_object_id_param=False,
        )

    assets = [
        asset("waf-edge", "DMZ", "waf_proxy"),
        *[asset(f"svc-{index}", "APP", "service_api") for index in range(8)],
        asset("recommendation-service", "APP", "service_api"),
    ]
    flows = [flow("waf-edge", f"svc-{index}") for index in range(8)]
    flows.append(flow("waf-edge", "recommendation-service"))

    layout = layout_diagram(assets, flows)
    assert layout.positions["recommendation-service"].width > 148
    edges = route_diagram(layout)
    fanout = [edge for edge in edges if edge.trunk_x is not None]
    assert len(fanout) == 9
    assert len({edge.trunk_x for edge in fanout}) == 1
    assert len({edge.exit_y for edge in fanout}) == 1
    assert all(edge.points for edge in fanout)

    xml = build_architecture_diagram_xml(assets, flows)
    assert "recommendation-&lt;br&gt;service" in xml
    assert 'asset_key="recommendation-service"' in xml
