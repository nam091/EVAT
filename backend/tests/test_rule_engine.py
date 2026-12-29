from __future__ import annotations

import json
import re
from pathlib import Path

import yaml

from app.engines.k8s_analyzer import analyze_k8s
from app.engines.rule_engine import evaluate_design_rules, load_rule_packs

FIXTURES = Path(__file__).parent / "fixtures"
SAMPLE_DIR = FIXTURES / "sample_data"
HEX64 = re.compile(r"^[0-9a-f]{64}$")


def _sample_inputs():
    assets = {a["asset_key"]: a for a in yaml.safe_load((FIXTURES / "assets.yaml").read_text())["assets"]}
    flows = yaml.safe_load((FIXTURES / "flows.yaml").read_text())["flows"]
    rules = yaml.safe_load((FIXTURES / "ownership_rules.yaml").read_text())
    sanitized = json.loads((SAMPLE_DIR / "k8s_pay-prod_sanitized.json").read_text())["items"]
    crb = json.loads((SAMPLE_DIR / "k8s_pay-prod_clusterrolebindings.json").read_text())["items"]
    roles = json.loads((SAMPLE_DIR / "k8s_pay-prod_rbac_roles.json").read_text())["items"]
    k8s_result = analyze_k8s(sanitized, crb, roles, assets, rules)
    return assets, flows, k8s_result


def test_sample_rule_evaluation_findings_questions_and_passed_controls() -> None:
    assets, flows, k8s_result = _sample_inputs()
    evaluation = evaluate_design_rules("proj-1", assets, flows, k8s_result)

    findings = evaluation.findings
    for f in findings:
        assert HEX64.match(f["fingerprint"]), f
        assert f["jira_tag"] == "TM-Design"
        assert f["status"] == "OPEN"
        assert f["affected_asset_keys"] == sorted(set(f["affected_asset_keys"]))

    by_rule = {}
    for f in findings:
        by_rule.setdefault(f["rule_id"], []).append(f)

    # R1: MONEY_MUTATION with idempotency VERIFIED_FALSE on the webhook flow
    assert len(by_rule["R1"]) == 1
    assert by_rule["R1"][0]["target_key"] == "ext-user->svc-payment-gw:https-webhook"
    assert by_rule["R1"][0]["severity"] == "High"
    assert by_rule["R1"][0]["owner_team"] == "Team-Payment"
    assert by_rule["R1"][0]["affected_asset_keys"] == ["svc-payment-gw"]

    # R5c: WEBHOOK_SIGNATURE with hmac VERIFIED_FALSE
    assert len(by_rule["R5c"]) == 1
    assert by_rule["R5c"][0]["target_key"] == "ext-user->svc-payment-gw:https-webhook"

    # R5b: PUBLIC_AUTH_ENDPOINT must NOT produce a finding (only a question when UNKNOWN)
    assert "R5b" not in by_rule
    assert any(q["rule_id"] == "R5b" and q["flow_key"] == "ext-user->svc-auth:https-login" for q in evaluation.questions)

    # R6: payment-gw (High, public), worker-recon + worker-notify (Medium)
    assert len(by_rule["R6"]) == 3
    r6_by_target = {f["target_key"]: f for f in by_rule["R6"]}
    assert r6_by_target["svc-payment-gw"]["severity"] == "High"
    assert r6_by_target["svc-payment-gw"]["owner_type"] == "INFRA_SIDECAR"
    assert r6_by_target["svc-payment-gw"]["owner_team"] == "Platform-Infra"
    assert r6_by_target["svc-worker-recon"]["severity"] == "Medium"
    assert r6_by_target["svc-worker-notify"]["severity"] == "Medium"

    # R6-SNIPPET: exactly ONE deduplicated finding per Ingress object
    assert len(by_rule["R6-SNIPPET"]) == 1
    snippet = by_rule["R6-SNIPPET"][0]
    assert snippet["target_key"] == "ing-public"
    assert snippet["affected_asset_keys"] == ["ing-public", "svc-auth", "svc-payment-gw"]

    # R7: 2 RBAC findings
    assert len(by_rule["R7"]) == 2
    assert {f["severity"] for f in by_rule["R7"]} == {"Critical", "High"}

    # R8: plaintext env/args on payment-gw
    assert len(by_rule["R8"]) == 1
    assert by_rule["R8"][0]["target_key"] == "svc-payment-gw"
    assert by_rule["R8"][0]["owner_type"] == "APP"

    # CIS pack: root/privileged container on payment-gw
    assert len(by_rule["CIS-K8S-5.2.1"]) == 1
    assert by_rule["CIS-K8S-5.2.1"][0]["target_key"] == "svc-payment-gw"

    # Questions: R2 (object authz UNKNOWN), R4 (sensitive logging UNKNOWN), R5b, TCVN-A.12.4.1
    q_rules = sorted(q["rule_id"] for q in evaluation.questions)
    assert q_rules == ["R2", "R4", "R5b", "TCVN-A.12.4.1"]
    for q in evaluation.questions:
        assert q["current_state"] == "UNKNOWN"
        assert q["question_for_dev"]

    # Passed controls: R4 (login), R1 + R4 + TCVN-A.12.4.1 (postgres-tls)
    passed = sorted((p["rule_id"], p["target_key"]) for p in evaluation.passed_controls)
    assert passed == [
        ("R1", "svc-payment-gw->db-core:postgres-tls"),
        ("R4", "ext-user->svc-auth:https-login"),
        ("R4", "svc-payment-gw->db-core:postgres-tls"),
        ("TCVN-A.12.4.1", "svc-payment-gw->db-core:postgres-tls"),
    ]


def test_three_state_verification_unknown_question_false_finding_true_passed() -> None:
    assets = {
        "ext-user": {"asset_key": "ext-user", "owner_team": "External", "zone": "INTERNET", "selectors": {}},
        "svc-api": {"asset_key": "svc-api", "owner_team": "Team-API", "zone": "APP", "selectors": {}},
    }
    base_flow = {
        "flow_key": "ext-user->svc-api:https",
        "source_asset_key": "ext-user",
        "target_asset_key": "svc-api",
        "crosses_trust_boundary": True,
        "data_class": ["PII"],
        "auth_mode": "JWT",
        "op_type": "MONEY_MUTATION",
        "has_object_id_param": True,
        "idempotency_implemented": "UNKNOWN",
        "object_level_authz_verified": "UNKNOWN",
        "sensitive_logging_masked": "UNKNOWN",
        "rate_limit_and_lockout_verified": "UNKNOWN",
        "webhook_hmac_and_replay_verified": "UNKNOWN",
    }
    empty_k8s = {"workloads": [], "ingresses": [], "rbac_findings": [], "shared_base_repos": set()}

    unknown = evaluate_design_rules("p", assets, [base_flow], empty_k8s)
    assert unknown.findings == []
    assert {q["rule_id"] for q in unknown.questions} == {"R1", "R2", "R4", "TCVN-A.12.4.1"}

    false_flow = dict(base_flow, idempotency_implemented="VERIFIED_FALSE", object_level_authz_verified="VERIFIED_FALSE", sensitive_logging_masked="VERIFIED_FALSE")
    false_eval = evaluate_design_rules("p", assets, [false_flow], empty_k8s)
    assert {f["rule_id"] for f in false_eval.findings} == {"R1", "R2", "R4", "TCVN-A.12.4.1"}
    assert false_eval.questions == []

    true_flow = dict(base_flow, idempotency_implemented="VERIFIED_TRUE", object_level_authz_verified="VERIFIED_TRUE", sensitive_logging_masked="VERIFIED_TRUE")
    true_eval = evaluate_design_rules("p", assets, [true_flow], empty_k8s)
    assert true_eval.findings == []
    assert {p["rule_id"] for p in true_eval.passed_controls} == {"R1", "R2", "R4", "TCVN-A.12.4.1"}


def test_r3_privilege_change_without_strong_auth_and_r5a_public_none() -> None:
    assets = {
        "ext-user": {"asset_key": "ext-user", "owner_team": "External", "zone": "INTERNET", "selectors": {}},
        "svc-admin": {"asset_key": "svc-admin", "owner_team": "Team-Admin", "zone": "APP", "selectors": {}},
    }
    flows = [
        {
            "flow_key": "ext-user->svc-admin:admin",
            "source_asset_key": "ext-user",
            "target_asset_key": "svc-admin",
            "crosses_trust_boundary": True,
            "data_class": ["PII"],
            "auth_mode": "API_KEY",
            "op_type": "PRIVILEGE_CHANGE",
            "has_object_id_param": False,
            "idempotency_implemented": "UNKNOWN",
            "object_level_authz_verified": "UNKNOWN",
            "sensitive_logging_masked": "VERIFIED_TRUE",
            "rate_limit_and_lockout_verified": "UNKNOWN",
            "webhook_hmac_and_replay_verified": "UNKNOWN",
        }
    ]
    empty_k8s = {"workloads": [], "ingresses": [], "rbac_findings": [], "shared_base_repos": set()}
    evaluation = evaluate_design_rules("p", assets, flows, empty_k8s)
    rules = {f["rule_id"] for f in evaluation.findings}
    assert "R3" in rules
    assert "TCVN-A.9.2.1" in rules
    assert "TCVN-A.10.1.1" in rules
    assert "R5a" not in rules

    none_flow = dict(flows[0], auth_mode="NONE", op_type="WRITE")
    evaluation2 = evaluate_design_rules("p", assets, [none_flow], empty_k8s)
    assert "R5a" in {f["rule_id"] for f in evaluation2.findings}


def test_rule_packs_are_configurable_and_loaded_from_yaml() -> None:
    packs = load_rule_packs()
    assert {p["pack_id"] for p in packs} == {"TCVN11930-2017", "CIS-K8S"}
    custom = [
        {
            "pack_id": "CUSTOM",
            "rules": [
                {
                    "id": "CUSTOM-1",
                    "title": "Custom rule",
                    "severity": "Low",
                    "scope": "flow",
                    "owner_type": "APP",
                    "when": {"all": [{"field": "auth_mode", "op": "eq", "value": "NONE"}]},
                    "recommendation": "Do not use NONE",
                }
            ],
        }
    ]
    assets = {
        "ext-user": {"asset_key": "ext-user", "owner_team": "External", "zone": "INTERNET", "selectors": {}},
        "svc-api": {"asset_key": "svc-api", "owner_team": "Team-API", "zone": "APP", "selectors": {}},
    }
    flows = [
        {
            "flow_key": "ext-user->svc-api:https",
            "source_asset_key": "ext-user",
            "target_asset_key": "svc-api",
            "crosses_trust_boundary": False,
            "data_class": ["PUBLIC"],
            "auth_mode": "NONE",
            "op_type": "READ_ONLY",
            "has_object_id_param": False,
            "idempotency_implemented": "UNKNOWN",
            "object_level_authz_verified": "UNKNOWN",
            "sensitive_logging_masked": "UNKNOWN",
            "rate_limit_and_lockout_verified": "UNKNOWN",
            "webhook_hmac_and_replay_verified": "UNKNOWN",
        }
    ]
    empty_k8s = {"workloads": [], "ingresses": [], "rbac_findings": [], "shared_base_repos": set()}
    evaluation = evaluate_design_rules("p", assets, flows, empty_k8s, rule_packs=custom)
    assert [f["rule_id"] for f in evaluation.findings] == ["CUSTOM-1"]
    assert evaluation.findings[0]["severity"] == "Low"
