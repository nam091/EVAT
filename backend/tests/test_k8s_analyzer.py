from __future__ import annotations

import json
from pathlib import Path

import yaml

from app.engines.k8s_analyzer import (
    analyze_k8s,
    evaluate_network_policies,
    labels_match,
    pod_selector_matches,
)

FIXTURES = Path(__file__).parent / "fixtures"
SAMPLE_DIR = FIXTURES / "sample_data"


def _load_sample():
    assets = {a["asset_key"]: a for a in yaml.safe_load((FIXTURES / "assets.yaml").read_text())["assets"]}
    rules = yaml.safe_load((FIXTURES / "ownership_rules.yaml").read_text())
    sanitized = json.loads((SAMPLE_DIR / "k8s_pay-prod_sanitized.json").read_text())["items"]
    crb = json.loads((SAMPLE_DIR / "k8s_pay-prod_clusterrolebindings.json").read_text())["items"]
    roles = json.loads((SAMPLE_DIR / "k8s_pay-prod_rbac_roles.json").read_text())["items"]
    return assets, rules, sanitized, crb, roles


def test_sample_k8s_analysis_matches_expected_topology() -> None:
    assets, rules, sanitized, crb, roles = _load_sample()
    result = analyze_k8s(sanitized, crb, roles, assets, rules)

    by_name = {wl["name"]: wl for wl in result["workloads"]}
    assert set(by_name) == {"auth-service", "payment-gw", "worker-recon", "worker-notify"}
    assert by_name["auth-service"]["asset_key"] == "svc-auth"
    assert by_name["payment-gw"]["asset_key"] == "svc-payment-gw"
    assert by_name["worker-recon"]["asset_key"] == "svc-worker-recon"
    assert by_name["worker-notify"]["asset_key"] == "svc-worker-notify"

    assert result["shared_base_repos"] == {"registry.local/worker-base"}
    assert len(result["ingresses"]) == 1
    ing = result["ingresses"][0]
    assert ing["ingress_name"] == "pay-public-ing"
    assert ing["asset_key"] == "ing-public"
    assert ing["is_public_ingress"] is True
    assert ing["has_custom_nginx_snippet"] is True
    assert set(ing["backend_services"]) == {"auth-svc", "payment-gw-svc"}


def test_exposure_flags_and_network_policy_evaluation() -> None:
    assets, rules, sanitized, crb, roles = _load_sample()
    result = analyze_k8s(sanitized, crb, roles, assets, rules)
    by_name = {wl["name"]: wl for wl in result["workloads"]}

    auth_flags = by_name["auth-service"]["exposure_flags"]
    assert auth_flags["is_public_ingress"] is True
    assert auth_flags["has_custom_nginx_snippet"] is True
    assert auth_flags["runs_as_root_or_privileged"] is False
    assert auth_flags["has_network_policy_ingress"] is True
    assert auth_flags["has_network_policy_egress"] is True
    assert auth_flags["has_overly_permissive_netpol"] is False

    pay_flags = by_name["payment-gw"]["exposure_flags"]
    assert pay_flags["is_public_ingress"] is True
    assert pay_flags["runs_as_root_or_privileged"] is True
    assert pay_flags["has_sensitive_plaintext_env"] is True
    assert pay_flags["has_sensitive_cli_arg"] is True
    assert pay_flags["has_network_policy_ingress"] is False
    assert pay_flags["has_network_policy_egress"] is False
    assert pay_flags["has_overly_permissive_netpol"] is False

    worker_flags = by_name["worker-recon"]["exposure_flags"]
    assert worker_flags["is_public_ingress"] is False
    assert worker_flags["has_network_policy_ingress"] is False


def test_overly_permissive_netpol_empty_rules_are_flagged() -> None:
    pod_labels = {"app": "pay"}
    netpols = [
        {
            "kind": "NetworkPolicy",
            "spec": {
                "podSelector": {"matchLabels": {"app": "pay"}},
                "policyTypes": ["Ingress", "Egress"],
                "ingress": [{}],
                "egress": [{}],
            },
        }
    ]
    result = evaluate_network_policies(netpols, pod_labels)
    assert result["has_network_policy_ingress"] is True
    assert result["has_network_policy_egress"] is True
    assert result["has_overly_permissive_netpol"] is True
    assert result["overly_permissive_ingress"] is True
    assert result["overly_permissive_egress"] is True


def test_netpol_with_specific_peers_is_not_overly_permissive() -> None:
    pod_labels = {"app": "pay"}
    netpols = [
        {
            "kind": "NetworkPolicy",
            "spec": {
                "podSelector": {"matchLabels": {"app": "pay"}},
                "policyTypes": ["Ingress"],
                "ingress": [{"from": [{"podSelector": {"matchLabels": {"app": "gw"}}}], "ports": [{"port": 8080}]}],
            },
        }
    ]
    result = evaluate_network_policies(netpols, pod_labels)
    assert result["has_network_policy_ingress"] is True
    assert result["has_overly_permissive_netpol"] is False


def test_pod_selector_match_expressions() -> None:
    labels = {"custom-tier": "identity-api", "env": "prod"}
    assert pod_selector_matches({"matchExpressions": [{"key": "custom-tier", "operator": "In", "values": ["identity-api"]}]}, labels)
    assert not pod_selector_matches({"matchExpressions": [{"key": "custom-tier", "operator": "In", "values": ["other"]}]}, labels)
    assert pod_selector_matches({"matchExpressions": [{"key": "env", "operator": "NotIn", "values": ["dev"]}]}, labels)
    assert pod_selector_matches({"matchExpressions": [{"key": "env", "operator": "Exists"}]}, labels)
    assert pod_selector_matches({"matchExpressions": [{"key": "missing", "operator": "DoesNotExist"}]}, labels)
    assert not pod_selector_matches({"matchExpressions": [{"key": "env", "operator": "UnknownOp", "values": ["prod"]}]}, labels)
    assert pod_selector_matches({}, labels)
    assert labels_match({"a": "1"}, {"a": "1", "b": "2"})
    assert not labels_match({"a": "1"}, {"a": "2"})


def test_rbac_findings_detect_wildcard_clusterrole_and_secret_reader() -> None:
    assets, rules, sanitized, crb, roles = _load_sample()
    result = analyze_k8s(sanitized, crb, roles, assets, rules)
    findings = result["rbac_findings"]
    assert len(findings) == 2
    by_sa = {f["service_account"]: f for f in findings}
    assert by_sa["payment-sa"]["severity"] == "Critical"
    assert "Wildcard" in by_sa["payment-sa"]["reasons"]
    assert by_sa["payment-sa"]["asset_key"] == "svc-payment-gw"
    assert by_sa["auth-sa"]["severity"] == "High"
    assert "secrets" in by_sa["auth-sa"]["reasons"]
    assert by_sa["auth-sa"]["asset_key"] == "svc-auth"
