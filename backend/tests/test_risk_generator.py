from __future__ import annotations

import copy
from uuid import uuid4

from app.engines.risk_generator import generate_risks
from app.knowledge.catalog import asset_actor_label, asset_component_type, asset_identity_controls, asset_privilege_tier
from tests.conftest import auth
from tests.helpers import TENANT_A, seed_asset, seed_finding, seed_flow, seed_project

API = "/api/v1"


def _assets():
    return [
        {
            "asset_id": "a-customer",
            "asset_key": "people-customer",
            "zone": "EXTERNAL",
            "selectors": {"component_type": "people_actor", "privilege_tier": "STANDARD_USER", "actor_label": "Khách hàng Mobile"},
            "exposure_flags": {"has_mfa": False},
        },
        {
            "asset_id": "a-operator",
            "asset_key": "people-operator",
            "zone": "APP",
            "selectors": {"component_type": "people_actor", "privilege_tier": "OPERATOR", "actor_label": "Kỹ thuật vận hành"},
            "exposure_flags": {"has_mfa": True, "has_pam_jit": False, "endpoint_edr": False},
        },
        {
            "asset_id": "a-admin",
            "asset_key": "people-admin",
            "zone": "APP",
            "selectors": {"component_type": "people_actor", "privilege_tier": "PRIVILEGED_ADMIN", "actor_label": "Quản trị hệ thống"},
            "exposure_flags": {"has_mfa": False, "has_pam_jit": False, "endpoint_edr": False},
        },
        {
            "asset_id": "a-anon",
            "asset_key": "people-anon",
            "zone": "EXTERNAL",
            "selectors": {"component_type": "people_actor", "privilege_tier": "ANONYMOUS", "actor_label": "Khách vãng lai"},
            "exposure_flags": {},
        },
        {
            "asset_id": "a-ing",
            "asset_key": "ing-public",
            "zone": "DMZ",
            "selectors": {"component_type": "ingress_gateway"},
            "exposure_flags": {"is_public_ingress": True, "has_network_policy_ingress": False, "has_network_policy_egress": False},
        },
        {
            "asset_id": "a-svc",
            "asset_key": "svc-payment-gw",
            "zone": "APP",
            "selectors": {"component_type": "service_api"},
            "exposure_flags": {"is_public_ingress": True, "has_network_policy_ingress": False},
        },
        {
            "asset_id": "a-db",
            "asset_key": "db-core",
            "zone": "DATA",
            "selectors": {"component_type": "database"},
            "exposure_flags": {"has_network_policy_ingress": False},
        },
    ]


def _flows():
    return [
        {
            "flow_id": "f-customer-ing",
            "flow_key": "people-customer->ing-public:https",
            "source_asset_key": "people-customer",
            "target_asset_key": "ing-public",
            "crosses_trust_boundary": True,
            "data_class": ["PII"],
            "auth_mode": "NONE",
            "op_type": "WRITE",
            "has_object_id_param": False,
            "idempotency_implemented": "UNKNOWN",
            "object_level_authz_verified": "UNKNOWN",
            "sensitive_logging_masked": "UNKNOWN",
            "rate_limit_and_lockout_verified": "UNKNOWN",
            "webhook_hmac_and_replay_verified": "UNKNOWN",
        },
        {
            "flow_id": "f-ing-svc",
            "flow_key": "ing-public->svc-payment-gw:https",
            "source_asset_key": "ing-public",
            "target_asset_key": "svc-payment-gw",
            "crosses_trust_boundary": True,
            "data_class": ["PII"],
            "auth_mode": "JWT",
            "op_type": "MONEY_MUTATION",
            "has_object_id_param": True,
            "idempotency_implemented": "VERIFIED_FALSE",
            "object_level_authz_verified": "VERIFIED_FALSE",
            "sensitive_logging_masked": "VERIFIED_FALSE",
            "rate_limit_and_lockout_verified": "UNKNOWN",
            "webhook_hmac_and_replay_verified": "UNKNOWN",
        },
        {
            "flow_id": "f-svc-db",
            "flow_key": "svc-payment-gw->db-core:postgres-tls",
            "source_asset_key": "svc-payment-gw",
            "target_asset_key": "db-core",
            "crosses_trust_boundary": True,
            "data_class": ["FINANCIAL_TX"],
            "auth_mode": "MTLS",
            "op_type": "WRITE",
            "has_object_id_param": False,
            "idempotency_implemented": "UNKNOWN",
            "object_level_authz_verified": "UNKNOWN",
            "sensitive_logging_masked": "UNKNOWN",
            "rate_limit_and_lockout_verified": "UNKNOWN",
            "webhook_hmac_and_replay_verified": "UNKNOWN",
        },
    ]


def _findings():
    return [
        {
            "finding_id": "fd-db",
            "jira_tag": "VA-CVE",
            "severity": "Critical",
            "status": "OPEN",
            "rule_id": "CVE-2026-0001",
            "target_key": "db-core",
            "affected_asset_keys": ["db-core"],
        }
    ]


def test_catalog_people_privilege_tier_and_identity_controls() -> None:
    assets = _assets()
    assert asset_component_type(assets[0]) == "people_actor"
    assert asset_privilege_tier(assets[0]) == "STANDARD_USER"
    assert asset_privilege_tier(assets[1]) == "OPERATOR"
    assert asset_privilege_tier(assets[2]) == "PRIVILEGED_ADMIN"
    assert asset_privilege_tier(assets[3]) == "ANONYMOUS"
    assert asset_actor_label(assets[0]) == "Khách hàng Mobile"
    assert asset_identity_controls(assets[2]) == {"has_mfa": False, "has_pam_jit": False, "endpoint_edr": False}


def test_generate_risks_covers_people_tiers_dmz_app_data_and_flows() -> None:
    result = generate_risks(_assets(), _flows(), _findings())
    created = result["create"]
    by_rule = {risk["rule_id"]: risk for risk in created}
    for rule_id in ("PEOPLE-001", "PEOPLE-002", "PEOPLE-003", "PEOPLE-005", "NET-001", "NET-002", "APP-001", "APP-009", "DATA-001", "DATA-010", "FLOW-001", "FLOW-003", "FLOW-009"):
        assert rule_id in by_rule, f"missing generated rule {rule_id}"
    assert by_rule["PEOPLE-001"]["asset_id"] == "a-admin"
    assert by_rule["PEOPLE-002"]["asset_id"] == "a-operator"
    assert by_rule["PEOPLE-003"]["asset_id"] == "a-customer"
    assert by_rule["PEOPLE-005"]["asset_id"] == "a-anon"
    assert by_rule["PEOPLE-001"]["confidence"] == "INFERRED"
    assert by_rule["PEOPLE-005"]["confidence"] == "INFERRED"
    assert by_rule["DATA-010"]["confidence"] == "VERIFIED"
    assert by_rule["FLOW-001"]["target_type"] == "FLOW"
    assert by_rule["FLOW-001"]["flow_id"] == "f-customer-ing"
    assert by_rule["FLOW-009"]["confidence"] == "VERIFIED"
    assert by_rule["NET-001"]["condition_tree"]["op"] == "AND"
    assert by_rule["PEOPLE-001"]["required_privilege"] == "STANDARD_USER"
    assert by_rule["PEOPLE-001"]["granted_privilege"] == "PRIVILEGED_ADMIN"
    assert all(risk["review_status"] == "PENDING" for risk in created)
    assert all(risk["source_origin"] == "AUTO_RULE" for risk in created)


def test_confidence_requires_verified_ingest_or_real_va_finding() -> None:
    assets = _assets()
    for asset in assets:
        if asset["asset_key"] == "people-admin":
            asset["selectors"]["_flag_sources"] = {
                "has_mfa": "VERIFIED_INGEST",
                "has_pam_jit": "VERIFIED_INGEST",
                "endpoint_edr": "VERIFIED_INGEST",
            }
        if asset["asset_key"] == "people-customer":
            asset["selectors"]["_flag_sources"] = {"has_mfa": "MANUAL"}
    result = generate_risks(assets, _flows(), _findings())
    by_rule = {risk["rule_id"]: risk for risk in result["create"]}
    assert by_rule["PEOPLE-001"]["confidence"] == "VERIFIED"
    assert by_rule["PEOPLE-003"]["confidence"] == "INFERRED"
    assert by_rule["DATA-010"]["confidence"] == "VERIFIED"
    assert by_rule["FLOW-009"]["confidence"] == "VERIFIED"


def test_generate_risks_is_idempotent_and_preserves_reviewed_or_custom_tree() -> None:
    first = generate_risks(_assets(), _flows(), _findings())
    existing = []
    for index, risk in enumerate(first["create"]):
        item = copy.deepcopy(risk)
        item["risk_id"] = f"risk-{index}"
        existing.append(item)
    second = generate_risks(_assets(), _flows(), _findings(), existing_risks=existing)
    assert second["create"] == []
    assert len(second["update"]) == len(existing)
    assert second["preserved"] == 0

    confirmed = copy.deepcopy(existing[0])
    confirmed["review_status"] = "CONFIRMED"
    custom = copy.deepcopy(existing[1])
    custom["condition_tree"] = {"op": "OR", "children": [{"type": "exposure_flag", "flag": "has_mfa", "value": False}]}
    third = generate_risks(_assets(), _flows(), _findings(), existing_risks=[confirmed, custom, *existing[2:]])
    assert third["preserved"] == 2
    assert len(third["update"]) == len(existing) - 2
    assert all(item["risk_id"] not in (confirmed["risk_id"], custom["risk_id"]) for item in third["update"])


def test_auto_generate_api_is_idempotent_and_review_workflow(client, admin_engine, make_token) -> None:
    pid = seed_project(admin_engine, TENANT_A, "M4 Risk API")
    seed_asset(
        admin_engine,
        TENANT_A,
        pid,
        "people-admin",
        zone="APP",
        selectors={
            "component_type": "people_actor",
            "privilege_tier": "PRIVILEGED_ADMIN",
            "actor_label": "Quản trị hệ thống",
            "_flag_sources": {"has_mfa": "VERIFIED_INGEST", "has_pam_jit": "VERIFIED_INGEST", "endpoint_edr": "VERIFIED_INGEST"},
        },
        exposure_flags={"has_mfa": False, "has_pam_jit": False, "endpoint_edr": False},
    )
    seed_asset(admin_engine, TENANT_A, pid, "ing-public", zone="DMZ", selectors={"component_type": "ingress_gateway"}, exposure_flags={"is_public_ingress": True})
    seed_asset(admin_engine, TENANT_A, pid, "db-core", zone="DATA", selectors={"component_type": "database"})
    seed_flow(admin_engine, TENANT_A, pid, "ing-public->db-core:https", source="ing-public", target="db-core", auth_mode="NONE", crosses_trust_boundary=True)
    seed_finding(admin_engine, TENANT_A, pid, title="DB CVE", jira_tag="VA-CVE", severity="Critical", rule_id="CVE-2026-0001", target_key="db-core")
    token = make_token("VA_LEAD", TENANT_A, [str(pid)])
    headers = auth(token)

    first = client.post(f"{API}/projects/{pid}/risks/auto-generate", headers=headers)
    assert first.status_code == 200, first.text
    body = first.json()
    assert body["created"] > 0
    assert body["total"] == len(body["risks"])
    people_risk = next(risk for risk in body["risks"] if risk["rule_id"] == "PEOPLE-001")
    assert people_risk["asset_key"] == "people-admin"
    assert people_risk["confidence"] == "VERIFIED"

    confirmed = client.patch(
        f"{API}/projects/{pid}/risks/{people_risk['risk_id']}",
        json={"review_status": "CONFIRMED", "compensating_control": "PAM gateway"},
        headers=headers,
    )
    assert confirmed.status_code == 200, confirmed.text
    assert confirmed.json()["review_status"] == "CONFIRMED"

    second = client.post(f"{API}/projects/{pid}/risks/auto-generate", headers=headers)
    assert second.status_code == 200, second.text
    assert second.json()["preserved"] >= 1
    preserved = next(risk for risk in second.json()["risks"] if risk["risk_id"] == people_risk["risk_id"])
    assert preserved["review_status"] == "CONFIRMED"
    assert preserved["compensating_control"] == "PAM gateway"

    custom_tree = {"op": "OR", "children": [{"type": "exposure_flag", "flag": "has_mfa", "value": False}]}
    patched = client.patch(
        f"{API}/projects/{pid}/risks/{people_risk['risk_id']}",
        json={"review_status": "PENDING", "condition_tree": custom_tree},
        headers=headers,
    )
    assert patched.status_code == 200, patched.text
    third = client.post(f"{API}/projects/{pid}/risks/auto-generate", headers=headers)
    assert third.status_code == 200
    preserved_custom = next(risk for risk in third.json()["risks"] if risk["risk_id"] == people_risk["risk_id"])
    assert preserved_custom["condition_tree"] == custom_tree

    invalid = client.patch(
        f"{API}/projects/{pid}/risks/{people_risk['risk_id']}",
        json={"condition_tree": {"op": "AND", "children": [{"op": "OR", "children": [{"op": "AND", "children": [{"type": "exposure_flag", "flag": "has_mfa", "value": False}]}]}]}},
        headers=headers,
    )
    assert invalid.status_code == 422

    listed = client.get(f"{API}/projects/{pid}/risks", headers=headers)
    assert listed.status_code == 200
    assert len(listed.json()) == body["total"]

    deleted = client.delete(f"{API}/projects/{pid}/risks/{people_risk['risk_id']}", headers=headers)
    assert deleted.status_code == 204
    assert all(risk["risk_id"] != people_risk["risk_id"] for risk in client.get(f"{API}/projects/{pid}/risks", headers=headers).json())
