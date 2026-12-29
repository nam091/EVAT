from __future__ import annotations

import copy

from app.engines.attack_simulator import simulate_attack
from app.engines.condition_eval import FALSE, TRUE, UNKNOWN, evaluate_condition
from app.engines.risk_generator import generate_risks
from tests.conftest import auth
from tests.helpers import TENANT_A, seed_asset, seed_finding, seed_flow, seed_project

API = "/api/v1"


def _assets():
    return [
        {"asset_id": "a-customer", "asset_key": "people-customer", "zone": "EXTERNAL", "selectors": {"component_type": "people_actor", "privilege_tier": "STANDARD_USER"}, "exposure_flags": {"has_mfa": False}},
        {"asset_id": "a-admin", "asset_key": "people-admin", "zone": "APP", "selectors": {"component_type": "people_actor", "privilege_tier": "PRIVILEGED_ADMIN"}, "exposure_flags": {"has_mfa": False, "has_pam_jit": False, "endpoint_edr": False}},
        {"asset_id": "a-ing", "asset_key": "ing-public", "zone": "DMZ", "selectors": {"component_type": "ingress_gateway"}, "exposure_flags": {"is_public_ingress": True, "has_network_policy_ingress": False, "has_network_policy_egress": False}},
        {"asset_id": "a-svc", "asset_key": "svc-payment-gw", "zone": "APP", "selectors": {"component_type": "service_api"}, "exposure_flags": {"is_public_ingress": True, "has_network_policy_ingress": False}},
        {"asset_id": "a-db", "asset_key": "db-core", "zone": "DATA", "selectors": {"component_type": "database"}, "exposure_flags": {"has_network_policy_ingress": False}},
    ]


def _flows():
    return [
        {"flow_id": "f-1", "flow_key": "people-customer->ing-public:https", "source_asset_key": "people-customer", "target_asset_key": "ing-public", "crosses_trust_boundary": True, "data_class": ["PII"], "auth_mode": "NONE", "op_type": "WRITE", "has_object_id_param": False, "idempotency_implemented": "UNKNOWN", "object_level_authz_verified": "UNKNOWN", "sensitive_logging_masked": "UNKNOWN", "rate_limit_and_lockout_verified": "UNKNOWN", "webhook_hmac_and_replay_verified": "UNKNOWN"},
        {"flow_id": "f-2", "flow_key": "ing-public->svc-payment-gw:https", "source_asset_key": "ing-public", "target_asset_key": "svc-payment-gw", "crosses_trust_boundary": True, "data_class": ["PII"], "auth_mode": "JWT", "op_type": "MONEY_MUTATION", "has_object_id_param": True, "idempotency_implemented": "VERIFIED_FALSE", "object_level_authz_verified": "VERIFIED_FALSE", "sensitive_logging_masked": "VERIFIED_FALSE", "rate_limit_and_lockout_verified": "UNKNOWN", "webhook_hmac_and_replay_verified": "UNKNOWN"},
        {"flow_id": "f-3", "flow_key": "svc-payment-gw->db-core:postgres-tls", "source_asset_key": "svc-payment-gw", "target_asset_key": "db-core", "crosses_trust_boundary": True, "data_class": ["FINANCIAL_TX"], "auth_mode": "MTLS", "op_type": "WRITE", "has_object_id_param": False, "idempotency_implemented": "UNKNOWN", "object_level_authz_verified": "UNKNOWN", "sensitive_logging_masked": "UNKNOWN", "rate_limit_and_lockout_verified": "UNKNOWN", "webhook_hmac_and_replay_verified": "UNKNOWN"},
    ]


def _findings():
    return [{"finding_id": "fd-db", "jira_tag": "VA-CVE", "severity": "Critical", "status": "OPEN", "rule_id": "CVE-2026-0001", "target_key": "db-core", "affected_asset_keys": ["db-core"]}]


def _risks():
    result = generate_risks(_assets(), _flows(), _findings())
    risks = []
    for index, risk in enumerate(result["create"]):
        item = copy.deepcopy(risk)
        item["risk_id"] = f"risk-{index}"
        risks.append(item)
    return risks


def test_kleene_three_valued_and_or_logic() -> None:
    ctx = {"exposure_flags": {"has_mfa": False, "is_public_ingress": True}}
    true_leaf = {"type": "exposure_flag", "flag": "is_public_ingress", "value": True}
    false_leaf = {"type": "exposure_flag", "flag": "has_mfa", "value": True}
    unknown_leaf = {"type": "exposure_flag", "flag": "endpoint_edr", "value": True}
    assert evaluate_condition({"op": "AND", "children": [true_leaf, true_leaf]}, ctx).value == TRUE
    assert evaluate_condition({"op": "AND", "children": [true_leaf, false_leaf]}, ctx).value == FALSE
    assert evaluate_condition({"op": "AND", "children": [true_leaf, unknown_leaf]}, ctx).value == UNKNOWN
    assert evaluate_condition({"op": "OR", "children": [false_leaf, false_leaf]}, ctx).value == FALSE
    assert evaluate_condition({"op": "OR", "children": [false_leaf, unknown_leaf]}, ctx).value == UNKNOWN
    assert evaluate_condition({"op": "OR", "children": [true_leaf, unknown_leaf]}, ctx).value == TRUE
    nested = {"op": "OR", "children": [false_leaf, {"op": "AND", "children": [true_leaf, unknown_leaf]}]}
    result = evaluate_condition(nested, ctx)
    assert result.value == UNKNOWN
    assert any("Kết luận" in line for line in result.trace)


def test_simulator_escalates_privilege_and_reaches_crown_jewel() -> None:
    result = simulate_attack(_assets(), _flows(), _risks(), _findings(), entry_asset_id="a-customer", target_asset_id="a-db")
    assert result["entry_asset_key"] == "people-customer"
    assert result["initial_privilege"] == "STANDARD_USER"
    assert result["summary"]["peak_privilege"] == "PRIVILEGED_ADMIN"
    assert result["summary"]["target_reached"] is True
    assert "db-core" in result["summary"]["affected_crown_jewels"]
    phases = {step["phase"] for step in result["steps"]}
    assert {"ENTRY", "NODE_EXPLOIT", "FLOW_TRAVERSE", "PRIVILEGE_ESCALATION"} <= phases
    assert any(step["privilege_before"] == "OPERATOR" and step["privilege_after"] == "PRIVILEGED_ADMIN" for step in result["steps"])
    assert all(step["step_no"] == index + 1 for index, step in enumerate(result["steps"]))
    assert all(step["log_message"] for step in result["steps"])


def test_simulator_accepts_any_entry_point_and_assume_breach() -> None:
    admin = simulate_attack(_assets(), _flows(), _risks(), _findings(), entry_asset_id="a-admin")
    assert admin["entry_asset_key"] == "people-admin"
    assert admin["initial_privilege"] == "PRIVILEGED_ADMIN"
    assert admin["summary"]["peak_privilege"] == "PRIVILEGED_ADMIN"
    svc = simulate_attack(_assets(), _flows(), _risks(), _findings(), entry_asset_id="a-svc")
    assert svc["entry_asset_key"] == "svc-payment-gw"
    assert svc["initial_privilege"] == "STANDARD_USER"
    db = simulate_attack(_assets(), _flows(), _risks(), _findings(), entry_asset_id="a-db")
    assert db["entry_asset_key"] == "db-core"
    assert db["summary"]["affected_crown_jewels"] == ["db-core"]


def test_simulator_skips_actor_mode_specific_rules_for_other_actors() -> None:
    risks = _risks()
    compromised = simulate_attack(_assets(), _flows(), risks, _findings(), entry_asset_id="a-customer", actor_mode="COMPROMISED")
    assert not any(step["mitre_technique"] == "T1566" for step in compromised["steps"])
    assert not any("T1566" in step["log_message"] for step in compromised["steps"])
    negligent = simulate_attack(_assets(), _flows(), risks, _findings(), entry_asset_id="a-customer", actor_mode="NEGLIGENT")
    assert any(step["mitre_technique"] == "T1566" and step["status"] == "EXPLOITED" for step in negligent["steps"])


def test_simulator_handles_cycles_without_infinite_loop() -> None:
    assets = [
        {"asset_id": "a", "asset_key": "svc-a", "zone": "APP", "selectors": {"component_type": "service_api"}, "exposure_flags": {}},
        {"asset_id": "b", "asset_key": "svc-b", "zone": "APP", "selectors": {"component_type": "service_api"}, "exposure_flags": {}},
    ]
    flows = [
        {"flow_id": "f1", "flow_key": "svc-a->svc-b:https", "source_asset_key": "svc-a", "target_asset_key": "svc-b", "crosses_trust_boundary": False, "data_class": ["INTERNAL"], "auth_mode": "MTLS", "op_type": "READ_ONLY", "has_object_id_param": False, "idempotency_implemented": "UNKNOWN", "object_level_authz_verified": "UNKNOWN", "sensitive_logging_masked": "UNKNOWN", "rate_limit_and_lockout_verified": "UNKNOWN", "webhook_hmac_and_replay_verified": "UNKNOWN"},
        {"flow_id": "f2", "flow_key": "svc-b->svc-a:https", "source_asset_key": "svc-b", "target_asset_key": "svc-a", "crosses_trust_boundary": False, "data_class": ["INTERNAL"], "auth_mode": "MTLS", "op_type": "READ_ONLY", "has_object_id_param": False, "idempotency_implemented": "UNKNOWN", "object_level_authz_verified": "UNKNOWN", "sensitive_logging_masked": "UNKNOWN", "rate_limit_and_lockout_verified": "UNKNOWN", "webhook_hmac_and_replay_verified": "UNKNOWN"},
    ]
    result = simulate_attack(assets, flows, [], [], entry_asset_id="a")
    assert result["summary"]["exploited_nodes"] == 2
    assert result["summary"]["total_steps"] < 20


def test_what_if_overrides_block_path_and_do_not_mutate_inputs() -> None:
    assets = _assets()
    flows = _flows()
    risks = _risks()
    findings = _findings()
    before = copy.deepcopy((assets, flows, risks, findings))
    blocked = simulate_attack(
        assets,
        flows,
        risks,
        findings,
        entry_asset_id="a-customer",
        what_if_overrides={
            "exposure_flags": {"people-customer": {"has_mfa": True}},
            "controls": {"waf_blocking": True},
            "mitigated_risk_ids": ["risk-0"],
        },
    )
    assert any(step["status"] == "BLOCKED" for step in blocked["steps"])
    assert (assets, flows, risks, findings) == before
    patched = simulate_attack(
        assets,
        flows,
        risks,
        findings,
        entry_asset_id="a-customer",
        what_if_overrides={"patched_finding_ids": ["fd-db"]},
    )
    assert patched["summary"]["peak_privilege"] != "PRIVILEGED_ADMIN"


def _seed_api_project(admin_engine):
    pid = seed_project(admin_engine, TENANT_A, "M4 Simulation API")
    seed_asset(admin_engine, TENANT_A, pid, "people-customer", zone="EXTERNAL", selectors={"component_type": "people_actor", "privilege_tier": "STANDARD_USER"}, exposure_flags={"has_mfa": False})
    seed_asset(admin_engine, TENANT_A, pid, "people-admin", zone="APP", selectors={"component_type": "people_actor", "privilege_tier": "PRIVILEGED_ADMIN"}, exposure_flags={"has_mfa": False, "has_pam_jit": False, "endpoint_edr": False})
    seed_asset(admin_engine, TENANT_A, pid, "ing-public", zone="DMZ", selectors={"component_type": "ingress_gateway"}, exposure_flags={"is_public_ingress": True, "has_network_policy_ingress": False, "has_network_policy_egress": False})
    seed_asset(admin_engine, TENANT_A, pid, "db-core", zone="DATA", selectors={"component_type": "database"}, exposure_flags={"has_network_policy_ingress": False})
    seed_flow(admin_engine, TENANT_A, pid, "people-customer->ing-public:https", source="people-customer", target="ing-public", auth_mode="NONE", crosses_trust_boundary=True)
    seed_flow(admin_engine, TENANT_A, pid, "ing-public->db-core:https", source="ing-public", target="db-core", auth_mode="JWT", crosses_trust_boundary=True)
    seed_finding(admin_engine, TENANT_A, pid, title="DB CVE", jira_tag="VA-CVE", severity="Critical", rule_id="CVE-2026-0001", target_key="db-core")
    return pid


def test_simulation_api_run_what_if_scenarios_and_rbac(client, container, admin_engine, make_token) -> None:
    pid = _seed_api_project(admin_engine)
    lead = auth(make_token("VA_LEAD", TENANT_A, [str(pid)]))
    engineer = auth(make_token("VA_ENGINEER", TENANT_A, [str(pid)]))
    dev = auth(make_token("DEV_INFRA", TENANT_A, [str(pid)]))
    platform = auth(make_token("PLATFORM_ADMIN", TENANT_A, []))

    generated = client.post(f"{API}/projects/{pid}/risks/auto-generate", headers=lead)
    assert generated.status_code == 200, generated.text
    risks_before = client.get(f"{API}/projects/{pid}/risks", headers=lead).json()
    assert risks_before

    assets = client.get(f"{API}/projects/{pid}/assets", headers=lead).json()
    by_key = {asset["asset_key"]: asset for asset in assets}
    entry_id = by_key["people-customer"]["asset_id"]
    target_id = by_key["db-core"]["asset_id"]

    run = client.post(
        f"{API}/projects/{pid}/simulations/run",
        json={"entry_asset_id": entry_id, "target_asset_id": target_id, "actor_mode": "COMPROMISED"},
        headers=lead,
    )
    assert run.status_code == 200, run.text
    body = run.json()
    assert body["entry_asset_key"] == "people-customer"
    assert body["summary"]["target_reached"] is True
    assert body["summary"]["peak_privilege"] == "PRIVILEGED_ADMIN"
    assert any(step["phase"] == "PRIVILEGE_ESCALATION" for step in body["steps"])

    what_if = client.post(
        f"{API}/projects/{pid}/simulations/run",
        json={
            "entry_asset_id": entry_id,
            "target_asset_id": target_id,
            "what_if_overrides": {
                "exposure_flags": {"people-customer": {"has_mfa": True}},
                "controls": {"waf_blocking": True},
                "mitigated_risk_ids": [risk["risk_id"] for risk in risks_before if risk["rule_id"] == "FLOW-001"],
            },
        },
        headers=lead,
    )
    assert what_if.status_code == 200, what_if.text
    assert any(step["status"] == "BLOCKED" for step in what_if.json()["steps"])
    risks_after = client.get(f"{API}/projects/{pid}/risks", headers=lead).json()
    assert risks_after == risks_before

    scenario = client.post(
        f"{API}/projects/{pid}/simulations/scenarios",
        json={"name": "Tấn công từ Internet", "entry_asset_id": entry_id, "target_asset_id": target_id, "actor_mode": "COMPROMISED"},
        headers=engineer,
    )
    assert scenario.status_code == 201, scenario.text
    scenario_id = scenario.json()["scenario_id"]
    listed = client.get(f"{API}/projects/{pid}/simulations/scenarios", headers=dev)
    assert listed.status_code == 200
    assert [item["name"] for item in listed.json()] == ["Tấn công từ Internet"]

    assert client.post(f"{API}/projects/{pid}/simulations/run", json={"entry_asset_id": entry_id}, headers=dev).status_code == 200
    assert client.post(f"{API}/projects/{pid}/simulations/scenarios", json={"name": "Dev blocked", "entry_asset_id": entry_id}, headers=dev).status_code == 403
    assert client.post(f"{API}/projects/{pid}/simulations/run", json={"entry_asset_id": entry_id}, headers=platform).status_code == 403
    assert client.get(f"{API}/projects/{pid}/risks", headers=platform).status_code == 403
    assert client.post(f"{API}/projects/{pid}/risks/auto-generate", headers=dev).status_code == 403
    assert client.post(f"{API}/projects/{pid}/risks/auto-generate", headers=platform).status_code == 403

    deleted = client.delete(f"{API}/projects/{pid}/simulations/scenarios/{scenario_id}", headers=lead)
    assert deleted.status_code == 204
    assert client.get(f"{API}/projects/{pid}/simulations/scenarios", headers=lead).json() == []

    events = [record["event"]["event_type"] for record in container.audit_sink.read_events(limit=300)]
    assert "risks.auto_generated" in events
    assert "simulation.executed" in events
    assert "scenario.saved" in events
