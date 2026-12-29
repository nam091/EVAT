from __future__ import annotations

import copy

import pytest

from app.engines.attack_simulator import simulate_attack
from tests.conftest import auth
from tests.helpers import TENANT_A, link_finding_asset, seed_asset, seed_finding, seed_flow, seed_project
from tests.oracle_fixtures import ORACLES

API = "/api/v1"


def _blocked_at(result: dict, asset_key: str) -> bool:
    return any(step["status"] == "BLOCKED" and step.get("asset_key") == asset_key for step in result["steps"])


FLIPS = [
    ("oracle_1", 0, {"exposure_flags": {"svc-app": {"has_network_policy_ingress": True}}}, "svc-app"),
    ("oracle_1_patch_cve", 0, {"patched_finding_ids": ["fd-ing"]}, "ing-public"),
    ("oracle_2", 1, {"exposure_flags": {"people-customer": {"has_mfa": True}}}, "people-customer"),
    ("oracle_3", 2, {"exposure_flags": {"people-admin": {"has_mfa": True}}}, "people-admin"),
    ("oracle_3_mitigate", 2, {"mitigated_risk_ids": ["r-admin"]}, "people-admin"),
]


@pytest.mark.parametrize(("name", "oracle_index", "overrides", "blocked_key"), FLIPS, ids=[item[0] for item in FLIPS])
def test_control_flip_blocks_then_reopens(name: str, oracle_index: int, overrides: dict, blocked_key: str) -> None:
    oracle = ORACLES[oracle_index]()
    assets, flows, risks, findings = oracle["assets"], oracle["flows"], oracle["risks"], oracle["findings"]
    before = copy.deepcopy((assets, flows, risks, findings))

    base = simulate_attack(assets, flows, risks, findings, entry_asset_id=oracle["entry_id"], target_asset_id=oracle["target_id"])
    assert base["summary"]["target_reached"] is True, name

    flipped = simulate_attack(
        assets,
        flows,
        risks,
        findings,
        entry_asset_id=oracle["entry_id"],
        target_asset_id=oracle["target_id"],
        what_if_overrides=overrides,
    )
    assert flipped["summary"]["target_reached"] is False, name
    assert _blocked_at(flipped, blocked_key), name

    reopened = simulate_attack(assets, flows, risks, findings, entry_asset_id=oracle["entry_id"], target_asset_id=oracle["target_id"])
    assert reopened["summary"]["target_reached"] is True, name
    assert (assets, flows, risks, findings) == before, "what-if must not mutate inputs"


def test_what_if_overrides_do_not_change_database_rows(client, admin_engine, make_token) -> None:
    pid = seed_project(admin_engine, TENANT_A, "M4 Control Flip DB")
    ext_id = seed_asset(admin_engine, TENANT_A, pid, "ext-user", zone="EXTERNAL", selectors={"component_type": "external_user"}, exposure_flags={"is_public_ingress": False})
    ing_id = seed_asset(admin_engine, TENANT_A, pid, "ing-public", zone="DMZ", selectors={"component_type": "ingress_gateway"}, exposure_flags={"is_public_ingress": True, "has_network_policy_ingress": False})
    app_id = seed_asset(admin_engine, TENANT_A, pid, "svc-app", zone="APP", selectors={"component_type": "service_api"}, exposure_flags={"has_network_policy_ingress": False, "runs_as_root_or_privileged": True})
    db_id = seed_asset(admin_engine, TENANT_A, pid, "db-core", zone="DATA", selectors={"component_type": "database"}, exposure_flags={"has_network_policy_ingress": False})
    seed_flow(admin_engine, TENANT_A, pid, "ext-user->ing-public:https", source="ext-user", target="ing-public", auth_mode="JWT")
    seed_flow(admin_engine, TENANT_A, pid, "ing-public->svc-app:https", source="ing-public", target="svc-app", auth_mode="JWT")
    seed_flow(admin_engine, TENANT_A, pid, "svc-app->db-core:postgres-tls", source="svc-app", target="db-core", auth_mode="MTLS")
    finding_id = seed_finding(admin_engine, TENANT_A, pid, title="Ingress CVE", jira_tag="VA-CVE", severity="Critical", rule_id="CVE-2026-0001", target_key="ing-public")
    link_finding_asset(admin_engine, TENANT_A, pid, finding_id, ing_id)

    lead = auth(make_token("VA_LEAD", TENANT_A, [str(pid)]))
    manual_risks = [
        {
            "target_type": "NODE",
            "asset_id": str(ing_id),
            "rule_id": "MANUAL-ING",
            "title": "Public ingress CVE",
            "severity": "High",
            "condition_tree": {
                "op": "AND",
                "children": [
                    {"type": "exposure_flag", "flag": "is_public_ingress", "value": True},
                    {"type": "finding_match", "jira_tag": "VA-CVE", "severities": ["Critical", "High"]},
                ],
            },
            "required_privilege": "ANONYMOUS",
            "granted_privilege": "OPERATOR",
        },
        {
            "target_type": "NODE",
            "asset_id": str(app_id),
            "rule_id": "MANUAL-APP",
            "title": "APP no NetPol",
            "severity": "High",
            "condition_tree": {"op": "AND", "children": [{"type": "exposure_flag", "flag": "has_network_policy_ingress", "value": False}]},
            "required_privilege": "OPERATOR",
            "granted_privilege": "PRIVILEGED_ADMIN",
        },
    ]
    for payload in manual_risks:
        created = client.post(f"{API}/projects/{pid}/risks", json=payload, headers=lead)
        assert created.status_code == 201, created.text
    risks_before = client.get(f"{API}/projects/{pid}/risks", headers=lead).json()
    scenarios_before = client.get(f"{API}/projects/{pid}/simulations/scenarios", headers=lead).json()
    assert len(risks_before) == 2

    base = client.post(
        f"{API}/projects/{pid}/simulations/run",
        json={"entry_asset_id": str(ext_id), "target_asset_id": str(db_id), "actor_mode": "COMPROMISED"},
        headers=lead,
    )
    assert base.status_code == 200, base.text
    assert base.json()["summary"]["target_reached"] is True

    what_if = client.post(
        f"{API}/projects/{pid}/simulations/run",
        json={
            "entry_asset_id": str(ext_id),
            "target_asset_id": str(db_id),
            "actor_mode": "COMPROMISED",
            "what_if_overrides": {"exposure_flags": {"svc-app": {"has_network_policy_ingress": True}}},
        },
        headers=lead,
    )
    assert what_if.status_code == 200, what_if.text
    body = what_if.json()
    assert body["summary"]["target_reached"] is False
    assert any(step["status"] == "BLOCKED" and step.get("asset_key") == "svc-app" for step in body["steps"])

    assert client.get(f"{API}/projects/{pid}/risks", headers=lead).json() == risks_before
    assert client.get(f"{API}/projects/{pid}/simulations/scenarios", headers=lead).json() == scenarios_before
    with admin_engine.connect() as conn:
        from sqlalchemy import text

        assert conn.execute(text("SELECT count(*) FROM diagram_risks WHERE project_id = :p"), {"p": pid}).scalar() == len(risks_before)
        assert conn.execute(text("SELECT count(*) FROM attack_scenarios WHERE project_id = :p"), {"p": pid}).scalar() == 0
