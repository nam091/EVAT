from __future__ import annotations

import pytest

from app.engines.attack_simulator import simulate_attack
from app.engines.posture_suite import run_posture_suite
from tests.oracle_fixtures import ORACLES


def _checks(posture: dict) -> dict[str, dict]:
    return {check["id"]: check for check in [*posture["toxic_combinations"], *posture["dynamic_playbooks"]]}


@pytest.mark.parametrize("factory", ORACLES, ids=[factory.__name__ for factory in ORACLES])
def test_golden_oracle_simulation_and_posture(factory) -> None:
    oracle = factory()
    result = simulate_attack(
        oracle["assets"],
        oracle["flows"],
        oracle["risks"],
        oracle["findings"],
        entry_asset_id=oracle["entry_id"],
        target_asset_id=oracle["target_id"],
    )
    expected = oracle["expected"]
    if "target_reached" in expected:
        assert result["summary"]["target_reached"] is expected["target_reached"]
    if "peak_privilege" in expected:
        assert result["summary"]["peak_privilege"] == expected["peak_privilege"]
    if "exploited_nodes" in expected:
        assert result["summary"]["exploited_nodes"] == expected["exploited_nodes"]
    if "conditional_nodes" in expected:
        assert result["summary"]["conditional_nodes"] >= expected["conditional_nodes"]
    if "max_steps" in expected:
        assert result["summary"]["total_steps"] <= expected["max_steps"]

    posture = run_posture_suite(oracle["assets"], oracle["flows"], oracle["risks"], oracle["findings"], oracle["unmapped"])
    assert set(posture) >= {"confidence", "toxic_combinations", "dynamic_playbooks", "blast_radius", "choke_points", "summary"}
    checks = _checks(posture)
    for key, value in expected.items():
        if key.startswith("tc") and len(key) == 4:
            check_id = f"TC-{key[2:]}"
            assert checks[check_id]["status"] == value, f"{oracle['name']} {key}: {checks[check_id]}"
        if key.startswith("pb") and len(key) == 4:
            check_id = f"PB-{key[2:]}"
            assert checks[check_id]["status"] == value, f"{oracle['name']} {key}: {checks[check_id]}"
    if "confidence" in expected:
        assert posture["confidence"]["score"] == expected["confidence"]
    if "max_confidence" in expected:
        assert posture["confidence"]["score"] <= expected["max_confidence"]
    if "drift" in expected:
        assert any(expected["drift"] in warning for warning in posture["confidence"]["drift_warnings"])
    assert posture["summary"]["total_checks"] == len(posture["toxic_combinations"]) + len(posture["dynamic_playbooks"])


def test_oracle_1_toxic_combination_and_playbook_replay_params() -> None:
    oracle = ORACLES[0]()
    posture = run_posture_suite(oracle["assets"], oracle["flows"], oracle["risks"], oracle["findings"], oracle["unmapped"])
    checks = _checks(posture)
    assert checks["TC-04"]["status"] == "FAIL"
    assert "ing-public" in checks["TC-04"]["evidence"]["assets"]
    assert checks["PB-01"]["status"] == "FAIL"
    replay = checks["PB-01"]["replay_params"]
    assert replay["entry_asset_id"] == "a-ext"
    assert replay["target_asset_id"] == "a-db"
    assert replay["actor_mode"] == "COMPROMISED"
    assert posture["choke_points"]
    assert posture["blast_radius"][0]["asset_key"] in {"ing-public", "svc-app"}


def test_oracle_4_zero_trust_all_checks_pass_and_high_confidence() -> None:
    oracle = ORACLES[3]()
    posture = run_posture_suite(oracle["assets"], oracle["flows"], oracle["risks"], oracle["findings"], oracle["unmapped"])
    checks = _checks(posture)
    assert all(check["status"] == "PASS" for check in checks.values()), checks
    assert posture["confidence"]["score"] == 100
    assert posture["choke_points"] == []
    result = simulate_attack(oracle["assets"], oracle["flows"], oracle["risks"], oracle["findings"], entry_asset_id=oracle["entry_id"], target_asset_id=oracle["target_id"])
    assert result["summary"]["exploited_nodes"] == 0
    assert result["summary"]["target_reached"] is False


def test_confidence_cap_applies_with_zero_flows_or_high_isolated_ratio() -> None:
    from tests.oracle_fixtures import asset, flow

    verified = {"is_public_ingress": "VERIFIED_INGEST", "has_network_policy_ingress": "VERIFIED_INGEST"}
    zero_flow_assets = [
        asset("a1", "svc-a", "APP", "service_api", flags={"is_public_ingress": False, "has_network_policy_ingress": True}, sources=verified),
        asset("a2", "svc-b", "DATA", "database", flags={"has_network_policy_ingress": True}, sources={"has_network_policy_ingress": "VERIFIED_INGEST"}),
    ]
    zero_flow = run_posture_suite(zero_flow_assets, [], [], [], [])
    assert zero_flow["confidence"]["score"] == 65
    assert zero_flow["confidence"]["components"]["flow_verification_cap"]["penalty"] > 0
    assert any("chưa có luồng" in reason and "65%" in reason for reason in zero_flow["confidence"]["reasons"])

    isolated_assets = [
        asset("a1", "svc-a", "APP", "service_api", flags={"has_network_policy_ingress": True}, sources={"has_network_policy_ingress": "VERIFIED_INGEST"}),
        asset("a2", "svc-b", "APP", "service_api", flags={"has_network_policy_ingress": True}, sources={"has_network_policy_ingress": "VERIFIED_INGEST"}),
        asset("a3", "svc-c", "APP", "service_api", flags={"has_network_policy_ingress": True}, sources={"has_network_policy_ingress": "VERIFIED_INGEST"}),
        asset("a4", "svc-d", "APP", "service_api", flags={"has_network_policy_ingress": True}, sources={"has_network_policy_ingress": "VERIFIED_INGEST"}),
    ]
    isolated = run_posture_suite(isolated_assets, [flow("f1", "svc-a", "svc-b")], [], [], [])
    assert isolated["confidence"]["score"] == 65
    assert isolated["confidence"]["components"]["flow_verification_cap"]["penalty"] > 0
    assert any("cô lập" in reason and "65%" in reason for reason in isolated["confidence"]["reasons"])


def test_oracle_6_missing_info_returns_conditional_and_low_confidence() -> None:
    oracle = ORACLES[5]()
    result = simulate_attack(oracle["assets"], oracle["flows"], oracle["risks"], oracle["findings"], entry_asset_id=oracle["entry_id"], target_asset_id=oracle["target_id"])
    assert result["summary"]["conditional_nodes"] >= 1
    assert result["summary"]["target_reached"] is False
    posture = run_posture_suite(oracle["assets"], oracle["flows"], oracle["risks"], oracle["findings"], oracle["unmapped"])
    assert posture["confidence"]["score"] <= 60
    assert any("registry.local/legacy" in warning for warning in posture["confidence"]["drift_warnings"])
    assert _checks(posture)["PB-01"]["status"] == "NEEDS_CHECK"
