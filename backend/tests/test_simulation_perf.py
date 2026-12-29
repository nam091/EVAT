from __future__ import annotations

import time

import pytest

from app.engines.attack_simulator import simulate_attack
from app.engines.posture_suite import run_posture_suite


def _build_graph(node_count: int, flow_count: int):
    assets = []
    for index in range(node_count):
        if index < node_count // 10:
            zone, component = "EXTERNAL", "external_user"
        elif index < node_count // 5:
            zone, component = "DMZ", "ingress_gateway"
        elif index < node_count * 4 // 5:
            zone, component = "APP", "service_api"
        else:
            zone, component = "DATA", "database"
        assets.append(
            {
                "asset_id": f"a-{index}",
                "asset_key": f"node-{index:04d}",
                "zone": zone,
                "selectors": {"component_type": component},
                "exposure_flags": {"has_network_policy_ingress": True},
            }
        )
    flows = []
    for index in range(flow_count):
        source = index % node_count
        target = (index * 7 + 3) % node_count
        if target == source:
            target = (target + 1) % node_count
        source_key = assets[source]["asset_key"]
        target_key = assets[target]["asset_key"]
        flows.append(
            {
                "flow_id": f"f-{index}",
                "flow_key": f"{source_key}->{target_key}:https",
                "source_asset_key": source_key,
                "target_asset_key": target_key,
                "crosses_trust_boundary": assets[source]["zone"] != assets[target]["zone"],
                "data_class": ["PII"],
                "auth_mode": "MTLS",
                "op_type": "WRITE",
                "has_object_id_param": False,
                "idempotency_implemented": "VERIFIED_TRUE",
                "object_level_authz_verified": "VERIFIED_TRUE",
                "sensitive_logging_masked": "VERIFIED_TRUE",
                "rate_limit_and_lockout_verified": "VERIFIED_TRUE",
                "webhook_hmac_and_replay_verified": "VERIFIED_TRUE",
            }
        )
    return assets, flows


@pytest.mark.parametrize(("node_count", "flow_count"), [(100, 300), (500, 2000)], ids=["100n-300f", "500n-2000f"])
def test_simulator_and_posture_suite_complete_under_500ms(node_count: int, flow_count: int) -> None:
    assets, flows = _build_graph(node_count, flow_count)
    started = time.perf_counter()
    result = simulate_attack(
        assets,
        flows,
        [],
        [],
        entry_asset_id=assets[0]["asset_id"],
        target_asset_id=assets[-1]["asset_id"],
    )
    sim_elapsed = time.perf_counter() - started
    assert result["summary"]["exploited_nodes"] >= 1
    assert sim_elapsed < 0.5, f"simulate_attack took {sim_elapsed:.3f}s"

    started = time.perf_counter()
    posture = run_posture_suite(assets, flows, [], [], [])
    posture_elapsed = time.perf_counter() - started
    assert posture["summary"]["total_checks"] == 7
    assert posture["blast_radius"]
    assert posture_elapsed < 0.5, f"run_posture_suite took {posture_elapsed:.3f}s"
