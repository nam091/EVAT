from __future__ import annotations

import json
from types import SimpleNamespace

from app.ai_gateway import build_outbound_projection
from app.services.evidence_service import (
    FLAG_SOURCES_KEY,
    MANUAL,
    VERIFIED_INGEST,
    apply_ingested_flags,
    apply_manual_flags,
)
from tests.conftest import auth
from tests.helpers import TENANT_A, seed_asset, seed_project

API = "/api/v1"


def test_manual_create_and_patch_track_flag_sources(client, admin_engine, make_token) -> None:
    pid = seed_project(admin_engine, TENANT_A, "M4 Evidence Grounding")
    lead = auth(make_token("VA_LEAD", TENANT_A, [str(pid)]))
    created = client.post(
        f"{API}/projects/{pid}/assets",
        json={
            "asset_key": "people-admin",
            "owner_team": "Team-IAM",
            "zone": "APP",
            "selectors": {"component_type": "people_actor", "privilege_tier": "PRIVILEGED_ADMIN", "actor_label": "Quản trị viên"},
            "exposure_flags": {"has_mfa": False, "has_pam_jit": False, "endpoint_edr": False},
        },
        headers=lead,
    )
    assert created.status_code == 201, created.text
    asset = created.json()
    assert asset["selectors"][FLAG_SOURCES_KEY] == {"has_mfa": MANUAL, "has_pam_jit": MANUAL, "endpoint_edr": MANUAL}

    patched = client.patch(
        f"{API}/projects/{pid}/assets/{asset['asset_id']}",
        json={
            "selectors": {"component_type": "people_actor", "privilege_tier": "PRIVILEGED_ADMIN", "actor_label": "Quản trị viên"},
            "exposure_flags": {"has_mfa": True, "has_pam_jit": False, "endpoint_edr": False},
        },
        headers=lead,
    )
    assert patched.status_code == 200, patched.text
    body = patched.json()
    assert body["exposure_flags"]["has_mfa"] is True
    assert body["selectors"][FLAG_SOURCES_KEY] == {"has_mfa": MANUAL, "has_pam_jit": MANUAL, "endpoint_edr": MANUAL}


def test_ingest_marks_verified_and_manual_edit_preserves_unchanged_verified(client, admin_engine, make_token) -> None:
    pid = seed_project(admin_engine, TENANT_A, "M4 Evidence Verified")
    asset_id = seed_asset(
        admin_engine,
        TENANT_A,
        pid,
        "svc-payment-gw",
        zone="APP",
        selectors={
            "component_type": "service_api",
            FLAG_SOURCES_KEY: {"is_public_ingress": VERIFIED_INGEST, "has_network_policy_ingress": VERIFIED_INGEST},
        },
        exposure_flags={"is_public_ingress": True, "has_network_policy_ingress": False},
    )
    lead = auth(make_token("VA_LEAD", TENANT_A, [str(pid)]))
    unchanged = client.patch(
        f"{API}/projects/{pid}/assets/{asset_id}",
        json={
            "selectors": {"component_type": "service_api", "k8s_workload": "pay-gw"},
            "exposure_flags": {"is_public_ingress": True, "has_network_policy_ingress": False},
        },
        headers=lead,
    )
    assert unchanged.status_code == 200, unchanged.text
    body = unchanged.json()
    assert body["selectors"][FLAG_SOURCES_KEY] == {"is_public_ingress": VERIFIED_INGEST, "has_network_policy_ingress": VERIFIED_INGEST}
    assert body["selectors"]["k8s_workload"] == "pay-gw"

    changed = client.patch(
        f"{API}/projects/{pid}/assets/{asset_id}",
        json={"exposure_flags": {"is_public_ingress": True, "has_network_policy_ingress": True}},
        headers=lead,
    )
    assert changed.status_code == 200, changed.text
    assert changed.json()["selectors"][FLAG_SOURCES_KEY] == {"is_public_ingress": VERIFIED_INGEST, "has_network_policy_ingress": MANUAL}


def test_evidence_service_helpers_and_ai_projection_excludes_flag_sources() -> None:
    asset = SimpleNamespace(
        exposure_flags={"has_mfa": False},
        selectors={"component_type": "people_actor", "privilege_tier": "PRIVILEGED_ADMIN"},
    )
    assert apply_ingested_flags(asset, {"has_mfa": False, "has_pam_jit": True}) is True
    assert asset.selectors[FLAG_SOURCES_KEY] == {"has_mfa": VERIFIED_INGEST, "has_pam_jit": VERIFIED_INGEST}
    apply_manual_flags(asset, {"has_mfa": False, "has_pam_jit": False})
    assert asset.selectors[FLAG_SOURCES_KEY] == {"has_mfa": VERIFIED_INGEST, "has_pam_jit": MANUAL}

    sentinel = "SECRET-FLAG-SOURCE-SENTINEL"
    projection = build_outbound_projection(
        [
            {
                "asset_key": "people-admin",
                "owner_team": "Team-IAM",
                "zone": "APP",
                "selectors": {
                    "component_type": "people_actor",
                    "privilege_tier": "PRIVILEGED_ADMIN",
                    "actor_label": sentinel,
                    FLAG_SOURCES_KEY: {"has_mfa": sentinel},
                },
                "exposure_flags": {"has_mfa": False},
            }
        ],
        [],
    )
    raw = json.dumps(projection.payload, ensure_ascii=False)
    assert sentinel not in raw
    assert FLAG_SOURCES_KEY not in raw
    assert projection.payload["nodes"][0]["exposure_flags"]["has_mfa"] is False
