from __future__ import annotations

import json
from datetime import date
from uuid import uuid4

from app.engines.lifecycle import (
    build_snapshot_bundle,
    canonical_bundle_bytes,
    compute_decommission_plan,
    is_k8s_managed_asset,
    is_vex_suppressed,
    resolve_status_for_incoming,
)


def test_resolve_status_for_incoming_dedup_rules() -> None:
    assert resolve_status_for_incoming(None, {"status": "OPEN"}) == "OPEN"
    assert resolve_status_for_incoming(None, {"vex_status": "NOT_AFFECTED"}) == "SUPPRESSED_BY_VEX"
    assert resolve_status_for_incoming(None, {"vex_status": "FIXED"}) == "SUPPRESSED_BY_VEX"
    assert resolve_status_for_incoming("OPEN", {"vex_status": "AFFECTED"}) == "OPEN"
    assert resolve_status_for_incoming("IN_PROGRESS", {"vex_status": "AFFECTED"}) == "IN_PROGRESS"
    assert resolve_status_for_incoming("CLOSED", {"vex_status": "AFFECTED"}) == "CLOSED"
    assert resolve_status_for_incoming("OPEN", {"vex_status": "NOT_AFFECTED"}) == "SUPPRESSED_BY_VEX"
    assert resolve_status_for_incoming("CLOSED", {"vex_status": "NOT_AFFECTED"}) == "CLOSED"
    assert resolve_status_for_incoming("SUPPRESSED_BY_VEX", {"vex_status": "AFFECTED"}) == "OPEN"
    assert resolve_status_for_incoming("PENDING_DECOMMISSION", {"vex_status": "AFFECTED"}) == "OPEN"
    assert resolve_status_for_incoming("OBSOLETE", {"vex_status": "AFFECTED"}) == "OPEN"
    assert is_vex_suppressed("NOT_AFFECTED") and is_vex_suppressed("fixed") and not is_vex_suppressed("AFFECTED")


def test_is_k8s_managed_asset() -> None:
    assert is_k8s_managed_asset({"selectors": {"k8s_workload": "auth-service"}})
    assert is_k8s_managed_asset({"selectors": {"image_repos": ["registry.local/x"]}})
    assert is_k8s_managed_asset({"selectors": {"fqdns": ["pay.example.local"]}})
    assert not is_k8s_managed_asset({"selectors": {"ips": ["10.0.0.1"]}})
    assert not is_k8s_managed_asset({"selectors": {}})


def test_decommission_n_n_only_pending_when_all_affected_assets_inactive() -> None:
    plan = compute_decommission_plan(
        previous_k8s_asset_keys={"svc-auth", "svc-payment-gw", "svc-worker-recon", "svc-worker-notify"},
        current_k8s_asset_keys={"svc-auth", "svc-payment-gw", "svc-worker-recon"},
        asset_statuses={
            "svc-auth": "ACTIVE",
            "svc-payment-gw": "ACTIVE",
            "svc-worker-recon": "ACTIVE",
            "svc-worker-notify": "ACTIVE",
        },
        finding_assets={
            "f-worker-only": ["svc-worker-notify"],
            "f-shared-base": ["svc-worker-notify", "svc-worker-recon"],
            "f-auth": ["svc-auth"],
        },
        finding_statuses={"f-worker-only": "OPEN", "f-shared-base": "OPEN", "f-auth": "IN_PROGRESS"},
    )
    assert plan.assets_to_pending == ["svc-worker-notify"]
    assert plan.assets_to_reactivate == []
    assert plan.findings_to_pending == ["f-worker-only"]
    assert plan.findings_to_reopen == []


def test_decommission_reactivates_asset_and_reopens_finding_when_scan_returns() -> None:
    plan = compute_decommission_plan(
        previous_k8s_asset_keys={"svc-auth", "svc-worker-notify"},
        current_k8s_asset_keys={"svc-auth", "svc-worker-notify"},
        asset_statuses={"svc-auth": "ACTIVE", "svc-worker-notify": "PENDING_DECOMMISSION"},
        finding_assets={"f-worker": ["svc-worker-notify"]},
        finding_statuses={"f-worker": "PENDING_DECOMMISSION"},
    )
    assert plan.assets_to_reactivate == ["svc-worker-notify"]
    assert plan.assets_to_pending == []
    assert plan.findings_to_reopen == ["f-worker"]
    assert plan.findings_to_pending == []


def test_decommission_ignores_findings_without_assets_and_closed_findings() -> None:
    plan = compute_decommission_plan(
        previous_k8s_asset_keys={"svc-a"},
        current_k8s_asset_keys=set(),
        asset_statuses={"svc-a": "ACTIVE"},
        finding_assets={"f-no-assets": [], "f-closed": ["svc-a"], "f-open": ["svc-a"]},
        finding_statuses={"f-no-assets": "OPEN", "f-closed": "CLOSED", "f-open": "READY_FOR_RETEST"},
    )
    assert plan.assets_to_pending == ["svc-a"]
    assert plan.findings_to_pending == ["f-open"]


def test_snapshot_bundle_is_canonical_and_deterministic() -> None:
    finding_id = uuid4()
    project = {"project_id": uuid4(), "tenant_id": "tenant-a", "name": "Payments", "ai_policy": "DISABLED"}
    assets = [
        {
            "asset_key": "svc-payment-gw",
            "owner_team": "Team-Payment",
            "zone": "APP",
            "selectors": {"k8s_workload": "payment-gw"},
            "exposure_flags": {"is_public_ingress": True},
            "lifecycle_status": "ACTIVE",
        }
    ]
    flows = [
        {
            "flow_key": "ext-user->svc-payment-gw:https",
            "source_asset_key": "ext-user",
            "target_asset_key": "svc-payment-gw",
            "crosses_trust_boundary": True,
            "data_class": ["FINANCIAL_TX"],
            "auth_mode": "WEBHOOK_SIGNATURE",
            "op_type": "MONEY_MUTATION",
            "has_object_id_param": True,
            "idempotency_implemented": "VERIFIED_FALSE",
            "object_level_authz_verified": "UNKNOWN",
            "sensitive_logging_masked": "UNKNOWN",
            "rate_limit_and_lockout_verified": "UNKNOWN",
            "webhook_hmac_and_replay_verified": "VERIFIED_FALSE",
        }
    ]
    findings = [
        {
            "finding_id": finding_id,
            "fingerprint": "a" * 64,
            "jira_tag": "TM-Design",
            "owner_type": "APP",
            "owner_team": "Team-Payment",
            "severity": "High",
            "vex_status": "AFFECTED",
            "status": "OPEN",
            "disposition": "ACCEPT",
            "risk_acceptance_review_date": date(2027, 3, 1),
            "rule_id": "R1",
            "target_key": "ext-user->svc-payment-gw:https",
            "title": "Race condition",
            "evidence_summary": "idempotency_implemented=VERIFIED_FALSE",
            "recommendation": "Use idempotency keys",
        }
    ]
    kwargs = dict(
        project=project,
        assets=assets,
        flows=flows,
        findings=findings,
        keys_map={str(finding_id): ["svc-payment-gw"]},
        dfd_block={"diagram_id": "d1", "version": 1, "dfd_xml": "<mxfile/>"},
        approved_by="user-risk_owner",
        approved_by_username="risk_owner",
        review_date="2027-03-01",
        finding_id=str(finding_id),
        justification="Compensating control in place",
    )
    bundle = build_snapshot_bundle(**kwargs)
    assert bundle["schema"] == "sac-tm.snapshot.v1"
    assert bundle["findings"][0]["risk_acceptance_review_date"] == "2027-03-01"
    assert bundle["findings"][0]["affected_asset_keys"] == ["svc-payment-gw"]
    assert bundle["assets"][0]["asset_key"] == "svc-payment-gw"
    assert bundle["flows"][0]["flow_key"] == "ext-user->svc-payment-gw:https"
    assert bundle["dfd"] == {"diagram_id": "d1", "version": 1, "dfd_xml": "<mxfile/>"}

    canonical = canonical_bundle_bytes(bundle)
    assert canonical == json.dumps(bundle, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    assert canonical == canonical_bundle_bytes(build_snapshot_bundle(**kwargs))
    assert b" " not in canonical.split(b'"dfd_xml":')[0]
