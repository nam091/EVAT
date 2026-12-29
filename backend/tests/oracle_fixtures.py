"""Six golden-oracle diagrams with known answers for M4 engine verification."""
from __future__ import annotations

from typing import Any

VERIFY_FIELDS = (
    "idempotency_implemented",
    "object_level_authz_verified",
    "sensitive_logging_masked",
    "rate_limit_and_lockout_verified",
    "webhook_hmac_and_replay_verified",
)


def asset(
    asset_id: str,
    asset_key: str,
    zone: str,
    component_type: str,
    *,
    flags: dict[str, bool] | None = None,
    tier: str | None = None,
    sources: dict[str, str] | None = None,
) -> dict[str, Any]:
    selectors: dict[str, Any] = {"component_type": component_type}
    if tier:
        selectors["privilege_tier"] = tier
    if sources:
        selectors["_flag_sources"] = dict(sources)
    return {
        "asset_id": asset_id,
        "asset_key": asset_key,
        "zone": zone,
        "selectors": selectors,
        "exposure_flags": dict(flags or {}),
    }


def flow(
    flow_id: str,
    source: str,
    target: str,
    *,
    auth_mode: str = "MTLS",
    crosses: bool = True,
    protocol: str = "https",
    verification: str = "VERIFIED_TRUE",
) -> dict[str, Any]:
    return {
        "flow_id": flow_id,
        "flow_key": f"{source}->{target}:{protocol}",
        "source_asset_key": source,
        "target_asset_key": target,
        "crosses_trust_boundary": crosses,
        "data_class": ["PII"],
        "auth_mode": auth_mode,
        "op_type": "WRITE",
        "has_object_id_param": False,
        **{field: verification for field in VERIFY_FIELDS},
    }


def risk(
    risk_id: str,
    target_type: str,
    target_id: str,
    condition_tree: dict[str, Any],
    *,
    required: str = "ANONYMOUS",
    granted: str = "STANDARD_USER",
    severity: str = "High",
    review_status: str = "PENDING",
    compensating_control: str | None = None,
    title: str = "Golden oracle risk",
    rule_id: str | None = None,
    mitre_technique: str = "T1190",
) -> dict[str, Any]:
    return {
        "risk_id": risk_id,
        "target_type": target_type,
        "asset_id": target_id if target_type == "NODE" else None,
        "flow_id": target_id if target_type == "FLOW" else None,
        "rule_id": rule_id or risk_id.upper(),
        "title": title,
        "severity": severity,
        "review_status": review_status,
        "required_privilege": required,
        "granted_privilege": granted,
        "condition_tree": condition_tree,
        "compensating_control": compensating_control,
        "exploit_action_template": "Kẻ tấn công khai thác điều kiện đã thỏa mãn để chiếm quyền.",
        "mitre_technique": mitre_technique,
    }


def finding(
    finding_id: str,
    asset_key: str,
    *,
    severity: str = "Critical",
    status: str = "OPEN",
    jira_tag: str = "VA-CVE",
    rule_id: str = "CVE-2026-0001",
) -> dict[str, Any]:
    return {
        "finding_id": finding_id,
        "jira_tag": jira_tag,
        "severity": severity,
        "status": status,
        "rule_id": rule_id,
        "target_key": asset_key,
        "affected_asset_keys": [asset_key],
    }


def _flag(flag: str, value: bool) -> dict[str, Any]:
    return {"type": "exposure_flag", "flag": flag, "value": value}


def _and(*children: dict[str, Any]) -> dict[str, Any]:
    return {"op": "AND", "children": list(children)}


def _all_verified(flags: dict[str, bool]) -> dict[str, str]:
    return {key: "VERIFIED_INGEST" for key in flags}


def oracle_1() -> dict[str, Any]:
    ing_flags = {"is_public_ingress": True, "has_custom_nginx_snippet": True, "has_network_policy_ingress": False, "has_network_policy_egress": False}
    app_flags = {"has_network_policy_ingress": False, "runs_as_root_or_privileged": True}
    db_flags = {"has_network_policy_ingress": False}
    assets = [
        asset("a-ext", "ext-user", "EXTERNAL", "external_user", flags={"is_public_ingress": False}, sources={"is_public_ingress": "VERIFIED_INGEST"}),
        asset("a-ing", "ing-public", "DMZ", "ingress_gateway", flags=ing_flags, sources=_all_verified(ing_flags)),
        asset("a-app", "svc-app", "APP", "service_api", flags=app_flags, sources=_all_verified(app_flags)),
        asset("a-db", "db-core", "DATA", "database", flags=db_flags, sources=_all_verified(db_flags)),
    ]
    flows = [
        flow("f1", "ext-user", "ing-public", auth_mode="JWT"),
        flow("f2", "ing-public", "svc-app", auth_mode="JWT"),
        flow("f3", "svc-app", "db-core", auth_mode="MTLS", protocol="postgres-tls"),
    ]
    findings = [finding("fd-ing", "ing-public")]
    risks = [
        risk("r-ing", "NODE", "a-ing", _and(_flag("is_public_ingress", True), {"type": "finding_match", "jira_tag": "VA-CVE", "severities": ["Critical", "High"]}), required="ANONYMOUS", granted="OPERATOR"),
        risk("r-app", "NODE", "a-app", _and(_flag("has_network_policy_ingress", False)), required="OPERATOR", granted="PRIVILEGED_ADMIN"),
    ]
    return {
        "name": "Oracle 1 — External → Public Ingress → APP → DATA",
        "assets": assets,
        "flows": flows,
        "risks": risks,
        "findings": findings,
        "unmapped": [],
        "entry_id": "a-ext",
        "target_id": "a-db",
        "expected": {"target_reached": True, "peak_privilege": "PRIVILEGED_ADMIN", "tc04": "FAIL", "pb01": "FAIL", "tc01": "PASS", "tc02": "PASS", "tc03": "PASS"},
    }


def oracle_2() -> dict[str, Any]:
    cust_flags = {"has_mfa": False}
    api_flags = {"is_public_ingress": True, "has_network_policy_ingress": True}
    db_flags = {"has_network_policy_ingress": True}
    assets = [
        asset("a-cust", "people-customer", "EXTERNAL", "people_actor", flags=cust_flags, tier="STANDARD_USER", sources=_all_verified(cust_flags)),
        asset("a-api", "svc-api", "APP", "service_api", flags=api_flags, sources=_all_verified(api_flags)),
        asset("a-db", "db-core", "DATA", "database", flags=db_flags, sources=_all_verified(db_flags)),
    ]
    flows = [
        flow("f1", "people-customer", "svc-api", auth_mode="JWT"),
        flow("f2", "svc-api", "db-core", auth_mode="MTLS", protocol="postgres-tls"),
    ]
    risks = [
        risk("r-cust", "NODE", "a-cust", _and(_flag("has_mfa", False)), required="ANONYMOUS", granted="STANDARD_USER"),
        risk("r-api", "NODE", "a-api", _and(_flag("is_public_ingress", True)), required="STANDARD_USER", granted="PRIVILEGED_ADMIN"),
    ]
    return {
        "name": "Oracle 2 — Phishing People STANDARD_USER → Privilege Escalation",
        "assets": assets,
        "flows": flows,
        "risks": risks,
        "findings": [],
        "unmapped": [],
        "entry_id": "a-cust",
        "target_id": "a-db",
        "expected": {"target_reached": True, "peak_privilege": "PRIVILEGED_ADMIN", "pb02": "FAIL", "tc03": "PASS", "tc04": "PASS"},
    }


def oracle_3() -> dict[str, Any]:
    admin_flags = {"has_mfa": False, "has_pam_jit": False, "endpoint_edr": False}
    db_flags = {"has_network_policy_ingress": True}
    assets = [
        asset("a-admin", "people-admin", "APP", "people_actor", flags=admin_flags, tier="PRIVILEGED_ADMIN", sources=_all_verified(admin_flags)),
        asset("a-db", "db-core", "DATA", "database", flags=db_flags, sources=_all_verified(db_flags)),
    ]
    flows = [flow("f1", "people-admin", "db-core", auth_mode="MTLS", protocol="postgres-tls")]
    risks = [risk("r-admin", "NODE", "a-admin", _and(_flag("has_mfa", False)), required="STANDARD_USER", granted="PRIVILEGED_ADMIN")]
    return {
        "name": "Oracle 3 — Privileged Admin missing MFA/PAM → DATA",
        "assets": assets,
        "flows": flows,
        "risks": risks,
        "findings": [],
        "unmapped": [],
        "entry_id": "a-admin",
        "target_id": "a-db",
        "expected": {"target_reached": True, "peak_privilege": "PRIVILEGED_ADMIN", "tc03": "FAIL", "pb03": "FAIL", "pb02": "PASS"},
    }


def oracle_4() -> dict[str, Any]:
    ext_flags = {"is_public_ingress": False}
    waf_flags = {"is_public_ingress": True, "has_network_policy_ingress": True, "has_network_policy_egress": True}
    app_flags = {"has_network_policy_ingress": True, "has_network_policy_egress": True, "runs_as_root_or_privileged": False}
    db_flags = {"has_network_policy_ingress": True}
    admin_flags = {"has_mfa": True, "has_pam_jit": True, "endpoint_edr": True}
    assets = [
        asset("a-ext", "ext-user", "EXTERNAL", "external_user", flags=ext_flags, sources=_all_verified(ext_flags)),
        asset("a-waf", "waf-edge", "DMZ", "waf_proxy", flags=waf_flags, sources=_all_verified(waf_flags)),
        asset("a-app", "svc-app", "APP", "service_api", flags=app_flags, sources=_all_verified(app_flags)),
        asset("a-db", "db-core", "DATA", "database", flags=db_flags, sources=_all_verified(db_flags)),
        asset("a-admin", "people-admin", "APP", "people_actor", flags=admin_flags, tier="PRIVILEGED_ADMIN", sources=_all_verified(admin_flags)),
    ]
    flows = [
        flow("f1", "ext-user", "waf-edge", auth_mode="MTLS"),
        flow("f2", "waf-edge", "svc-app", auth_mode="MTLS"),
        flow("f3", "svc-app", "db-core", auth_mode="MTLS", protocol="postgres-tls"),
        flow("f4", "people-admin", "db-core", auth_mode="MTLS", protocol="postgres-tls"),
    ]
    risks = [
        risk("r-ext", "NODE", "a-ext", _and(_flag("is_public_ingress", True))),
        risk("r-waf", "NODE", "a-waf", _and(_flag("has_network_policy_ingress", False))),
        risk("r-app", "NODE", "a-app", _and(_flag("has_network_policy_ingress", False))),
        risk("r-db", "NODE", "a-db", _and(_flag("has_network_policy_ingress", False))),
        risk("r-admin", "NODE", "a-admin", _and(_flag("has_mfa", False))),
    ]
    return {
        "name": "Oracle 4 — Zero Trust full controls",
        "assets": assets,
        "flows": flows,
        "risks": risks,
        "findings": [],
        "unmapped": [],
        "entry_id": "a-ext",
        "target_id": "a-db",
        "expected": {"target_reached": False, "exploited_nodes": 0, "tc01": "PASS", "tc02": "PASS", "tc03": "PASS", "tc04": "PASS", "pb01": "PASS", "pb02": "PASS", "pb03": "PASS", "confidence": 100},
    }


def oracle_5() -> dict[str, Any]:
    assets = [
        asset("a-ext", "ext-user", "EXTERNAL", "external_user", flags={"is_public_ingress": False}, sources={"is_public_ingress": "VERIFIED_INGEST"}),
        asset("a-a", "svc-a", "APP", "service_api", flags={"has_network_policy_ingress": True}, sources={"has_network_policy_ingress": "VERIFIED_INGEST"}),
        asset("a-b", "svc-b", "APP", "service_api", flags={"has_network_policy_ingress": True}, sources={"has_network_policy_ingress": "VERIFIED_INGEST"}),
        asset("a-db", "db-core", "DATA", "database", flags={"has_network_policy_ingress": True}, sources={"has_network_policy_ingress": "VERIFIED_INGEST"}),
    ]
    flows = [
        flow("f1", "ext-user", "svc-a", auth_mode="JWT"),
        flow("f2", "svc-a", "svc-b", auth_mode="MTLS", crosses=False),
        flow("f3", "svc-b", "svc-a", auth_mode="MTLS", crosses=False),
        flow("f4", "svc-a", "db-core", auth_mode="MTLS", protocol="postgres-tls"),
    ]
    return {
        "name": "Oracle 5 — Cycle between APP services",
        "assets": assets,
        "flows": flows,
        "risks": [],
        "findings": [],
        "unmapped": [],
        "entry_id": "a-ext",
        "target_id": "a-db",
        "expected": {"target_reached": True, "exploited_nodes": 4, "max_steps": 30},
    }


def oracle_6() -> dict[str, Any]:
    assets = [
        asset("a-ext", "ext-user", "EXTERNAL", "external_user", flags={"is_public_ingress": False}, sources={"is_public_ingress": "MANUAL"}),
        asset("a-app", "svc-app", "APP", "service_api", flags={}, sources={}),
        asset("a-db", "db-core", "DATA", "database", flags={}, sources={}),
    ]
    flows = [
        flow("f1", "ext-user", "svc-app", auth_mode="JWT", verification="UNKNOWN"),
        flow("f2", "svc-app", "db-core", auth_mode="MTLS", protocol="postgres-tls", verification="UNKNOWN"),
    ]
    risks = [risk("r-app", "NODE", "a-app", _and(_flag("has_network_policy_ingress", False)))]
    unmapped = [
        {"unmapped_target": "registry.local/legacy", "total_findings": 3, "status": "OPEN"},
        {"unmapped_target": "legacy-host-2", "total_findings": 1, "status": "OPEN"},
    ]
    return {
        "name": "Oracle 6 — Missing info + Shadow Assets",
        "assets": assets,
        "flows": flows,
        "risks": risks,
        "findings": [],
        "unmapped": unmapped,
        "entry_id": "a-ext",
        "target_id": "a-db",
        "expected": {"target_reached": False, "conditional_nodes": 1, "max_confidence": 60, "drift": "registry.local/legacy", "pb01": "NEEDS_CHECK"},
    }


ORACLES = [oracle_1, oracle_2, oracle_3, oracle_4, oracle_5, oracle_6]
