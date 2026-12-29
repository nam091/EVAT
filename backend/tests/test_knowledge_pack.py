from __future__ import annotations

import pytest

from app.engines.condition_eval import _ACTIVE_FINDING_STATUSES
from app.engines.k8s_analyzer import EXPOSURE_FLAG_KEYS
from app.knowledge.catalog import COMPONENT_TYPES, PRIVILEGE_RANK, PRIVILEGE_TIERS
from app.knowledge.loader import (
    KNOWLEDGE_DIR,
    RULE_FILES,
    KnowledgePackError,
    load_rules,
    rules_for_scope,
    validate_condition_tree,
    validate_rule,
)

REQUIRED_SOURCE_GROUPS = ("MITRE", "OWASP", "CAPEC", "CWE", "CIS", "TCVN11930", "CVSS")
VALID_ZONES = {"EXTERNAL", "DMZ", "APP", "DATA"}
VALID_FLOW_FIELDS = {
    "auth_mode",
    "op_type",
    "data_class",
    "crosses_trust_boundary",
    "has_object_id_param",
    "idempotency_implemented",
    "object_level_authz_verified",
    "sensitive_logging_masked",
    "rate_limit_and_lockout_verified",
    "webhook_hmac_and_replay_verified",
}
VALID_AUTH_MODES = {"JWT", "MTLS", "API_KEY", "OAUTH2", "PUBLIC_AUTH_ENDPOINT", "WEBHOOK_SIGNATURE", "NONE"}
VALID_OP_TYPES = {"MONEY_MUTATION", "PRIVILEGE_CHANGE", "WRITE", "READ_ONLY"}
VALID_DATA_CLASSES = {"PII", "FINANCIAL_TX", "AUTH_TOKEN", "PUBLIC", "INTERNAL"}
VALID_VERIFY_STATES = {"UNKNOWN", "VERIFIED_TRUE", "VERIFIED_FALSE"}
VALID_CONTROLS = {"waf_blocking", "network_policy", "rate_limit", "mfa_enforced", "edr_enforced"}
VALID_SEVERITIES = {"Critical", "High", "Medium", "Low"}


def _walk_leaves(node: dict):
    if "children" in node:
        for child in node["children"]:
            yield from _walk_leaves(child)
    else:
        yield node


def test_knowledge_pack_loads_50_rules_from_five_domains() -> None:
    rules = load_rules()
    assert len(rules) == 50
    assert len({rule["rule_id"] for rule in rules}) == 50
    assert {rule["domain"] for rule in rules} == {"people", "network_dmz", "app_k8s", "data_identity", "flow_protocol"}
    assert all((KNOWLEDGE_DIR / filename).exists() for filename in RULE_FILES)
    assert len(rules_for_scope("NODE")) + len(rules_for_scope("FLOW")) == 50
    assert len(rules_for_scope("FLOW")) == 10
    assert len(rules_for_scope("NODE")) == 40


def test_every_rule_has_required_fields_sources_and_privilege_tiers() -> None:
    rules = load_rules()
    prefixes: set[str] = set()
    for rule in rules:
        for field in (
            "rule_id",
            "title",
            "scope",
            "sources",
            "mitre_tactic",
            "mitre_technique",
            "severity",
            "match",
            "required_privilege",
            "granted_privilege",
            "default_condition",
            "exploit_action_template",
        ):
            assert rule.get(field) not in (None, "", []), f"{rule.get('rule_id')} missing {field}"
        assert rule["scope"] in ("NODE", "FLOW")
        assert rule["severity"] in ("Critical", "High", "Medium", "Low")
        assert rule["required_privilege"] in ("ANONYMOUS", "STANDARD_USER", "OPERATOR", "PRIVILEGED_ADMIN")
        assert rule["granted_privilege"] in ("ANONYMOUS", "STANDARD_USER", "OPERATOR", "PRIVILEGED_ADMIN")
        assert isinstance(rule["sources"], list) and rule["sources"]
        for source in rule["sources"]:
            prefixes.add(source.split(":", 1)[0].split("-", 1)[0])
        assert rule["mitre_technique"].startswith("T") or rule["mitre_technique"] == "AI"
        assert len(rule["exploit_action_template"]) >= 20
    for group in REQUIRED_SOURCE_GROUPS:
        assert group in prefixes, f"missing source group {group}"


def test_condition_trees_are_valid_and_max_two_nested_levels() -> None:
    for rule in load_rules():
        validate_condition_tree(rule["default_condition"])
    nested_two = {
        "op": "OR",
        "children": [
            {"type": "exposure_flag", "flag": "has_mfa", "value": False},
            {
                "op": "AND",
                "children": [
                    {"type": "flow_attr", "field": "auth_mode", "op": "eq", "value": "NONE"},
                    {"type": "control", "control": "waf_blocking", "value": False},
                ],
            },
        ],
    }
    validate_condition_tree(nested_two)
    too_deep = {
        "op": "AND",
        "children": [
            {
                "op": "OR",
                "children": [
                    {
                        "op": "AND",
                        "children": [{"type": "exposure_flag", "flag": "has_mfa", "value": False}],
                    }
                ],
            }
        ],
    }
    with pytest.raises(KnowledgePackError):
        validate_condition_tree(too_deep)
    with pytest.raises(KnowledgePackError):
        validate_condition_tree({"op": "XOR", "children": [{"type": "exposure_flag", "flag": "has_mfa", "value": False}]})
    with pytest.raises(KnowledgePackError):
        validate_condition_tree({"op": "AND", "children": [{"type": "unknown_leaf"}]})


def test_people_rules_cover_all_four_privilege_tiers_and_actor_modes() -> None:
    people_rules = [rule for rule in load_rules() if rule["domain"] == "people"]
    assert len(people_rules) == 10
    tiers = {tier for rule in people_rules for tier in (rule["match"].get("privilege_tiers") or [])}
    assert tiers == {"ANONYMOUS", "STANDARD_USER", "OPERATOR", "PRIVILEGED_ADMIN"}
    assert all(rule["match"].get("component_types") == ["people_actor"] for rule in people_rules)
    actor_modes = {mode for rule in people_rules for mode in (rule["match"].get("actor_modes") or [])}
    assert actor_modes <= {"COMPROMISED", "NEGLIGENT", "MALICIOUS_INSIDER"}


def test_static_rule_linter_operands_match_real_schema_and_no_dead_rules() -> None:
    rules = load_rules()
    assert len({rule["rule_id"] for rule in rules}) == len(rules) == 50
    for rule in rules:
        match = rule["match"]
        assert match, f"{rule['rule_id']} has empty match"
        assert set(match.get("zones") or []) <= VALID_ZONES
        assert set(match.get("component_types") or []) <= set(COMPONENT_TYPES)
        assert set(match.get("privilege_tiers") or []) <= set(PRIVILEGE_TIERS)
        assert set(match.get("auth_modes") or []) <= VALID_AUTH_MODES
        assert PRIVILEGE_RANK[rule["required_privilege"]] <= PRIVILEGE_RANK[rule["granted_privilege"]], (
            f"{rule['rule_id']} required privilege exceeds granted privilege"
        )
        for leaf in _walk_leaves(rule["default_condition"]):
            kind = leaf["type"]
            if kind == "exposure_flag":
                assert leaf["flag"] in EXPOSURE_FLAG_KEYS, f"{rule['rule_id']} unknown flag {leaf['flag']}"
                assert isinstance(leaf["value"], bool)
            elif kind == "flow_attr":
                assert leaf["field"] in VALID_FLOW_FIELDS, f"{rule['rule_id']} unknown flow field {leaf['field']}"
                if leaf["field"] == "auth_mode":
                    assert leaf["value"] in VALID_AUTH_MODES
                elif leaf["field"] == "op_type":
                    values = leaf["value"] if isinstance(leaf["value"], list) else [leaf["value"]]
                    assert set(values) <= VALID_OP_TYPES
                elif leaf["field"] == "data_class":
                    values = leaf["value"] if isinstance(leaf["value"], list) else [leaf["value"]]
                    assert set(values) <= VALID_DATA_CLASSES
                elif leaf["field"] in ("crosses_trust_boundary", "has_object_id_param"):
                    assert isinstance(leaf["value"], bool)
                else:
                    assert leaf["value"] in VALID_VERIFY_STATES
            elif kind == "finding_match":
                assert leaf.get("jira_tag") in ("TM-Design", "VA-CVE")
                assert set(leaf.get("severities") or []) <= VALID_SEVERITIES
                assert set(leaf.get("statuses") or []) <= set(_ACTIVE_FINDING_STATUSES)
            elif kind == "control":
                assert leaf["control"] in VALID_CONTROLS
            elif kind == "actor_mode":
                values = leaf["value"] if isinstance(leaf["value"], list) else [leaf["value"]]
                assert set(values) <= {"COMPROMISED", "NEGLIGENT", "MALICIOUS_INSIDER"}
            else:
                raise AssertionError(f"{rule['rule_id']} unknown leaf type {kind}")


def test_validate_rule_rejects_missing_fields_and_bad_scope() -> None:
    rule = dict(load_rules()[0])
    rule.pop("sources")
    with pytest.raises(KnowledgePackError):
        validate_rule(rule)
    bad = dict(load_rules()[0])
    bad["scope"] = "EDGE"
    with pytest.raises(KnowledgePackError):
        validate_rule(bad)
