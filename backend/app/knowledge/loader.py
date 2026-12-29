"""Offline Knowledge Pack loader + strict schema validation for attack rules."""
from __future__ import annotations

from functools import lru_cache
from pathlib import Path
from typing import Any, Mapping

import yaml

from app.knowledge.catalog import ACTOR_MODES, PRIVILEGE_TIERS

KNOWLEDGE_DIR = Path(__file__).resolve().parent
RULE_FILES = (
    "people_rules.yaml",
    "network_dmz_rules.yaml",
    "app_k8s_rules.yaml",
    "data_identity_rules.yaml",
    "flow_protocol_rules.yaml",
)
SCOPES = ("NODE", "FLOW")
SEVERITIES = ("Critical", "High", "Medium", "Low")
LEAF_TYPES = ("exposure_flag", "finding_match", "flow_attr", "control", "actor_mode", "cvss_match")
FLOW_ATTR_OPS = ("eq", "ne", "in", "contains_any", "contains_all")
REQUIRED_RULE_FIELDS = (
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
)


class KnowledgePackError(ValueError):
    pass


def _is_group(node: Any) -> bool:
    return isinstance(node, Mapping) and "op" in node and "children" in node


def validate_condition_tree(tree: Any, *, max_depth: int = 2) -> None:
    """Validate AND/OR tree: root group + at most one nested group level (2 levels total)."""
    if not isinstance(tree, Mapping):
        raise KnowledgePackError("condition_tree must be an object")
    if tree.get("op") not in ("AND", "OR"):
        raise KnowledgePackError("condition_tree.op must be AND or OR")
    children = tree.get("children")
    if not isinstance(children, list) or not children:
        raise KnowledgePackError("condition_tree.children must be a non-empty list")
    _validate_children(children, depth=1, max_depth=max_depth)


def _validate_children(children: list[Any], *, depth: int, max_depth: int) -> None:
    for child in children:
        if not isinstance(child, Mapping):
            raise KnowledgePackError("condition child must be an object")
        if _is_group(child):
            if depth >= max_depth:
                raise KnowledgePackError(f"condition_tree exceeds {max_depth} nested levels")
            if child.get("op") not in ("AND", "OR"):
                raise KnowledgePackError("nested condition op must be AND or OR")
            nested = child.get("children")
            if not isinstance(nested, list) or not nested:
                raise KnowledgePackError("nested condition children must be a non-empty list")
            _validate_children(nested, depth=depth + 1, max_depth=max_depth)
        else:
            _validate_leaf(child)


def _validate_leaf(leaf: Mapping[str, Any]) -> None:
    kind = leaf.get("type")
    if kind not in LEAF_TYPES:
        raise KnowledgePackError(f"unknown condition leaf type: {kind!r}")
    if kind == "exposure_flag":
        if not isinstance(leaf.get("flag"), str) or not leaf["flag"]:
            raise KnowledgePackError("exposure_flag leaf requires flag")
        if not isinstance(leaf.get("value"), bool):
            raise KnowledgePackError("exposure_flag leaf requires boolean value")
    elif kind == "finding_match":
        if "severities" in leaf and not isinstance(leaf["severities"], list):
            raise KnowledgePackError("finding_match.severities must be a list")
        if "rule_ids" in leaf and not isinstance(leaf["rule_ids"], list):
            raise KnowledgePackError("finding_match.rule_ids must be a list")
        if "statuses" in leaf and not isinstance(leaf["statuses"], list):
            raise KnowledgePackError("finding_match.statuses must be a list")
    elif kind == "flow_attr":
        if not isinstance(leaf.get("field"), str) or not leaf["field"]:
            raise KnowledgePackError("flow_attr leaf requires field")
        if leaf.get("op") not in FLOW_ATTR_OPS:
            raise KnowledgePackError(f"flow_attr.op must be one of {FLOW_ATTR_OPS}")
        if "value" not in leaf:
            raise KnowledgePackError("flow_attr leaf requires value")
    elif kind == "control":
        if not isinstance(leaf.get("control"), str) or not leaf["control"]:
            raise KnowledgePackError("control leaf requires control")
        if not isinstance(leaf.get("value"), bool):
            raise KnowledgePackError("control leaf requires boolean value")
    elif kind == "actor_mode":
        value = leaf.get("value")
        values = value if isinstance(value, list) else [value]
        if not values or any(item not in ACTOR_MODES for item in values):
            raise KnowledgePackError(f"actor_mode leaf value must be in {ACTOR_MODES}")
    elif kind == "cvss_match":
        for field_name, allowed in (
            ("attack_vector", {"N", "A", "L", "P"}),
            ("privileges_required", {"N", "L", "H"}),
        ):
            if field_name in leaf:
                raw = leaf[field_name]
                values = raw if isinstance(raw, list) else [raw]
                if not values or any(str(item).upper() not in allowed for item in values):
                    raise KnowledgePackError(f"cvss_match.{field_name} must be in {sorted(allowed)}")
        for field_name in ("zones", "privilege_tiers", "severities", "rule_ids", "statuses"):
            if field_name in leaf and not isinstance(leaf[field_name], list):
                raise KnowledgePackError(f"cvss_match.{field_name} must be a list")
        if "min_cvss3_score" in leaf and not isinstance(leaf["min_cvss3_score"], (int, float)):
            raise KnowledgePackError("cvss_match.min_cvss3_score must be a number")
        for field_name in ("exploit_available", "cisa_known_exploited"):
            if field_name in leaf and not isinstance(leaf[field_name], bool):
                raise KnowledgePackError(f"cvss_match.{field_name} must be a boolean")
        if "jira_tag" in leaf and not isinstance(leaf["jira_tag"], str):
            raise KnowledgePackError("cvss_match.jira_tag must be a string")


def validate_rule(rule: Mapping[str, Any]) -> None:
    for field in REQUIRED_RULE_FIELDS:
        if field not in rule or rule[field] in (None, "", []):
            raise KnowledgePackError(f"rule missing required field {field!r}: {rule.get('rule_id')!r}")
    if rule["scope"] not in SCOPES:
        raise KnowledgePackError(f"invalid scope for {rule['rule_id']}: {rule['scope']}")
    if rule["severity"] not in SEVERITIES:
        raise KnowledgePackError(f"invalid severity for {rule['rule_id']}: {rule['severity']}")
    if rule["required_privilege"] not in PRIVILEGE_TIERS or rule["granted_privilege"] not in PRIVILEGE_TIERS:
        raise KnowledgePackError(f"invalid privilege tier for {rule['rule_id']}")
    if not isinstance(rule["sources"], list) or not all(isinstance(s, str) and s for s in rule["sources"]):
        raise KnowledgePackError(f"invalid sources for {rule['rule_id']}")
    if not isinstance(rule["match"], Mapping):
        raise KnowledgePackError(f"invalid match for {rule['rule_id']}")
    validate_condition_tree(rule["default_condition"])


@lru_cache(maxsize=1)
def load_rules() -> tuple[dict[str, Any], ...]:
    rules: list[dict[str, Any]] = []
    seen: set[str] = set()
    for filename in RULE_FILES:
        path = KNOWLEDGE_DIR / filename
        if not path.exists():
            raise KnowledgePackError(f"missing knowledge file: {filename}")
        data = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
        domain = str(data.get("domain") or filename.replace("_rules.yaml", ""))
        for raw in data.get("rules") or []:
            rule = dict(raw)
            rule["domain"] = domain
            validate_rule(rule)
            rule_id = str(rule["rule_id"])
            if rule_id in seen:
                raise KnowledgePackError(f"duplicate rule_id: {rule_id}")
            seen.add(rule_id)
            rules.append(rule)
    if not rules:
        raise KnowledgePackError("knowledge pack is empty")
    return tuple(rules)


def rules_for_scope(scope: str) -> list[dict[str, Any]]:
    return [rule for rule in load_rules() if rule["scope"] == scope]


def get_rule(rule_id: str) -> dict[str, Any] | None:
    return next((rule for rule in load_rules() if rule["rule_id"] == rule_id), None)
