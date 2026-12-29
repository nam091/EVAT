from __future__ import annotations

import hashlib
import json
import re
from collections import Counter, deque
from dataclasses import dataclass
from typing import Any, Callable, Iterable, Mapping

from app.ingestors.cloud_terraform import CLOUD_CATEGORIES, CLOUD_EDGE_TYPES, open_ingress_rules

CLOUD_CONTROLS = (
    "RESTRICT_PUBLIC_INGRESS",
    "BLOCK_PUBLIC_STORAGE",
    "LEAST_PRIVILEGE_IAM",
    "ENFORCE_IMDSV2",
    "PRIVATE_SUBNET_ISOLATION",
    "ENFORCE_ENCRYPTION",
    "CLOUD_SIEM_GUARDDUTY",
)
CLOUD_PREVENTIVE_CONTROLS = frozenset(CLOUD_CONTROLS) - {"CLOUD_SIEM_GUARDDUTY"}
ALL_CATEGORIES = frozenset(CLOUD_CATEGORIES)
ADMIN_PORTS = frozenset({22, 3389, 5985, 5986, 1433, 3306, 5432, 6379, 27017, 9200, 9300})
DANGEROUS_ACTION_PATTERNS = (
    re.compile(r"^iam:\*$", re.I),
    re.compile(r"^sts:\*$", re.I),
    re.compile(r"^lambda:\*$", re.I),
    re.compile(r"^iam:passrole$", re.I),
    re.compile(r"^iam:createaccesskey$", re.I),
    re.compile(r"^iam:attachuserpolicy$", re.I),
    re.compile(r"^iam:putuserpolicy$", re.I),
    re.compile(r"^iam:createpolicyversion$", re.I),
    re.compile(r"^iam:updateassumerolepolicy$", re.I),
    re.compile(r"^iam:addusertogroup$", re.I),
    re.compile(r"^iam:createloginprofile$", re.I),
    re.compile(r"^iam:updateloginprofile$", re.I),
    re.compile(r"^ec2:runinstances$", re.I),
    re.compile(r"^ec2:associateiaminstanceprofile$", re.I),
    re.compile(r"^\*$", re.I),
)
SEVERITY_RANK = {"Critical": 0, "High": 1, "Medium": 2, "Low": 3}
CLOUD_EDGE_DIRECTION_SCHEMA: dict[str, tuple[frozenset[str] | None, frozenset[str] | None]] = {
    "EXPOSES": (frozenset({"INTERNET"}), None),
    "REFERENCES": (None, None),
    "ALLOWS_INGRESS": (
        frozenset({"SECURITY", "NETWORK"}),
        frozenset({"COMPUTE", "DATABASE", "STORAGE", "CONTAINER", "SERVERLESS", "OTHER"}),
    ),
    "ATTACHED_TO": (
        frozenset({"COMPUTE", "DATABASE", "CONTAINER", "SERVERLESS"}),
        frozenset({"SECURITY", "NETWORK", "STORAGE", "IAM"}),
    ),
    "CONTAINS": (
        frozenset({"NETWORK"}),
        frozenset({"NETWORK", "COMPUTE", "DATABASE", "STORAGE", "CONTAINER", "SERVERLESS"}),
    ),
    "ASSUMES": (frozenset({"COMPUTE", "SERVERLESS", "CONTAINER"}), frozenset({"IAM"})),
    "MEMBER_OF": (frozenset({"IAM"}), frozenset({"IAM"})),
    "TRUSTS": (frozenset({"IAM"}), frozenset({"IAM"})),
    "USES_KEY": (None, frozenset({"KEY"})),
    "USES_SECRET": (None, frozenset({"SECRET"})),
    "LOGS_TO": (None, frozenset({"LOGGING", "STORAGE"})),
    "ENCRYPTS_WITH": (None, frozenset({"KEY"})),
    "PROTECTS": (
        frozenset({"SECURITY"}),
        frozenset({"COMPUTE", "DATABASE", "STORAGE", "CONTAINER", "SERVERLESS", "OTHER"}),
    ),
    "ROUTES_TO": (frozenset({"NETWORK"}), frozenset({"NETWORK"})),
}
Predicate = Callable[[Mapping[str, Any]], bool]


@dataclass(frozen=True)
class ControlRule:
    control: str
    edge_types: frozenset[str] | None
    source_pred: Predicate | None
    target_pred: Predicate | None
    effect: str


def _is_internet(resource: Mapping[str, Any]) -> bool:
    return bool(resource.get("synthetic")) or str(resource.get("address") or "") == "INTERNET"


def _is_storage(resource: Mapping[str, Any]) -> bool:
    return str(resource.get("category") or "") == "STORAGE"


def _is_iam(resource: Mapping[str, Any]) -> bool:
    return str(resource.get("category") or "") == "IAM"


def _is_compute_like(resource: Mapping[str, Any]) -> bool:
    return str(resource.get("category") or "") in {"COMPUTE", "CONTAINER", "SERVERLESS"}


def _is_workload_or_db(resource: Mapping[str, Any]) -> bool:
    return str(resource.get("category") or "") in {"COMPUTE", "DATABASE", "CONTAINER", "SERVERLESS"}


def _is_data_or_key(resource: Mapping[str, Any]) -> bool:
    return str(resource.get("category") or "") in {"STORAGE", "DATABASE", "KEY", "SECRET"}


def _not_storage(resource: Mapping[str, Any]) -> bool:
    return not _is_storage(resource)


CONTROL_RULES: tuple[ControlRule, ...] = (
    ControlRule("RESTRICT_PUBLIC_INGRESS", frozenset({"EXPOSES"}), _is_internet, _not_storage, "BLOCKED"),
    ControlRule("RESTRICT_PUBLIC_INGRESS", frozenset({"ALLOWS_INGRESS"}), None, None, "BLOCKED"),
    ControlRule("BLOCK_PUBLIC_STORAGE", frozenset({"EXPOSES"}), _is_internet, _is_storage, "BLOCKED"),
    ControlRule("PRIVATE_SUBNET_ISOLATION", frozenset({"EXPOSES"}), _is_internet, _is_workload_or_db, "BLOCKED"),
    ControlRule("LEAST_PRIVILEGE_IAM", frozenset({"REFERENCES", "ASSUMES", "MEMBER_OF", "TRUSTS"}), None, _is_iam, "BLOCKED"),
    ControlRule("ENFORCE_IMDSV2", frozenset({"REFERENCES", "ASSUMES"}), _is_compute_like, _is_iam, "BLOCKED"),
    ControlRule("ENFORCE_ENCRYPTION", frozenset({"REFERENCES", "USES_KEY", "USES_SECRET", "ENCRYPTS_WITH"}), None, _is_data_or_key, "BLOCKED"),
    ControlRule("CLOUD_SIEM_GUARDDUTY", None, None, None, "DETECTED"),
)


def _as_bool(value: Any, default: bool = False) -> bool:
    if value is None:
        return default
    if isinstance(value, bool):
        return value
    if isinstance(value, (int, float)):
        return value != 0
    if isinstance(value, str):
        return value.strip().lower() in {"true", "1", "yes", "y", "enabled", "on"}
    return default


def _normalize_resources(resources: Iterable[Mapping[str, Any]] | Mapping[str, Mapping[str, Any]]) -> dict[str, dict[str, Any]]:
    out: dict[str, dict[str, Any]] = {}
    source = resources.values() if isinstance(resources, Mapping) else resources
    for raw in source:
        address = str(raw.get("address") or raw.get("resource_address") or "").strip()
        if not address:
            continue
        props = raw.get("properties") if isinstance(raw.get("properties"), Mapping) else {}
        category = str(raw.get("category") or props.get("_category") or "OTHER").strip().upper()
        if category not in ALL_CATEGORIES:
            category = "OTHER"
        synthetic = bool(props.get("_synthetic")) or address == "INTERNET"
        out[address] = {
            "address": address,
            "provider": str(raw.get("provider") or props.get("_provider") or "OTHER").strip().upper(),
            "resource_type": str(raw.get("resource_type") or props.get("_resource_type") or "").strip(),
            "name": str(raw.get("name") or address),
            "category": category,
            "is_public": _as_bool(raw.get("is_public") if "is_public" in raw else props.get("_is_public")),
            "is_crown_jewel": _as_bool(
                raw.get("is_crown_jewel") if "is_crown_jewel" in raw else props.get("_is_crown_jewel")
            ),
            "properties": dict(props),
            "linked_asset_id": raw.get("linked_asset_id"),
            "synthetic": synthetic,
        }
    return out


def _edge_direction_valid(
    edge: Mapping[str, Any],
    resources: Mapping[str, Mapping[str, Any]],
) -> bool:
    schema = CLOUD_EDGE_DIRECTION_SCHEMA.get(str(edge.get("edge_type") or ""))
    if schema is None:
        return False
    source = resources.get(str(edge.get("source_address") or ""))
    target = resources.get(str(edge.get("target_address") or ""))
    if not source or not target:
        return False
    source_allowed, target_allowed = schema
    if source_allowed is not None and str(source.get("category") or "") not in source_allowed:
        return False
    if target_allowed is not None and str(target.get("category") or "") not in target_allowed:
        return False
    return True


def _normalize_relations(
    relations: Iterable[Mapping[str, Any]],
    resources: Mapping[str, Mapping[str, Any]],
) -> list[dict[str, Any]]:
    seen: set[tuple[str, str, str]] = set()
    out: list[dict[str, Any]] = []
    for raw in relations:
        source = str(raw.get("source_address") or raw.get("source") or "").strip()
        target = str(raw.get("target_address") or raw.get("target") or "").strip()
        edge_type = str(raw.get("edge_type") or "").strip().upper()
        if not source or not target or not edge_type or source == target:
            continue
        if source not in resources or target not in resources:
            continue
        key = (source, target, edge_type)
        if key in seen:
            continue
        seen.add(key)
        props = raw.get("properties") if isinstance(raw.get("properties"), Mapping) else {}
        edge = {
            "source_address": source,
            "target_address": target,
            "edge_type": edge_type,
            "properties": dict(props),
        }
        if not _edge_direction_valid(edge, resources):
            continue
        out.append(edge)
    out.sort(key=lambda item: (item["source_address"], item["target_address"], item["edge_type"]))
    return out


def normalize_cloud_relations(
    resources: Iterable[Mapping[str, Any]] | Mapping[str, Mapping[str, Any]],
    relations: Iterable[Mapping[str, Any]],
) -> list[dict[str, Any]]:
    resource_map = _normalize_resources(resources)
    return _normalize_relations(relations, resource_map)


def _resource_structural_key(resource: Mapping[str, Any]) -> tuple[Any, ...]:
    props = resource.get("properties") if isinstance(resource.get("properties"), Mapping) else {}
    return (
        str(resource.get("category") or ""),
        str(resource.get("provider") or ""),
        str(resource.get("resource_type") or ""),
        bool(resource.get("is_public")),
        bool(resource.get("is_crown_jewel")),
        bool(resource.get("synthetic")),
        bool(props.get("_has_inline_secret")),
        bool(props.get("_is_public")),
        bool(props.get("_is_crown_jewel")),
    )


def _adjacency(
    edges: Iterable[Mapping[str, Any]],
    resources: Mapping[str, Mapping[str, Any]],
) -> dict[str, list[dict[str, Any]]]:
    adjacency: dict[str, list[dict[str, Any]]] = {}
    for edge in edges:
        adjacency.setdefault(edge["source_address"], []).append(edge)
    for source in adjacency:
        adjacency[source].sort(
            key=lambda item: (
                _resource_structural_key(resources.get(item["target_address"], {})),
                item["edge_type"],
                item["target_address"],
            )
        )
    return adjacency


def _auto_entry_points(resources: Mapping[str, Mapping[str, Any]]) -> list[str]:
    if "INTERNET" in resources:
        return ["INTERNET"]
    public = sorted(
        (address for address, resource in resources.items() if resource["is_public"] and not resource["synthetic"]),
        key=lambda address: (_resource_structural_key(resources[address]), address),
    )
    return public


def _shortest_paths(
    resources: Mapping[str, Mapping[str, Any]],
    edges: list[dict[str, Any]],
    entries: list[str],
    *,
    max_paths: int = 1000,
) -> list[dict[str, Any]]:
    targets = sorted(
        (address for address, resource in resources.items() if resource["is_crown_jewel"]),
        key=lambda address: (_resource_structural_key(resources[address]), address),
    )
    if not targets:
        return []
    target_set = set(targets)
    adjacency = _adjacency(edges, resources)
    paths: list[dict[str, Any]] = []
    for entry in entries:
        if entry in target_set:
            continue
        queue = deque([entry])
        parent: dict[str, tuple[str, dict[str, Any]]] = {}
        seen = {entry}
        found_targets: list[str] = []
        while queue and len(found_targets) < len(targets):
            current = queue.popleft()
            if resources.get(current, {}).get("is_crown_jewel"):
                continue
            for edge in adjacency.get(current, []):
                nxt = edge["target_address"]
                if nxt in seen:
                    continue
                seen.add(nxt)
                parent[nxt] = (current, edge)
                if nxt in target_set:
                    found_targets.append(nxt)
                    continue
                queue.append(nxt)
        for target in sorted(found_targets, key=lambda address: (_resource_structural_key(resources[address]), address)):
            steps_rev: list[dict[str, Any]] = []
            node = target
            while node != entry:
                previous, edge = parent[node]
                steps_rev.append(edge)
                node = previous
            steps = list(reversed(steps_rev))
            nodes = [entry] + [step["target_address"] for step in steps]
            paths.append(
                {
                    "id": f"{entry}->{target}",
                    "entry_address": entry,
                    "entry_name": resources[entry]["name"],
                    "target_address": target,
                    "target_name": resources[target]["name"],
                    "length": len(steps),
                    "nodes": nodes,
                    "steps": [
                        {
                            "index": index,
                            "source_address": step["source_address"],
                            "target_address": step["target_address"],
                            "edge_type": step["edge_type"],
                            "status": "EXPLOITED",
                            "blocked_by": [],
                            "detected_by": [],
                        }
                        for index, step in enumerate(steps)
                    ],
                    "status": "EXPLOITED",
                    "blocked": False,
                    "blocked_at_step": None,
                    "blocked_by": [],
                    "detection_status": "NONE",
                    "alerted": False,
                }
            )
            if len(paths) >= max_paths:
                return sorted(
                    paths,
                    key=lambda item: (
                        item["length"],
                        _resource_structural_key(resources[item["entry_address"]]),
                        _resource_structural_key(resources[item["target_address"]]),
                        item["entry_address"],
                        item["target_address"],
                    ),
                )
    paths.sort(
        key=lambda item: (
            item["length"],
            _resource_structural_key(resources[item["entry_address"]]),
            _resource_structural_key(resources[item["target_address"]]),
            item["entry_address"],
            item["target_address"],
        )
    )
    return paths


def _choke_points(
    resources: Mapping[str, Mapping[str, Any]],
    paths: list[dict[str, Any]],
    *,
    limit: int = 10,
) -> list[dict[str, Any]]:
    node_counts: Counter[str] = Counter()
    node_paths: dict[str, list[str]] = {}
    edge_counts: Counter[tuple[str, str, str]] = Counter()
    edge_paths: dict[tuple[str, str, str], list[str]] = {}
    for path in paths:
        entry = path["entry_address"]
        target = path["target_address"]
        for node in path["nodes"]:
            if node in (entry, target):
                continue
            node_counts[node] += 1
            node_paths.setdefault(node, []).append(path["id"])
        for step in path["steps"]:
            key = (step["source_address"], step["target_address"], step["edge_type"])
            edge_counts[key] += 1
            edge_paths.setdefault(key, []).append(path["id"])
    items: list[dict[str, Any]] = []
    for node, count in node_counts.items():
        resource = resources[node]
        items.append(
            {
                "kind": "NODE",
                "address": node,
                "name": resource["name"],
                "resource_category": resource["category"],
                "provider": resource["provider"],
                "is_crown_jewel": resource["is_crown_jewel"],
                "is_public": resource["is_public"],
                "path_count": count,
                "path_ids": sorted(node_paths[node]),
            }
        )
    for (source, target, edge_type), count in edge_counts.items():
        items.append(
            {
                "kind": "EDGE",
                "source_address": source,
                "target_address": target,
                "edge_type": edge_type,
                "source_name": resources[source]["name"],
                "target_name": resources[target]["name"],
                "path_count": count,
                "path_ids": sorted(edge_paths[(source, target, edge_type)]),
            }
        )
    items.sort(
        key=lambda item: (
            -item["path_count"],
            item["kind"],
            str(item.get("resource_category") or ""),
            str(item.get("provider") or ""),
            bool(item.get("is_crown_jewel")),
            str(item.get("edge_type") or ""),
        )
    )
    return items[:limit]


def _policy_documents(resource: Mapping[str, Any]) -> list[Any]:
    docs: list[Any] = []
    seen: set[str] = set()

    def add(value: Any) -> None:
        if value is None:
            return
        if isinstance(value, str):
            text = value.strip()
            if not text:
                return
            try:
                parsed = json.loads(text)
            except json.JSONDecodeError:
                parsed = text
            if isinstance(parsed, (dict, list)):
                key = json.dumps(parsed, sort_keys=True, ensure_ascii=False)
                if key not in seen:
                    seen.add(key)
                    docs.append(parsed)
            return
        if isinstance(value, (dict, list)):
            key = json.dumps(value, sort_keys=True, ensure_ascii=False)
            if key not in seen:
                seen.add(key)
                docs.append(value)

    def walk(value: Any) -> None:
        if isinstance(value, dict):
            for key, item in value.items():
                lowered = str(key).lower()
                if lowered in {
                    "policy",
                    "access_policies",
                    "policy_rule",
                    "inline_policies",
                    "permissions",
                    "statement",
                    "statements",
                }:
                    add(item)
                walk(item)
        elif isinstance(value, list):
            for item in value:
                walk(item)

    walk(resource.get("properties") or {})
    return docs


def _iter_policy_dicts(value: Any) -> Iterable[dict[str, Any]]:
    if isinstance(value, dict):
        yield value
        for item in value.values():
            yield from _iter_policy_dicts(item)
    elif isinstance(value, list):
        for item in value:
            yield from _iter_policy_dicts(item)


def _policy_actions(docs: Iterable[Any]) -> list[str]:
    actions: list[str] = []
    for doc in docs:
        for container in _iter_policy_dicts(doc):
            for key in ("action", "actions", "Action", "Actions"):
                raw = container.get(key)
                if isinstance(raw, str):
                    actions.append(raw)
                elif isinstance(raw, list):
                    actions.extend(str(item) for item in raw if isinstance(item, (str, int, float)))
    return actions


def _policy_resources(docs: Iterable[Any]) -> list[str]:
    resources: list[str] = []
    for doc in docs:
        for container in _iter_policy_dicts(doc):
            for key in ("resource", "resources", "Resource", "Resources"):
                raw = container.get(key)
                if isinstance(raw, str):
                    resources.append(raw)
                elif isinstance(raw, list):
                    resources.extend(str(item) for item in raw if isinstance(item, (str, int, float)))
    return resources


def _has_wildcard_policy(resource: Mapping[str, Any]) -> bool:
    docs = _policy_documents(resource)
    actions = _policy_actions(docs)
    resources = _policy_resources(docs)
    action_wildcard = any("*" in action for action in actions)
    resource_wildcard = any("*" in item for item in resources) if resources else True
    return action_wildcard and resource_wildcard


def _has_privesc_policy(resource: Mapping[str, Any]) -> bool:
    actions = _policy_actions(_policy_documents(resource))
    for action in actions:
        if any(pattern.search(action.strip()) for pattern in DANGEROUS_ACTION_PATTERNS):
            return True
    return False


def _is_encrypted(resource: Mapping[str, Any]) -> bool:
    props = resource.get("properties") if isinstance(resource.get("properties"), Mapping) else {}
    for container in _iter_policy_dicts(props):
        if "storage_encrypted" in container:
            return _as_bool(container.get("storage_encrypted"))
        if "encrypted" in container:
            return _as_bool(container.get("encrypted"))
        if "infrastructure_encryption_enabled" in container:
            return _as_bool(container.get("infrastructure_encryption_enabled"))
        if "server_side_encryption_configuration" in container:
            return True
        if "encryption_settings" in container:
            settings = container.get("encryption_settings")
            items = settings if isinstance(settings, list) else [settings]
            for item in items:
                if isinstance(item, dict) and "enabled" in item:
                    if _as_bool(item.get("enabled")):
                        return True
            return False
        if "encryption" in container:
            encryption = container.get("encryption")
            items = encryption if isinstance(encryption, list) else [encryption]
            for item in items:
                if isinstance(item, dict) and _as_bool(item.get("enabled")):
                    return True
        for key in ("kms_key_id", "kms_master_key_id", "key_id", "disk_encryption_set_id", "encryption_key"):
            if container.get(key):
                return True
    return False


def _supports_access_logging(resource: Mapping[str, Any]) -> bool:
    resource_type = str(resource.get("resource_type") or "").lower()
    if resource_type.endswith(("_bucket", "_storage_account", "_storage_bucket")):
        return True
    if any(token in resource_type for token in ("load_balancer", "application_gateway")):
        return True
    if resource_type.endswith(("_elb", "_alb", "_lb")):
        return True
    if resource_type.endswith(("_vpc", "_virtual_network", "_compute_network")):
        return True
    return False


def _is_policy_or_alert_resource(resource: Mapping[str, Any]) -> bool:
    resource_type = str(resource.get("resource_type") or "").lower()
    return resource_type.endswith("_policy") or resource_type.endswith("_alert_policy")


def _has_logging(resource: Mapping[str, Any]) -> bool:
    props = resource.get("properties") if isinstance(resource.get("properties"), Mapping) else {}
    for container in _iter_policy_dicts(props):
        for key in (
            "logging",
            "access_logs",
            "flow_logs",
            "flow_log",
            "log_bucket",
            "log_delivery",
            "diagnostic_settings",
            "audit",
        ):
            if key in container and container.get(key):
                return True
        queue_properties = container.get("queue_properties")
        if isinstance(queue_properties, dict) and queue_properties.get("logging"):
            return True
    return False


def _open_admin_ports(rules: list[dict[str, Any]]) -> bool:
    for rule in rules:
        for start, end in rule.get("ports", []):
            if start <= 0 and end >= 65535:
                return True
            if any(start <= port <= end for port in ADMIN_PORTS):
                return True
    return False


def _finding(
    rule_id: str,
    category: str,
    severity: str,
    title: str,
    description: str,
    resource: Mapping[str, Any] | None,
    target: Mapping[str, Any] | None,
    evidence: Mapping[str, Any],
    recommendation: str,
    *,
    dedupe_key: str = "",
) -> dict[str, Any]:
    resource_address = resource["address"] if resource else ""
    target_address = target["address"] if target else ""
    digest = hashlib.sha256(f"{rule_id}|{resource_address}|{target_address}|{dedupe_key}".encode("utf-8")).hexdigest()[:16]
    return {
        "finding_id": f"cloud-{digest}",
        "rule_id": rule_id,
        "category": category,
        "severity": severity,
        "title": title,
        "description": description,
        "resource_address": resource_address or None,
        "resource_name": resource["name"] if resource else None,
        "resource_category": resource["category"] if resource else None,
        "provider": resource["provider"] if resource else None,
        "target_address": target_address or None,
        "target_name": target["name"] if target else None,
        "evidence": dict(evidence),
        "recommendation": recommendation,
        "source": "CLOUD_POSTURE",
    }


def _detect_posture_findings_normalized(
    resources: Mapping[str, Mapping[str, Any]],
    relations: list[dict[str, Any]],
) -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []
    for address in sorted(resources):
        resource = resources[address]
        if resource["synthetic"]:
            continue
        category = resource["category"]
        props = resource["properties"]
        if category == "STORAGE" and resource["is_public"]:
            findings.append(
                _finding(
                    "CLOUD-PUBLIC-STORAGE",
                    "Public Storage",
                    "Critical",
                    "Publicly exposed storage resource",
                    f"Storage resource {resource['name']} is reachable from the public internet.",
                    resource,
                    None,
                    {"is_public": True, "category": category, "provider": resource["provider"]},
                    "Block public access, remove public ACL/policy grants and restrict access to trusted principals.",
                )
            )
        if category in {"SECURITY", "NETWORK"}:
            rules = open_ingress_rules(props)
            if rules and _open_admin_ports(rules):
                findings.append(
                    _finding(
                        "CLOUD-OPEN-SG-ADMIN",
                        "Open Security Group",
                        "High",
                        "Security group allows public admin ingress",
                        f"Network control {resource['name']} allows ingress from the internet to administrative ports.",
                        resource,
                        None,
                        {"open_ingress_rules": len(rules), "admin_ports": sorted(ADMIN_PORTS)},
                        "Restrict ingress to trusted CIDRs and remove public exposure of administrative ports.",
                    )
                )
        if category == "DATABASE" and resource["is_public"]:
            findings.append(
                _finding(
                    "CLOUD-PUBLIC-DB",
                    "Public Database",
                    "Critical",
                    "Publicly accessible database",
                    f"Database resource {resource['name']} is exposed to the public internet.",
                    resource,
                    None,
                    {"is_public": True, "category": category, "provider": resource["provider"]},
                    "Disable public network access and place the database in a private subnet.",
                )
            )
        if category == "IAM":
            if _has_wildcard_policy(resource):
                findings.append(
                    _finding(
                        "CLOUD-IAM-WILDCARD",
                        "IAM Wildcard",
                        "High",
                        "IAM policy grants wildcard permissions",
                        f"IAM resource {resource['name']} contains wildcard actions and resources.",
                        resource,
                        None,
                        {"wildcard": True, "provider": resource["provider"]},
                        "Replace wildcard actions/resources with least-privilege permissions.",
                    )
                )
            if _has_privesc_policy(resource):
                findings.append(
                    _finding(
                        "CLOUD-IAM-PRIVESC",
                        "IAM Privilege Escalation",
                        "Critical",
                        "IAM policy allows privilege escalation",
                        f"IAM resource {resource['name']} contains actions that can escalate privileges.",
                        resource,
                        None,
                        {"privilege_escalation": True, "provider": resource["provider"]},
                        "Remove privilege-escalation actions and enforce least privilege with approval workflows.",
                    )
                )
        if (
            category in {"STORAGE", "DATABASE"}
            or any(token in resource["resource_type"].lower() for token in ("disk", "volume", "snapshot"))
        ) and not _is_policy_or_alert_resource(resource):
            if not _is_encrypted(resource):
                findings.append(
                    _finding(
                        "CLOUD-NO-ENCRYPTION",
                        "Encryption at Rest",
                        "High",
                        "Resource is not encrypted at rest",
                        f"Resource {resource['name']} does not enable encryption at rest.",
                        resource,
                        None,
                        {"encrypted": False, "category": category, "provider": resource["provider"]},
                        "Enable encryption at rest with a customer-managed or provider-managed key.",
                    )
                )
        if _supports_access_logging(resource) and not _has_logging(resource):
            findings.append(
                _finding(
                    "CLOUD-NO-LOGGING",
                    "Logging & Monitoring",
                    "Medium",
                    "Resource has no access or flow logging",
                    f"Resource {resource['name']} supports access/flow logging but none is configured.",
                    resource,
                    None,
                    {"logging": False, "category": category, "provider": resource["provider"]},
                    "Enable access or flow logging and forward logs to a centralized, protected log sink.",
                )
            )
        if resource["provider"] == "AWS" and category == "COMPUTE" and "instance" in resource["resource_type"].lower():
            metadata = props.get("metadata_options") if isinstance(props.get("metadata_options"), dict) else {}
            http_tokens = str(metadata.get("http_tokens") or "").strip().lower()
            if http_tokens != "required":
                findings.append(
                    _finding(
                        "CLOUD-IMDSV1",
                        "Instance Metadata",
                        "High",
                        "Instance allows IMDSv1",
                        f"Compute instance {resource['name']} does not require IMDSv2 tokens.",
                        resource,
                        None,
                        {"http_tokens": http_tokens or "unset", "provider": resource["provider"]},
                        "Require IMDSv2 (http_tokens=required) and restrict metadata access.",
                    )
                )
        if props.get("_has_inline_secret") or props.get("_secret_fields"):
            findings.append(
                _finding(
                    "CLOUD-INLINE-SECRET",
                    "Inline Secrets",
                    "Critical",
                    "Inline secret material detected",
                    f"Resource {resource['name']} contains inline secret fields that must be removed from configuration.",
                    resource,
                    None,
                    {"secret_fields": list(props.get("_secret_fields") or []), "provider": resource["provider"]},
                    "Move secrets to a managed secret store and reference them at runtime.",
                )
            )
    findings.sort(
        key=lambda item: (
            SEVERITY_RANK.get(item["severity"], 9),
            item["rule_id"],
            item["resource_address"] or "",
            item["target_address"] or "",
            item["finding_id"],
        )
    )
    return findings


def detect_posture_findings(
    resources: Iterable[Mapping[str, Any]],
    relations: Iterable[Mapping[str, Any]],
) -> list[dict[str, Any]]:
    resource_map = _normalize_resources(resources)
    relation_list = _normalize_relations(relations, resource_map)
    return _detect_posture_findings_normalized(resource_map, relation_list)


def _resolve_entries(
    resources: Mapping[str, Mapping[str, Any]],
    entry_addresses: Iterable[str] | None,
) -> tuple[list[str], list[str]]:
    if entry_addresses is None:
        return _auto_entry_points(resources), []
    requested = sorted({str(item).strip() for item in entry_addresses if str(item).strip()})
    if not requested:
        return _auto_entry_points(resources), []
    existing = [item for item in requested if item in resources]
    ignored = [item for item in requested if item not in resources]
    if not existing:
        raise ValueError("No matching entry_addresses in this project")
    return existing, ignored


def _evaluate_control_rules(
    edge: Mapping[str, Any],
    source: Mapping[str, Any],
    target: Mapping[str, Any],
    controls: Mapping[str, bool],
) -> tuple[list[str], list[str]]:
    blocked: set[str] = set()
    detected: set[str] = set()
    edge_type = str(edge.get("edge_type") or "")
    for rule in CONTROL_RULES:
        if not controls.get(rule.control):
            continue
        if rule.edge_types is not None and edge_type not in rule.edge_types:
            continue
        if rule.source_pred is not None and not rule.source_pred(source):
            continue
        if rule.target_pred is not None and not rule.target_pred(target):
            continue
        if rule.effect == "BLOCKED":
            blocked.add(rule.control)
        elif rule.effect == "DETECTED":
            detected.add(rule.control)
    return sorted(blocked), sorted(detected)


def _normalize_controls(what_if_overrides: Mapping[str, Any] | None) -> dict[str, bool]:
    controls = {name: False for name in CLOUD_CONTROLS}
    for key, value in (what_if_overrides or {}).items():
        name = str(key).strip().upper()
        if name not in controls:
            raise ValueError(f"Unknown Cloud control: {key}")
        controls[name] = bool(value)
    return controls


def summarize_cloud(
    resources: Iterable[Mapping[str, Any]],
    relations: Iterable[Mapping[str, Any]],
) -> dict[str, Any]:
    resource_map = _normalize_resources(resources)
    relation_list = _normalize_relations(relations, resource_map)
    findings = _detect_posture_findings_normalized(resource_map, relation_list)
    entries = _auto_entry_points(resource_map)
    paths = _shortest_paths(resource_map, relation_list, entries)
    choke_points = _choke_points(resource_map, paths)
    real_resources = [resource for resource in resource_map.values() if not resource["synthetic"]]
    by_provider = Counter(resource["provider"] for resource in real_resources)
    by_category = Counter(resource["category"] for resource in real_resources)
    by_type = Counter(relation["edge_type"] for relation in relation_list)
    by_severity = Counter(item["severity"] for item in findings)
    by_rule = Counter(item["rule_id"] for item in findings)
    crown_targets = sorted(address for address, resource in resource_map.items() if resource["is_crown_jewel"])
    return {
        "resources": {
            "total": len(real_resources),
            "by_provider": dict(sorted(by_provider.items())),
            "by_category": dict(sorted(by_category.items())),
            "public": sum(1 for resource in real_resources if resource["is_public"]),
            "crown_jewels": len(crown_targets),
            "linked_assets": sum(1 for resource in real_resources if resource["linked_asset_id"]),
            "synthetic": sum(1 for resource in resource_map.values() if resource["synthetic"]),
        },
        "relations": {
            "total": len(relation_list),
            "by_type": dict(sorted(by_type.items())),
        },
        "posture_findings": {
            "total": len(findings),
            "by_severity": dict(sorted(by_severity.items())),
            "by_rule": dict(sorted(by_rule.items())),
            "items": findings,
        },
        "attack_paths": {
            "total": len(paths),
            "entry_points": len(entries),
            "crown_jewel_targets": len(crown_targets),
            "shortest_length": min((path["length"] for path in paths), default=None),
        },
        "choke_points": choke_points,
    }


def simulate_cloud(
    resources: Iterable[Mapping[str, Any]],
    relations: Iterable[Mapping[str, Any]],
    *,
    entry_addresses: Iterable[str] | None = None,
    what_if_overrides: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    resource_map = _normalize_resources(resources)
    relation_list = _normalize_relations(relations, resource_map)
    controls = _normalize_controls(what_if_overrides)
    entries, ignored = _resolve_entries(resource_map, entry_addresses)
    findings = _detect_posture_findings_normalized(resource_map, relation_list)
    paths = _shortest_paths(resource_map, relation_list, entries)
    choke_points = _choke_points(resource_map, paths)
    edge_lookup = {
        (edge["source_address"], edge["target_address"], edge["edge_type"]): edge for edge in relation_list
    }
    blocked_by_control: Counter[str] = Counter()
    for path in paths:
        blocked_at: int | None = None
        blocked_by: list[str] = []
        for step in path["steps"]:
            edge = edge_lookup[(step["source_address"], step["target_address"], step["edge_type"])]
            source = resource_map[step["source_address"]]
            target = resource_map[step["target_address"]]
            blocking, detecting = _evaluate_control_rules(edge, source, target, controls)
            if blocked_at is None and blocking:
                blocked_at = step["index"]
                blocked_by = blocking
                step["status"] = "BLOCKED"
                step["blocked_by"] = blocking
                for control in blocking:
                    blocked_by_control[control] += 1
            elif blocked_at is not None:
                step["status"] = "NOT_REACHED"
            else:
                step["status"] = "EXPLOITED"
            if detecting and step["status"] != "NOT_REACHED":
                step["detected_by"] = sorted(set(step.get("detected_by", [])) | set(detecting))
        detected_steps = [step for step in path["steps"] if step.get("detected_by")]
        path["blocked"] = blocked_at is not None
        path["blocked_at_step"] = blocked_at
        path["blocked_by"] = blocked_by
        path["status"] = "BLOCKED" if blocked_at is not None else "EXPLOITED"
        path["detection_status"] = "DETECTED" if detected_steps else "NONE"
        path["alerted"] = bool(detected_steps)
    exploited = sum(1 for path in paths if path["status"] == "EXPLOITED")
    blocked = sum(1 for path in paths if path["status"] == "BLOCKED")
    detected = sum(1 for path in paths if path["detection_status"] == "DETECTED")
    return {
        "entry_addresses": entries,
        "ignored_entry_addresses": ignored,
        "controls": controls,
        "paths": paths,
        "attack_paths": paths,
        "choke_points": choke_points,
        "posture_findings": findings,
        "summary": {
            "paths_total": len(paths),
            "exploited": exploited,
            "blocked": blocked,
            "detected": detected,
            "blocked_by_control": dict(sorted(blocked_by_control.items())),
            "posture_findings_total": len(findings),
        },
    }
