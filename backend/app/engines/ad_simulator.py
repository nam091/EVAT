from __future__ import annotations

import hashlib
from collections import Counter, deque
from dataclasses import dataclass
from typing import Any, Callable, Iterable, Mapping

AD_CONTROLS = (
    "LAPS",
    "PAM_TIERING",
    "MFA",
    "EDR",
    "PROTECTED_USERS",
    "REVOKE_RISKY_ACL",
    "SIEM",
)
PREVENTIVE_CONTROLS = frozenset(AD_CONTROLS) - {"SIEM"}
RISKY_ACL_EDGE_TYPES = frozenset(
    {
        "GenericAll",
        "WriteDacl",
        "WriteOwner",
        "GenericWrite",
        "AddMember",
        "ForceChangePassword",
        "AllExtendedRights",
        "Owns",
    }
)
DCSYNC_EDGE_TYPES = frozenset({"GetChanges", "GetChangesAll", "GenericAll", "AllExtendedRights"})
DELEGATION_EDGE_TYPES = frozenset({"AllowedToDelegate", "AllowedToAct"})
NON_ESCALATION_EDGE_TYPES = frozenset({"Contains", "GpLink"})
SEVERITY_RANK = {"Critical": 0, "High": 1, "Medium": 2, "Low": 3}
_ALL_KINDS = frozenset({"USER", "GROUP", "COMPUTER", "GPO", "OU", "DOMAIN"})
_PRINCIPAL_KINDS = frozenset({"USER", "GROUP", "COMPUTER"})
EDGE_DIRECTION_SCHEMA: dict[str, tuple[frozenset[str], frozenset[str]]] = {
    "MemberOf": (_PRINCIPAL_KINDS, frozenset({"GROUP"})),
    "AdminTo": (_PRINCIPAL_KINDS, frozenset({"COMPUTER"})),
    "HasSession": (frozenset({"COMPUTER"}), frozenset({"USER"})),
    "CanRDP": (_PRINCIPAL_KINDS, frozenset({"COMPUTER"})),
    "CanPSRemote": (_PRINCIPAL_KINDS, frozenset({"COMPUTER"})),
    "ExecuteDCOM": (_PRINCIPAL_KINDS, frozenset({"COMPUTER"})),
    "GenericAll": (_PRINCIPAL_KINDS, _ALL_KINDS),
    "WriteDacl": (_PRINCIPAL_KINDS, _ALL_KINDS),
    "WriteOwner": (_PRINCIPAL_KINDS, _ALL_KINDS),
    "GenericWrite": (_PRINCIPAL_KINDS, _ALL_KINDS),
    "AddMember": (_PRINCIPAL_KINDS, frozenset({"GROUP"})),
    "ForceChangePassword": (_PRINCIPAL_KINDS, frozenset({"USER"})),
    "AllExtendedRights": (_PRINCIPAL_KINDS, _ALL_KINDS),
    "GetChanges": (_PRINCIPAL_KINDS, frozenset({"DOMAIN"})),
    "GetChangesAll": (_PRINCIPAL_KINDS, frozenset({"DOMAIN"})),
    "AllowedToDelegate": (frozenset({"USER", "COMPUTER"}), frozenset({"USER", "COMPUTER"})),
    "AllowedToAct": (_PRINCIPAL_KINDS, frozenset({"COMPUTER"})),
    "GpLink": (frozenset({"GPO"}), frozenset({"DOMAIN", "OU"})),
    "Contains": (frozenset({"DOMAIN", "OU"}), _ALL_KINDS),
    "Owns": (_PRINCIPAL_KINDS, _ALL_KINDS),
    "TrustedBy": (frozenset({"DOMAIN"}), frozenset({"DOMAIN"})),
}
DCSYNC_PAIR_EDGE_TYPES = frozenset({"GetChanges", "GetChangesAll"})
DCSYNC_BROAD_EDGE_TYPES = frozenset({"GenericAll", "AllExtendedRights"})
Predicate = Callable[[Mapping[str, Any]], bool]


@dataclass(frozen=True)
class ControlRule:
    control: str
    edge_types: frozenset[str] | None
    source_pred: Predicate | None
    target_pred: Predicate | None
    effect: str


def _kind_is(kind: str) -> Predicate:
    return lambda principal: str(principal.get("kind") or "") == kind


def _is_tier0(principal: Mapping[str, Any]) -> bool:
    return bool(principal.get("is_tier0"))


def _not_tier0(principal: Mapping[str, Any]) -> bool:
    return not bool(principal.get("is_tier0"))


def _laps_disabled_computer(principal: Mapping[str, Any]) -> bool:
    return str(principal.get("kind") or "") == "COMPUTER" and not bool(principal.get("laps_enabled"))


def _privileged_endpoint(principal: Mapping[str, Any]) -> bool:
    return bool(principal.get("is_tier0") or principal.get("admin_count"))


def _computer_not_tier0(principal: Mapping[str, Any]) -> bool:
    return str(principal.get("kind") or "") == "COMPUTER" and not bool(principal.get("is_tier0"))


def _tier0_user(principal: Mapping[str, Any]) -> bool:
    return str(principal.get("kind") or "") == "USER" and bool(principal.get("is_tier0"))


CONTROL_RULES: tuple[ControlRule, ...] = (
    ControlRule("LAPS", frozenset({"AdminTo"}), _kind_is("COMPUTER"), _laps_disabled_computer, "BLOCKED"),
    ControlRule("PAM_TIERING", RISKY_ACL_EDGE_TYPES, _not_tier0, _is_tier0, "BLOCKED"),
    ControlRule("PAM_TIERING", frozenset({"HasSession"}), _computer_not_tier0, _tier0_user, "BLOCKED"),
    ControlRule("MFA", frozenset({"CanRDP", "CanPSRemote"}), None, None, "BLOCKED"),
    ControlRule("MFA", frozenset({"HasSession"}), _not_tier0, None, "BLOCKED"),
    ControlRule("EDR", frozenset({"ExecuteDCOM", "CanPSRemote", "HasSession"}), None, None, "BLOCKED"),
    ControlRule("PROTECTED_USERS", DELEGATION_EDGE_TYPES, _privileged_endpoint, None, "BLOCKED"),
    ControlRule("PROTECTED_USERS", DELEGATION_EDGE_TYPES, None, _privileged_endpoint, "BLOCKED"),
    ControlRule("REVOKE_RISKY_ACL", RISKY_ACL_EDGE_TYPES, None, None, "BLOCKED"),
    ControlRule("SIEM", None, None, None, "DETECTED"),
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


def _normalize_principals(principals: Iterable[Mapping[str, Any]] | Mapping[str, Mapping[str, Any]]) -> dict[str, dict[str, Any]]:
    out: dict[str, dict[str, Any]] = {}
    source = principals.values() if isinstance(principals, Mapping) else principals
    for raw in source:
        object_id = str(raw.get("object_id") or raw.get("objectId") or "").strip()
        if not object_id:
            continue
        props = raw.get("properties") if isinstance(raw.get("properties"), Mapping) else {}
        kind = str(raw.get("kind") or "USER").strip().upper()
        is_dc = _as_bool(props.get("is_dc") or props.get("domain_controller") or props.get("isdomaincontroller")) or (
            str(props.get("device_type") or "").strip().lower() == "domain_controller"
        )
        admin_count = _as_bool(props.get("admin_count") or props.get("admincount"))
        high_value = _as_bool(props.get("high_value") or props.get("highvalue"))
        explicit_tier0 = _as_bool(
            raw.get("is_tier0")
            if "is_tier0" in raw
            else props.get("is_tier0")
            if "is_tier0" in props
            else props.get("istierzero")
            if "istierzero" in props
            else props.get("tier0")
        )
        is_tier0 = bool(
            explicit_tier0
            or high_value
            or kind == "DOMAIN"
            or (kind == "COMPUTER" and is_dc)
            or (kind == "GROUP" and admin_count)
        )
        out[object_id] = {
            "object_id": object_id,
            "kind": kind,
            "name": str(raw.get("name") or object_id),
            "domain": str(raw.get("domain") or ""),
            "enabled": _as_bool(raw.get("enabled"), default=True),
            "is_tier0": is_tier0,
            "properties": dict(props),
            "linked_asset_id": raw.get("linked_asset_id"),
            "has_spn": _as_bool(props.get("has_spn") or props.get("hasspn")),
            "dontreqpreauth": _as_bool(props.get("dontreqpreauth") or props.get("dont_req_preauth")),
            "unconstrained_delegation": _as_bool(
                props.get("unconstrained_delegation") or props.get("unconstraineddelegation")
            ),
            "constrained_delegation": _as_bool(
                props.get("constrained_delegation") or props.get("constraineddelegation")
            ),
            "rbcd": _as_bool(props.get("rbcd")),
            "pwd_never_expires": _as_bool(props.get("pwd_never_expires") or props.get("pwdneverexpires")),
            "admin_count": admin_count,
            "laps_enabled": _as_bool(props.get("laps_enabled") or props.get("haslaps")),
            "os_version": str(props.get("os_version") or props.get("os") or ""),
            "is_service_account": _as_bool(props.get("is_service_account") or props.get("service_account")),
            "is_dc": is_dc,
            "high_value": high_value,
        }
    return out


def _edge_direction_valid(
    edge: Mapping[str, Any],
    principals: Mapping[str, Mapping[str, Any]],
) -> bool:
    schema = EDGE_DIRECTION_SCHEMA.get(str(edge.get("edge_type") or ""))
    if schema is None:
        return False
    source = principals.get(str(edge.get("source_object_id") or ""))
    target = principals.get(str(edge.get("target_object_id") or ""))
    if not source or not target:
        return False
    return str(source.get("kind") or "") in schema[0] and str(target.get("kind") or "") in schema[1]


def _normalize_relations(
    relations: Iterable[Mapping[str, Any]],
    principals: Mapping[str, Mapping[str, Any]],
) -> list[dict[str, Any]]:
    seen: set[tuple[str, str, str]] = set()
    out: list[dict[str, Any]] = []
    for raw in relations:
        source = str(raw.get("source_object_id") or raw.get("source") or "").strip()
        target = str(raw.get("target_object_id") or raw.get("target") or "").strip()
        edge_type = str(raw.get("edge_type") or "").strip()
        if not source or not target or not edge_type or source == target:
            continue
        if source not in principals or target not in principals:
            continue
        key = (source, target, edge_type)
        if key in seen:
            continue
        seen.add(key)
        props = raw.get("properties") if isinstance(raw.get("properties"), Mapping) else {}
        default_acl = edge_type in {
            "GenericAll",
            "WriteDacl",
            "WriteOwner",
            "GenericWrite",
            "AddMember",
            "ForceChangePassword",
            "AllExtendedRights",
            "GetChanges",
            "GetChangesAll",
            "AllowedToDelegate",
            "AllowedToAct",
            "Owns",
        }
        edge = {
            "source_object_id": source,
            "target_object_id": target,
            "edge_type": edge_type,
            "is_acl": _as_bool(raw.get("is_acl"), default=default_acl),
            "properties": dict(props),
        }
        if not _edge_direction_valid(edge, principals):
            continue
        out.append(edge)
    out.sort(key=lambda item: (item["source_object_id"], item["target_object_id"], item["edge_type"]))
    return out


def _attack_edges(
    relations: Iterable[Mapping[str, Any]],
    principals: Mapping[str, Mapping[str, Any]],
) -> list[dict[str, Any]]:
    relation_list = list(relations)
    domain_edge_types: dict[tuple[str, str], set[str]] = {}
    for edge in relation_list:
        target = principals.get(edge["target_object_id"])
        if target and target.get("kind") == "DOMAIN" and edge["edge_type"] in DCSYNC_PAIR_EDGE_TYPES:
            domain_edge_types.setdefault((edge["source_object_id"], edge["target_object_id"]), set()).add(edge["edge_type"])
    out: list[dict[str, Any]] = []
    for edge in relation_list:
        edge_type = edge["edge_type"]
        if edge_type in NON_ESCALATION_EDGE_TYPES:
            continue
        if edge_type in DCSYNC_PAIR_EDGE_TYPES:
            target = principals.get(edge["target_object_id"])
            if not target or target.get("kind") != "DOMAIN":
                continue
            types = domain_edge_types.get((edge["source_object_id"], edge["target_object_id"]), set())
            if not DCSYNC_PAIR_EDGE_TYPES.issubset(types):
                continue
        out.append(edge)
    return out


def _principal_structural_key(principal: Mapping[str, Any]) -> tuple[Any, ...]:
    props = principal.get("properties") if isinstance(principal.get("properties"), Mapping) else {}
    return (
        str(principal.get("kind") or ""),
        bool(principal.get("is_tier0")),
        bool(principal.get("enabled")),
        bool(props.get("is_dc")),
        bool(props.get("high_value")),
        bool(props.get("admin_count")),
        bool(props.get("is_service_account")),
        bool(props.get("has_spn")),
        bool(props.get("dontreqpreauth")),
        bool(props.get("unconstrained_delegation")),
        bool(props.get("constrained_delegation")),
        bool(props.get("rbcd")),
        bool(props.get("laps_enabled")),
        str(props.get("os_version") or ""),
        str(props.get("department") or ""),
    )


def _adjacency(
    edges: Iterable[Mapping[str, Any]],
    principals: Mapping[str, Mapping[str, Any]] | None = None,
) -> dict[str, list[dict[str, Any]]]:
    adjacency: dict[str, list[dict[str, Any]]] = {}
    for edge in edges:
        adjacency.setdefault(edge["source_object_id"], []).append(edge)
    for source in adjacency:
        if principals is None:
            adjacency[source].sort(key=lambda item: (item["target_object_id"], item["edge_type"]))
        else:
            adjacency[source].sort(
                key=lambda item: (
                    _principal_structural_key(principals.get(item["target_object_id"], {})),
                    item["edge_type"],
                    item["target_object_id"],
                )
            )
    return adjacency


def _auto_entry_points(principals: Mapping[str, Mapping[str, Any]]) -> list[str]:
    users = sorted(
        object_id
        for object_id, principal in principals.items()
        if principal["kind"] == "USER" and principal["enabled"] and not principal["is_tier0"]
    )
    if users:
        return users
    computers = sorted(
        object_id
        for object_id, principal in principals.items()
        if principal["kind"] == "COMPUTER" and principal["enabled"] and not principal["is_tier0"]
    )
    if computers:
        return computers
    return sorted(
        object_id
        for object_id, principal in principals.items()
        if principal["enabled"] and not principal["is_tier0"]
    )


def _reachable_to_tier0(
    principals: Mapping[str, Mapping[str, Any]],
    edges: list[dict[str, Any]],
) -> set[str]:
    targets = {object_id for object_id, principal in principals.items() if principal["is_tier0"]}
    reverse: dict[str, list[str]] = {}
    for edge in edges:
        reverse.setdefault(edge["target_object_id"], []).append(edge["source_object_id"])
    seen = set(targets)
    queue = deque(sorted(targets))
    while queue:
        current = queue.popleft()
        for previous in reverse.get(current, []):
            if previous in seen:
                continue
            seen.add(previous)
            queue.append(previous)
    return seen


def _finding(
    rule_id: str,
    category: str,
    severity: str,
    title: str,
    description: str,
    principal: Mapping[str, Any] | None,
    target: Mapping[str, Any] | None,
    evidence: Mapping[str, Any],
    recommendation: str,
    *,
    dedupe_key: str = "",
) -> dict[str, Any]:
    principal_id = principal["object_id"] if principal else ""
    target_id = target["object_id"] if target else ""
    digest = hashlib.sha256(f"{rule_id}|{principal_id}|{target_id}|{dedupe_key}".encode("utf-8")).hexdigest()[:16]
    return {
        "finding_id": f"ad-{digest}",
        "rule_id": rule_id,
        "category": category,
        "severity": severity,
        "title": title,
        "description": description,
        "principal_object_id": principal_id or None,
        "principal_name": principal["name"] if principal else None,
        "target_object_id": target_id or None,
        "target_name": target["name"] if target else None,
        "evidence": dict(evidence),
        "recommendation": recommendation,
        "source": "AD_HYGIENE",
    }


def detect_hygiene_findings(
    principals: Iterable[Mapping[str, Any]],
    relations: Iterable[Mapping[str, Any]],
) -> list[dict[str, Any]]:
    principal_map = _normalize_principals(principals)
    relation_list = _normalize_relations(relations, principal_map)
    return _detect_hygiene_findings_normalized(principal_map, relation_list)


def _detect_hygiene_findings_normalized(
    principals: Mapping[str, Mapping[str, Any]],
    relations: list[dict[str, Any]],
) -> list[dict[str, Any]]:
    edges = _attack_edges(relations, principals)
    reachable = _reachable_to_tier0(principals, edges)
    findings: list[dict[str, Any]] = []

    edges_by_source: dict[str, list[dict[str, Any]]] = {}
    for edge in edges:
        edges_by_source.setdefault(edge["source_object_id"], []).append(edge)

    for object_id in sorted(principals):
        principal = principals[object_id]
        if principal["kind"] == "USER" and principal["enabled"]:
            if principal["has_spn"]:
                critical = principal["admin_count"] or object_id in reachable
                findings.append(
                    _finding(
                        "AD-KERBEROAST",
                        "Kerberoasting",
                        "Critical" if critical else "High",
                        "Kerberoastable service account",
                        f"Enabled user {principal['name']} has an SPN and can be targeted for offline ticket cracking.",
                        principal,
                        None,
                        {
                            "has_spn": True,
                            "admin_count": principal["admin_count"],
                            "can_reach_tier0": object_id in reachable,
                        },
                        "Use group-managed service accounts, rotate passwords, enforce AES and least privilege.",
                    )
                )
            if principal["dontreqpreauth"]:
                findings.append(
                    _finding(
                        "AD-ASREP_ROASTING",
                        "AS-REP Roasting",
                        "High",
                        "AS-REP roastable account",
                        f"Enabled user {principal['name']} does not require Kerberos pre-authentication.",
                        principal,
                        None,
                        {
                            "dontreqpreauth": True,
                            "admin_count": principal["admin_count"],
                            "can_reach_tier0": object_id in reachable,
                        },
                        "Require Kerberos pre-authentication for all user accounts.",
                    )
                )
        if principal["kind"] == "COMPUTER" and not principal["is_dc"] and principal["unconstrained_delegation"]:
            findings.append(
                _finding(
                    "AD-UNCONSTRAINED_DELEGATION",
                    "Delegation Abuse",
                    "Critical" if object_id in reachable else "High",
                    "Unconstrained delegation on non-DC computer",
                    f"Computer {principal['name']} is trusted for unconstrained delegation and is not a domain controller.",
                    principal,
                    None,
                    {
                        "unconstrained_delegation": True,
                        "is_dc": False,
                        "can_reach_tier0": object_id in reachable,
                    },
                    "Remove unconstrained delegation; use constrained delegation with protocol transition or RBCD.",
                )
            )

        if principal["kind"] != "COMPUTER" or not principal["is_dc"]:
            domain_edges = [
                edge
                for edge in edges_by_source.get(object_id, [])
                if principals[edge["target_object_id"]]["kind"] == "DOMAIN"
                and edge["edge_type"] in DCSYNC_EDGE_TYPES
            ]
            if domain_edges:
                edge_types = sorted({edge["edge_type"] for edge in domain_edges})
                has_both = {"GetChanges", "GetChangesAll"}.issubset(edge_types)
                has_broad = bool({"GenericAll", "AllExtendedRights"} & set(edge_types))
                if has_both or has_broad:
                    target = principals[domain_edges[0]["target_object_id"]]
                    findings.append(
                        _finding(
                            "AD-DCSYNC",
                            "DCSync",
                            "Critical",
                            "Unauthorized DCSync capability",
                            f"Non-DC principal {principal['name']} has replication rights over domain {target['name']}.",
                            principal,
                            target,
                            {"edge_types": edge_types, "target_domain": target["name"]},
                            "Remove GetChanges/GetChangesAll or broad ACLs from non-DC principals on the domain object.",
                        )
                    )

    for edge in edges:
        source = principals[edge["source_object_id"]]
        target = principals[edge["target_object_id"]]
        edge_type = edge["edge_type"]
        if edge_type in DELEGATION_EDGE_TYPES:
            if target["is_tier0"] or target["kind"] == "COMPUTER":
                rule_id = "AD-RBCD" if edge_type == "AllowedToAct" else "AD-DELEGATION_ABUSE"
                category = "RBCD" if edge_type == "AllowedToAct" else "Delegation Abuse"
                findings.append(
                    _finding(
                        rule_id,
                        category,
                        "Critical" if target["is_tier0"] else "High",
                        f"{edge_type} delegation toward privileged target",
                        f"{source['name']} can delegate to {target['name']} via {edge_type}.",
                        source,
                        target,
                        {
                            "edge_type": edge_type,
                            "target_is_tier0": target["is_tier0"],
                            "target_kind": target["kind"],
                        },
                        "Remove unnecessary delegation rights and restrict allowed-to-act principals.",
                        dedupe_key=edge_type,
                    )
                )
        if edge_type in RISKY_ACL_EDGE_TYPES and (target["is_tier0"] or edge["target_object_id"] in reachable):
            findings.append(
                _finding(
                    "AD-RISKY_ACL",
                    "ACL & Group Abuse",
                    "Critical" if target["is_tier0"] else "High",
                    "Risky ACL edge toward Tier-0",
                    f"{source['name']} has {edge_type} over {target['name']} on a path to Tier-0.",
                    source,
                    target,
                    {
                        "edge_type": edge_type,
                        "target_is_tier0": target["is_tier0"],
                        "target_can_reach_tier0": edge["target_object_id"] in reachable,
                    },
                    "Remove excessive ACL rights and enforce least privilege on Tier-0 objects.",
                    dedupe_key=edge_type,
                )
            )
        if edge_type == "HasSession" and source["kind"] == "COMPUTER" and not source["is_tier0"] and target["kind"] == "USER" and target["is_tier0"]:
            findings.append(
                _finding(
                    "AD-TIER0_SESSION",
                    "Tier-0 Hygiene",
                    "Critical",
                    "Tier-0 session on non-Tier-0 computer",
                    f"Tier-0 principal {target['name']} has a session on non-Tier-0 computer {source['name']}.",
                    target,
                    source,
                    {"edge_type": "HasSession", "source_is_tier0": False, "target_is_tier0": True},
                    "Restrict Tier-0 accounts to Tier-0 systems and privileged access workstations.",
                )
            )

    admin_to_by_computer: dict[str, list[str]] = {}
    for edge in edges:
        if edge["edge_type"] != "AdminTo":
            continue
        target = principals[edge["target_object_id"]]
        if target["kind"] != "COMPUTER" or target["is_dc"] or target["laps_enabled"]:
            continue
        admin_to_by_computer.setdefault(target["object_id"], []).append(edge["source_object_id"])
    for computer_id in sorted(admin_to_by_computer):
        computer = principals[computer_id]
        sources = sorted(set(admin_to_by_computer[computer_id]))
        findings.append(
            _finding(
                "AD-ADMINTO_NO_LAPS",
                "Tier-0 Hygiene & Lateral Movement",
                "High",
                "Shared local admin on computer without LAPS",
                f"{len(sources)} principal(s) have AdminTo on {computer['name']} while LAPS is disabled.",
                None,
                computer,
                {
                    "edge_type": "AdminTo",
                    "laps_enabled": False,
                    "admin_principals": sources,
                    "admin_principal_names": [principals[item]["name"] for item in sources],
                },
                "Enable LAPS and remove shared local administrator rights.",
                dedupe_key=",".join(sources),
            )
        )

    findings.sort(
        key=lambda item: (
            SEVERITY_RANK.get(item["severity"], 9),
            item["rule_id"],
            item["principal_object_id"] or "",
            item["target_object_id"] or "",
            item["finding_id"],
        )
    )
    return findings


def _resolve_entries(
    principals: Mapping[str, Mapping[str, Any]],
    entry_object_ids: Iterable[str] | None,
) -> tuple[list[str], list[str]]:
    if entry_object_ids is None:
        return _auto_entry_points(principals), []
    requested = sorted({str(item).strip() for item in entry_object_ids if str(item).strip()})
    if not requested:
        return _auto_entry_points(principals), []
    existing = [item for item in requested if item in principals]
    ignored = [item for item in requested if item not in principals]
    if not existing:
        raise ValueError("No matching entry_object_ids in this project")
    return existing, ignored


def _shortest_paths(
    principals: Mapping[str, Mapping[str, Any]],
    edges: list[dict[str, Any]],
    entries: list[str],
    *,
    max_paths: int = 1000,
) -> list[dict[str, Any]]:
    targets = sorted(object_id for object_id, principal in principals.items() if principal["is_tier0"])
    if not targets:
        return []
    target_set = set(targets)
    adjacency = _adjacency(edges, principals)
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
            if principals.get(current, {}).get("is_tier0"):
                continue
            for edge in adjacency.get(current, []):
                nxt = edge["target_object_id"]
                if nxt in seen:
                    continue
                seen.add(nxt)
                parent[nxt] = (current, edge)
                if nxt in target_set:
                    found_targets.append(nxt)
                    continue
                queue.append(nxt)
        for target in sorted(found_targets):
            steps_rev: list[dict[str, Any]] = []
            node = target
            while node != entry:
                previous, edge = parent[node]
                steps_rev.append(edge)
                node = previous
            steps = list(reversed(steps_rev))
            nodes = [entry] + [step["target_object_id"] for step in steps]
            paths.append(
                {
                    "id": f"{entry}->{target}",
                    "entry_object_id": entry,
                    "entry_name": principals[entry]["name"],
                    "target_object_id": target,
                    "target_name": principals[target]["name"],
                    "length": len(steps),
                    "nodes": nodes,
                    "steps": [
                        {
                            "index": index,
                            "source_object_id": step["source_object_id"],
                            "target_object_id": step["target_object_id"],
                            "edge_type": step["edge_type"],
                            "is_acl": step["is_acl"],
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
                return sorted(paths, key=lambda item: (item["length"], item["entry_object_id"], item["target_object_id"]))
    paths.sort(key=lambda item: (item["length"], item["entry_object_id"], item["target_object_id"]))
    return paths


def _choke_points(
    principals: Mapping[str, Mapping[str, Any]],
    paths: list[dict[str, Any]],
    *,
    limit: int = 10,
) -> list[dict[str, Any]]:
    node_counts: Counter[str] = Counter()
    node_paths: dict[str, list[str]] = {}
    edge_counts: Counter[tuple[str, str, str]] = Counter()
    edge_paths: dict[tuple[str, str, str], list[str]] = {}
    for path in paths:
        entry = path["entry_object_id"]
        target = path["target_object_id"]
        for node in path["nodes"]:
            if node in (entry, target):
                continue
            node_counts[node] += 1
            node_paths.setdefault(node, []).append(path["id"])
        for step in path["steps"]:
            key = (step["source_object_id"], step["target_object_id"], step["edge_type"])
            edge_counts[key] += 1
            edge_paths.setdefault(key, []).append(path["id"])
    items: list[dict[str, Any]] = []
    for node, count in node_counts.items():
        principal = principals[node]
        items.append(
            {
                "kind": "NODE",
                "object_id": node,
                "name": principal["name"],
                "principal_kind": principal["kind"],
                "is_tier0": principal["is_tier0"],
                "path_count": count,
                "path_ids": sorted(node_paths[node]),
            }
        )
    for (source, target, edge_type), count in edge_counts.items():
        items.append(
            {
                "kind": "EDGE",
                "source_object_id": source,
                "target_object_id": target,
                "edge_type": edge_type,
                "source_name": principals[source]["name"],
                "target_name": principals[target]["name"],
                "path_count": count,
                "path_ids": sorted(edge_paths[(source, target, edge_type)]),
            }
        )
    items.sort(
        key=lambda item: (
            -item["path_count"],
            item["kind"],
            str(item.get("principal_kind") or ""),
            bool(item.get("is_tier0")),
            str(item.get("edge_type") or ""),
        )
    )
    return items[:limit]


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


def _blocking_controls(
    edge: Mapping[str, Any],
    source: Mapping[str, Any],
    target: Mapping[str, Any],
    controls: Mapping[str, bool],
) -> list[str]:
    blocked, _ = _evaluate_control_rules(edge, source, target, controls)
    return blocked


def _normalize_controls(what_if_overrides: Mapping[str, Any] | None) -> dict[str, bool]:
    controls = {name: False for name in AD_CONTROLS}
    for key, value in (what_if_overrides or {}).items():
        name = str(key).strip().upper()
        if name not in controls:
            raise ValueError(f"Unknown AD control: {key}")
        controls[name] = bool(value)
    return controls


def summarize_ad(
    principals: Iterable[Mapping[str, Any]],
    relations: Iterable[Mapping[str, Any]],
) -> dict[str, Any]:
    principal_map = _normalize_principals(principals)
    relation_list = _normalize_relations(relations, principal_map)
    edges = _attack_edges(relation_list, principal_map)
    findings = _detect_hygiene_findings_normalized(principal_map, relation_list)
    entries = _auto_entry_points(principal_map)
    paths = _shortest_paths(principal_map, edges, entries)
    choke_points = _choke_points(principal_map, paths)
    by_kind = Counter(principal["kind"] for principal in principal_map.values())
    by_type = Counter(relation["edge_type"] for relation in relation_list)
    by_severity = Counter(item["severity"] for item in findings)
    by_rule = Counter(item["rule_id"] for item in findings)
    tier0_targets = sorted(object_id for object_id, principal in principal_map.items() if principal["is_tier0"])
    return {
        "principals": {
            "total": len(principal_map),
            "by_kind": dict(sorted(by_kind.items())),
            "enabled": sum(1 for principal in principal_map.values() if principal["enabled"]),
            "disabled": sum(1 for principal in principal_map.values() if not principal["enabled"]),
            "tier0": len(tier0_targets),
            "linked_assets": sum(1 for principal in principal_map.values() if principal["linked_asset_id"]),
        },
        "relations": {
            "total": len(relation_list),
            "by_type": dict(sorted(by_type.items())),
            "acl": sum(1 for relation in relation_list if relation["is_acl"]),
        },
        "hygiene_findings": {
            "total": len(findings),
            "by_severity": dict(sorted(by_severity.items())),
            "by_rule": dict(sorted(by_rule.items())),
            "items": findings,
        },
        "attack_paths": {
            "total": len(paths),
            "entry_points": len(entries),
            "tier0_targets": len(tier0_targets),
            "shortest_length": min((path["length"] for path in paths), default=None),
        },
        "choke_points": choke_points,
    }


def simulate_ad(
    principals: Iterable[Mapping[str, Any]],
    relations: Iterable[Mapping[str, Any]],
    *,
    entry_object_ids: Iterable[str] | None = None,
    what_if_overrides: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    principal_map = _normalize_principals(principals)
    relation_list = _normalize_relations(relations, principal_map)
    edges = _attack_edges(relation_list, principal_map)
    controls = _normalize_controls(what_if_overrides)
    entries, ignored = _resolve_entries(principal_map, entry_object_ids)
    findings = _detect_hygiene_findings_normalized(principal_map, relation_list)
    paths = _shortest_paths(principal_map, edges, entries)
    choke_points = _choke_points(principal_map, paths)
    edge_lookup = {
        (edge["source_object_id"], edge["target_object_id"], edge["edge_type"]): edge for edge in edges
    }
    blocked_by_control: Counter[str] = Counter()
    for path in paths:
        blocked_at: int | None = None
        blocked_by: list[str] = []
        for step in path["steps"]:
            edge = edge_lookup[(step["source_object_id"], step["target_object_id"], step["edge_type"])]
            source = principal_map[step["source_object_id"]]
            target = principal_map[step["target_object_id"]]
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
        "entry_object_ids": entries,
        "ignored_entry_object_ids": ignored,
        "controls": controls,
        "paths": paths,
        "attack_paths": paths,
        "choke_points": choke_points,
        "hygiene_findings": findings,
        "summary": {
            "paths_total": len(paths),
            "exploited": exploited,
            "blocked": blocked,
            "detected": detected,
            "blocked_by_control": dict(sorted(blocked_by_control.items())),
            "hygiene_findings_total": len(findings),
        },
    }
