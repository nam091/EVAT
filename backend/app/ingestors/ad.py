from __future__ import annotations

import json
import re
from collections import defaultdict
from typing import Any

from app.core.errors import ApiError
from app.engines.sanitizer import REDACTED, is_zip_payload, safe_read_zip
from app.engines.stride import evidence_hint_for, map_rule_stride
from app.services.graph_store import IngestWriter

PRIVILEGED_RIDS = {"-512", "-519", "-518", "-544", "-549", "-550", "-551", "-552", "-553", "-516"}
PRIVILEGED_GROUP_NAMES = {
    "domain admins",
    "enterprise admins",
    "schema admins",
    "administrators",
    "account operators",
    "backup operators",
    "server operators",
    "print operators",
    "group policy creator owners",
}
DC_GROUP_RID = "-516"
ACE_KIND_MAP = {
    "GenericAll": "GENERIC_ALL",
    "WriteDacl": "WRITE_DACL",
    "GenericWrite": "GENERIC_WRITE",
    "ForceChangePassword": "FORCE_CHANGE_PASSWORD",
    "AllExtendedRights": "FORCE_CHANGE_PASSWORD",
}
CLEARTEXT_DESC_RE = re.compile(r"(?:password|passwd|pwd|pass|mật\s*khẩu)\s*[:=\-]\s*(\S+)", re.IGNORECASE)


def _props(entry: dict[str, Any]) -> dict[str, Any]:
    props = entry.get("Properties")
    return props if isinstance(props, dict) else {}


def _pget(props: dict[str, Any], *names: str, default: Any = None) -> Any:
    lowered = {str(k).lower(): v for k, v in props.items()}
    for name in names:
        if name.lower() in lowered and lowered[name.lower()] is not None:
            return lowered[name.lower()]
    return default


def _sid_of(entry: Any) -> str | None:
    if isinstance(entry, str):
        return entry if entry.upper().startswith("S-1-") else None
    if isinstance(entry, dict):
        for key in ("ObjectIdentifier", "objectid", "SID", "sid", "MemberId", "PrincipalSID", "ComputerSID", "UserSID"):
            value = entry.get(key)
            if isinstance(value, str) and value.upper().startswith("S-1-"):
                return value
        inner = entry.get("Member") or entry.get("Principal") or entry.get("Computer") or entry.get("User")
        if inner is not None:
            return _sid_of(inner)
    return None


def _as_list(value: Any) -> list[Any]:
    if value is None:
        return []
    if isinstance(value, list):
        return value
    return [value]


def _domain_from_name(name: str) -> str:
    if "@" in name:
        return name.split("@", 1)[1].upper()
    if "\\" in name:
        return name.split("\\", 1)[0].upper()
    return ""


def _short_name(name: str) -> str:
    token = name.split("@", 1)[0]
    if "\\" in token:
        token = token.split("\\", 1)[-1]
    return token


def _redact_description(description: str) -> str:
    if not description:
        return ""
    return CLEARTEXT_DESC_RE.sub(lambda m: m.group(0).replace(m.group(1), REDACTED), description)


def _load_bloodhound(data: bytes, filename: str) -> dict[str, list[dict[str, Any]]]:
    if not data or not data.strip():
        raise ApiError(422, "EMPTY_FILE", "Tệp BloodHound rỗng, không có dữ liệu để nạp.")
    buckets: dict[str, list[dict[str, Any]]] = {"users": [], "groups": [], "computers": [], "domains": [], "ous": []}

    def add_bucket(key: str, payload: Any) -> bool:
        if key not in buckets:
            return False
        if isinstance(payload, dict) and isinstance(payload.get("data"), list):
            payload = payload["data"]
        if not isinstance(payload, list):
            return False
        items = [item for item in payload if isinstance(item, dict)]
        buckets[key].extend(items)
        return bool(items)

    def classify_key(name: str) -> str | None:
        lowered = name.lower()
        for key in ("users", "groups", "computers", "domains", "ous"):
            if lowered == f"{key}.json" or lowered == f"{key}.jsonl" or lowered.endswith(f"/{key}.json"):
                return key
        return None

    lower = filename.lower()
    if is_zip_payload(data, filename):
        entries = safe_read_zip(data, filename)
        recognized = False
        for name, payload in entries:
            base = name.rsplit("/", 1)[-1].lower()
            key = classify_key(base)
            if key is None or not base.endswith(".json"):
                continue
            try:
                parsed = json.loads(payload.decode("utf-8", errors="replace"))
            except json.JSONDecodeError as exc:
                raise ApiError(422, "INVALID_JSON", f"Tệp {name} trong gói BloodHound không phải JSON hợp lệ.") from exc
            if add_bucket(key, parsed):
                recognized = True
        if not recognized:
            raise ApiError(422, "INVALID_BLOODHOUND", "Gói ZIP không chứa tệp BloodHound hợp lệ (users/groups/computers/domains/ous .json).")
        return buckets

    try:
        parsed = json.loads(data.decode("utf-8", errors="replace"))
    except json.JSONDecodeError as exc:
        raise ApiError(422, "INVALID_JSON", "Không thể phân tích tệp JSON BloodHound.") from exc

    if isinstance(parsed, dict):
        recognized = False
        source = parsed.get("data") if isinstance(parsed.get("data"), dict) else parsed
        for key in ("users", "groups", "computers", "domains", "ous"):
            if key in source:
                recognized = add_bucket(key, source[key]) or recognized
        if recognized:
            return buckets
        raise ApiError(422, "INVALID_BLOODHOUND", "Tệp JSON không chứa khóa BloodHound hợp lệ (users/groups/computers/domains/ous).")
    if isinstance(parsed, list) and parsed:
        key = classify_key(lower)
        if key is None:
            sample = next((item for item in parsed if isinstance(item, dict)), {})
            if "Members" in sample and "Properties" in sample:
                key = "groups"
            elif "LocalAdmins" in sample or "Sessions" in sample:
                key = "computers"
            elif "serviceprincipalnames" in json.dumps(_props(sample)).lower():
                key = "users"
        if key is not None and add_bucket(key, parsed):
            return buckets
    raise ApiError(422, "INVALID_BLOODHOUND", "Không nhận diện được dữ liệu BloodHound (cần users/groups/computers/domains).")


def _add_ad_finding(
    writer: IngestWriter,
    *,
    asset_key: str,
    rule_code: str,
    suffix: str,
    title: str,
    description: str,
    recommendation: str,
    severity: str,
    flags: dict[str, Any],
    evidence: dict[str, Any],
) -> None:
    writer.upsert_finding(
        {
            "source_domain": "AD",
            "vuln_id": f"{rule_code}:{suffix}",
            "cve": None,
            "cwe": [],
            "title": title,
            "description": description,
            "recommendation": recommendation,
            "severity": severity,
            "stride_labels": map_rule_stride(rule_code),
            "stride_unmapped": not map_rule_stride(rule_code),
            "structured_flags": flags,
            "evidence": evidence,
            "required_evidence_hint": evidence_hint_for("AD", rule_code),
        },
        asset_key,
    )


def ingest_ad(writer: IngestWriter, data: bytes, filename: str) -> dict[str, Any]:
    buckets = _load_bloodhound(data, filename)
    writer.batch.source_mode = "BLOODHOUND"
    total_objects = sum(len(v) for v in buckets.values())
    if total_objects == 0:
        raise ApiError(422, "INVALID_BLOODHOUND", "Dữ liệu BloodHound không chứa đối tượng nào.")

    # Domain resolution
    domain_sids: dict[str, str] = {}
    default_domain = ""
    for domain in buckets["domains"]:
        props = _props(domain)
        name = str(_pget(props, "name", default="") or "").upper()
        sid = str(_pget(props, "domainsid", "objectid", default="") or domain.get("ObjectIdentifier") or "")
        if not name:
            continue
        default_domain = default_domain or name
        if sid:
            domain_sids[sid] = name

    def resolve_domain(props: dict[str, Any], fallback_name: str = "") -> str:
        domain = str(_pget(props, "domain", default="") or "").upper()
        if domain:
            return domain
        from_name = _domain_from_name(fallback_name)
        return from_name or default_domain or "DOMAIN"

    # Node bookkeeping
    sid_to_key: dict[str, str] = {}
    sid_to_kind: dict[str, str] = {}
    objects_by_kind: dict[str, list[dict[str, Any]]] = defaultdict(list)
    domain_node_by_name: dict[str, str] = {}

    for domain in buckets["domains"]:
        props = _props(domain)
        name = str(_pget(props, "name", default="") or "").upper()
        sid = str(_pget(props, "domainsid", "objectid", default="") or domain.get("ObjectIdentifier") or "")
        if not name:
            continue
        domain_node_by_name[name] = name
        sid_to_key[sid] = f"ad:domain:{name.lower()}"
        sid_to_kind[sid] = "DOMAIN"

    def ensure_domain(domain_name: str) -> str:
        if domain_name in domain_node_by_name:
            return f"ad:domain:{domain_name.lower()}"
        domain_node_by_name[domain_name] = domain_name
        return writer.upsert_node(
            {
                "node_key": f"ad:domain:{domain_name.lower()}",
                "layer": "AD",
                "kind": "DOMAIN",
                "name": domain_name,
                "role_tech": "Domain",
                "zone": domain_name,
                "trust_boundary": domain_name,
                "machine_segregation": "NONE",
                "source_domain": "AD",
                "attributes": {
                    "identifiers": [{"type": "name", "value": domain_name.lower()}],
                    "domain": domain_name,
                    "is_crown_jewel": True,
                    "crown_jewel_reason": "Tier-0 Domain (AD)",
                },
            }
        )

    for domain in buckets["domains"]:
        props = _props(domain)
        name = str(_pget(props, "name", default="") or "").upper()
        if not name:
            continue
        sid = str(_pget(props, "domainsid", "objectid", default="") or domain.get("ObjectIdentifier") or "")
        identifiers = [{"type": "name", "value": name.lower()}]
        if sid:
            identifiers.append({"type": "sid", "value": sid})
        key = writer.upsert_node(
            {
                "node_key": f"ad:domain:{name.lower()}",
                "layer": "AD",
                "kind": "DOMAIN",
                "name": name,
                "role_tech": "Domain",
                "zone": name,
                "trust_boundary": name,
                "machine_segregation": "NONE",
                "source_domain": "AD",
                "attributes": {
                    "identifiers": identifiers,
                    "domain": name,
                    "sid": sid or None,
                    "functional_level": _pget(props, "functional_level", "functionallevel"),
                    "is_crown_jewel": True,
                    "crown_jewel_reason": "Tier-0 Domain (AD)",
                },
            }
        )
        domain_node_by_name[name] = key
        if sid:
            sid_to_key[sid] = key

    # Users
    for user in buckets["users"]:
        props = _props(user)
        sid = _sid_of(user)
        if not sid:
            continue
        name = str(_pget(props, "name", default="") or _short_name(str(user.get("ObjectIdentifier") or "")))
        domain = resolve_domain(props, name)
        enabled = _pget(props, "enabled", default=True) is not False
        spns = [str(s) for s in _as_list(_pget(props, "serviceprincipalnames", default=[])) if s]
        dontreqpreauth = bool(_pget(props, "dontreqpreauth", default=False))
        pwdlastset = _pget(props, "pwdlastset", default=None)
        pwdneverexpires = bool(_pget(props, "pwdneverexpires", "passwordneverexpires", default=False)) or pwdlastset == 0
        pwdnotreqd = bool(_pget(props, "pwdnotreqd", "passwordnotrequired", default=False))
        admincount = bool(_pget(props, "admincount", default=False))
        description = _redact_description(str(_pget(props, "description", default="") or ""))
        unconstrained = bool(_pget(props, "unconstraineddelegation", "trustedfordelegation", default=False))
        allowed_to_delegate = [s for s in (_sid_of(x) for x in _as_list(user.get("AllowedToDelegate"))) if s]
        trusted_to_auth = bool(user.get("TrustedToAuthForDelegation") or _pget(props, "trustedtoauthfordelegation", default=False))
        display = _short_name(name)
        key = writer.upsert_node(
            {
                "node_key": f"ad:user:{sid}",
                "layer": "AD",
                "kind": "USER",
                "name": display,
                "role_tech": "AD User",
                "zone": domain,
                "trust_boundary": domain,
                "machine_segregation": "NONE",
                "source_domain": "AD",
                "attributes": {
                    "identifiers": [{"type": "sid", "value": sid}],
                    "sid": sid,
                    "domain": domain,
                    "sam": display,
                    "enabled": enabled,
                    "spn": spns,
                    "kerberoastable": bool(spns) and enabled,
                    "dontreqpreauth": dontreqpreauth,
                    "asrep_roastable": dontreqpreauth and enabled,
                    "pwdlastset": pwdlastset,
                    "pwdneverexpires": pwdneverexpires,
                    "pwdnotreqd": pwdnotreqd,
                    "admincount": admincount,
                    "description": description,
                    "unconstrained_delegation": unconstrained,
                    "constrained_delegation": bool(allowed_to_delegate),
                    "trusted_to_auth": trusted_to_auth,
                },
            }
        )
        sid_to_key[sid] = key
        sid_to_kind[sid] = "USER"
        objects_by_kind["users"].append({"sid": sid, "key": key, "name": display, "domain": domain, "props": props, "raw": user, "enabled": enabled, "spns": spns, "dontreqpreauth": dontreqpreauth, "pwdneverexpires": pwdneverexpires, "pwdnotreqd": pwdnotreqd, "admincount": admincount, "description": description, "unconstrained": unconstrained, "allowed_to_delegate": allowed_to_delegate, "trusted_to_auth": trusted_to_auth})

    # Groups
    for group in buckets["groups"]:
        props = _props(group)
        sid = _sid_of(group)
        if not sid:
            continue
        name = str(_pget(props, "name", default="") or _short_name(str(group.get("ObjectIdentifier") or "")))
        domain = resolve_domain(props, name)
        short = _short_name(name)
        privileged = any(sid.endswith(rid) for rid in PRIVILEGED_RIDS) or short.lower() in PRIVILEGED_GROUP_NAMES
        members = [s for s in (_sid_of(m) for m in _as_list(group.get("Members"))) if s]
        key = writer.upsert_node(
            {
                "node_key": f"ad:group:{sid}",
                "layer": "AD",
                "kind": "GROUP",
                "name": short,
                "role_tech": "AD Group",
                "zone": domain,
                "trust_boundary": domain,
                "machine_segregation": "NONE",
                "source_domain": "AD",
                "attributes": {
                    "identifiers": [{"type": "sid", "value": sid}],
                    "sid": sid,
                    "domain": domain,
                    "description": str(_pget(props, "description", default="") or ""),
                    "is_privileged_group": privileged,
                    "is_domain_controllers": sid.endswith(DC_GROUP_RID),
                    "member_sids": members,
                },
            }
        )
        sid_to_key[sid] = key
        sid_to_kind[sid] = "GROUP"
        objects_by_kind["groups"].append({"sid": sid, "key": key, "name": short, "domain": domain, "privileged": privileged, "is_dc_group": sid.endswith(DC_GROUP_RID), "members": members, "raw": group})

    # Computers
    for computer in buckets["computers"]:
        props = _props(computer)
        sid = _sid_of(computer)
        if not sid:
            continue
        full_name = str(_pget(props, "name", default="") or _short_name(str(computer.get("ObjectIdentifier") or "")))
        domain = resolve_domain(props, full_name)
        display = _short_name(full_name)
        short = display.split(".", 1)[0].lower()
        enabled = _pget(props, "enabled", default=True) is not False
        os_name = str(_pget(props, "operatingsystem", "os", default="") or "")
        unconstrained = bool(_pget(props, "unconstraineddelegation", "trustedfordelegation", default=False))
        allowed_to_delegate = [s for s in (_sid_of(x) for x in _as_list(computer.get("AllowedToDelegate"))) if s]
        identifiers = [{"type": "sid", "value": sid}, {"type": "hostname", "value": short}]
        if display:
            identifiers.append({"type": "fqdn", "value": display.lower()})
            if "." not in display and domain:
                identifiers.append({"type": "fqdn", "value": f"{short}.{domain.lower()}"})
        key = writer.upsert_node(
            {
                "node_key": f"ad:computer:{sid}",
                "layer": "AD",
                "kind": "COMPUTER",
                "name": display.split(".", 1)[0] or short,
                "role_tech": "AD Computer",
                "zone": domain,
                "trust_boundary": domain,
                "machine_segregation": "NONE",
                "source_domain": "AD",
                "attributes": {
                    "identifiers": identifiers,
                    "sid": sid,
                    "domain": domain,
                    "hostname": short,
                    "fqdn": full_name.lower() if full_name else None,
                    "os": os_name,
                    "enabled": enabled,
                    "unconstrained_delegation": unconstrained,
                    "constrained_delegation": bool(allowed_to_delegate),
                },
            }
        )
        sid_to_key[sid] = key
        sid_to_kind[sid] = "COMPUTER"
        objects_by_kind["computers"].append({"sid": sid, "key": key, "name": full_name or short, "short": short, "domain": domain, "os": os_name, "enabled": enabled, "raw": computer, "unconstrained": unconstrained, "allowed_to_delegate": allowed_to_delegate})

    # OU nodes (lightweight)
    for ou in buckets["ous"]:
        props = _props(ou)
        sid = _sid_of(ou)
        if not sid:
            continue
        name = str(_pget(props, "name", default="") or _short_name(str(ou.get("ObjectIdentifier") or "")))
        domain = resolve_domain(props, name)
        key = writer.upsert_node(
            {
                "node_key": f"ad:ou:{sid}",
                "layer": "AD",
                "kind": "OU",
                "name": _short_name(name),
                "role_tech": "AD OU",
                "zone": domain,
                "trust_boundary": domain,
                "machine_segregation": "NONE",
                "source_domain": "AD",
                "attributes": {"identifiers": [{"type": "sid", "value": sid}], "sid": sid, "domain": domain},
            }
        )
        sid_to_key[sid] = key
        sid_to_kind[sid] = "OU"

    # Domain nodes not declared explicitly but referenced by objects
    for obj in objects_by_kind["users"] + objects_by_kind["groups"] + objects_by_kind["computers"]:
        ensure_domain(obj["domain"])

    # Edges: membership
    member_of: dict[str, set[str]] = defaultdict(set)
    for group in objects_by_kind["groups"]:
        for member_sid in group["members"]:
            member_key = sid_to_key.get(member_sid)
            if member_key:
                writer.upsert_edge(
                    {
                        "source_key": member_key,
                        "target_key": group["key"],
                        "layer": "AD",
                        "kind": "MEMBER_OF",
                        "label": "Thành viên nhóm",
                        "provenance": "OBSERVED",
                        "attributes": {"group": group["name"]},
                    }
                )
                member_of[member_sid].add(group["sid"])

    # Transitive privileged membership (depth <= 5)
    def groups_for(sid: str) -> set[str]:
        seen: set[str] = set()
        stack = list(member_of.get(sid, set()))
        while stack:
            current = stack.pop()
            if current in seen:
                continue
            seen.add(current)
            stack.extend(member_of.get(current, set()))
        return seen

    privileged_group_sids = {g["sid"] for g in objects_by_kind["groups"] if g["privileged"]}
    dc_group_sids = {g["sid"] for g in objects_by_kind["groups"] if g["is_dc_group"]}
    domain_controllers: set[str] = set()
    for computer in objects_by_kind["computers"]:
        memberships = groups_for(computer["sid"])
        is_dc = bool(memberships & dc_group_sids)
        computer["is_dc"] = is_dc
        if is_dc:
            domain_controllers.add(computer["sid"])
            node = writer.get_node(computer["key"])
            if node is not None:
                attrs = dict(node.attributes or {})
                attrs["is_domain_controller"] = True
                attrs["is_crown_jewel"] = True
                attrs["crown_jewel_reason"] = "Tier-0 Domain Controller"
                node.attributes = attrs
                node.role_tech = "Domain Controller"
        memberships_priv = memberships & privileged_group_sids
        if memberships_priv:
            node = writer.get_node(computer["key"])
            if node is not None:
                attrs = dict(node.attributes or {})
                attrs["privileged"] = True
                attrs["privileged_groups"] = sorted(g for g in (next((x["name"] for x in objects_by_kind["groups"] if x["sid"] == sid), sid) for sid in memberships_priv))
                node.attributes = attrs
            computer["privileged"] = True
        else:
            computer["privileged"] = False
        if computer["enabled"] and computer["is_dc"]:
            domain_key = writer.upsert_node(
                {
                    "node_key": f"ad:domain:{computer['domain'].lower()}",
                    "layer": "AD",
                    "kind": "DOMAIN",
                    "name": computer["domain"],
                    "role_tech": "Domain",
                    "zone": computer["domain"],
                    "trust_boundary": computer["domain"],
                    "machine_segregation": "NONE",
                    "source_domain": "AD",
                    "attributes": {"identifiers": [{"type": "name", "value": computer["domain"].lower()}], "domain": computer["domain"], "is_crown_jewel": True, "crown_jewel_reason": "Tier-0 Domain (AD)"},
                }
            )
            writer.upsert_edge(
                {
                    "source_key": computer["key"],
                    "target_key": domain_key,
                    "layer": "AD",
                    "kind": "JOINED_DOMAIN",
                    "label": "Domain Controller",
                    "provenance": "OBSERVED",
                    "attributes": {"role": "domain_controller"},
                }
            )

    # User privileged membership + findings
    for user in objects_by_kind["users"]:
        memberships = groups_for(user["sid"])
        priv = memberships & privileged_group_sids
        group_names = sorted(g["name"] for g in objects_by_kind["groups"] if g["sid"] in memberships)
        priv_names = sorted(g["name"] for g in objects_by_kind["groups"] if g["sid"] in priv)
        user["privileged"] = bool(priv)
        user["privileged_groups"] = priv_names
        node = writer.get_node(user["key"])
        if node is not None:
            attrs = dict(node.attributes or {})
            attrs["privileged"] = bool(priv)
            attrs["privileged_groups"] = priv_names
            attrs["groups"] = group_names
            node.attributes = attrs

        base_evidence = {
            "sid": user["sid"],
            "sam": user["name"],
            "domain": user["domain"],
            "enabled": user["enabled"],
            "privileged_groups": priv_names,
        }
        if user["enabled"] and user["spns"]:
            _add_ad_finding(
                writer,
                asset_key=user["key"],
                rule_code="EVAT-AD-001",
                suffix="kerberoastable",
                title="Tài khoản có SPN — có thể bị Kerberoast",
                description=f"Tài khoản {user['domain']}\\{user['name']} có {len(user['spns'])} ServicePrincipalName và đang bật, cho phép kẻ tấn công xin vé dịch vụ và bẻ khóa offline.",
                recommendation="Chuyển sang Group Managed Service Account (gMSA), dùng mật khẩu dài/ngẫu nhiên và hạn chế quyền của tài khoản dịch vụ.",
                severity="HIGH",
                flags={"privileged": bool(priv)},
                evidence={**base_evidence, "spn_count": len(user["spns"])},
            )
        if user["enabled"] and user["dontreqpreauth"]:
            _add_ad_finding(
                writer,
                asset_key=user["key"],
                rule_code="EVAT-AD-002",
                suffix="asrep",
                title="Tài khoản bật AS-REP Roasting (không yêu cầu pre-auth)",
                description=f"Tài khoản {user['domain']}\\{user['name']} đặt DontReqPreAuth, cho phép lấy hash AS-REP mà không cần xác thực trước.",
                recommendation="Tắt tùy chọn 'Do not require Kerberos preauthentication' cho tài khoản.",
                severity="HIGH",
                flags={"privileged": bool(priv)},
                evidence=base_evidence,
            )
        if user["enabled"] and (user["pwdneverexpires"] or user["pwdnotreqd"]):
            _add_ad_finding(
                writer,
                asset_key=user["key"],
                rule_code="EVAT-AD-003" if user["pwdneverexpires"] else "EVAT-AD-010",
                suffix="password-policy",
                title="Chính sách mật khẩu yếu (không hết hạn/không bắt buộc)",
                description=f"Tài khoản {user['domain']}\\{user['name']} có mật khẩu không hết hạn hoặc không bị yêu cầu.",
                recommendation="Bật yêu cầu đổi mật khẩu định kỳ theo chính sách, ưu tiên tài khoản dịch vụ dùng gMSA.",
                severity="MEDIUM",
                flags={},
                evidence={**base_evidence, "pwd_last_set": user["props"].get("pwdlastset"), "pwd_not_req": user["pwdnotreqd"]},
            )
        if user["enabled"] and priv:
            _add_ad_finding(
                writer,
                asset_key=user["key"],
                rule_code="EVAT-AD-004",
                suffix="privileged-member",
                title="Tài khoản thuộc nhóm đặc quyền",
                description=f"Tài khoản {user['domain']}\\{user['name']} là thành viên nhóm đặc quyền: {', '.join(priv_names)}.",
                recommendation="Rà soát thành viên nhóm đặc quyền, áp dụng mô hình Tier-0, tài khoản quản trị riêng và MFA.",
                severity="HIGH",
                flags={"privileged": True},
                evidence={**base_evidence, "groups": priv_names},
            )
        if not user["enabled"] and priv:
            _add_ad_finding(
                writer,
                asset_key=user["key"],
                rule_code="EVAT-AD-008",
                suffix="stale-admin",
                title="Tài khoản đặc quyền đã vô hiệu hóa nhưng còn trong nhóm",
                description=f"Tài khoản {user['domain']}\\{user['name']} đang bị vô hiệu hóa nhưng vẫn thuộc nhóm đặc quyền: {', '.join(priv_names)}.",
                recommendation="Gỡ khỏi nhóm đặc quyền hoặc xóa tài khoản không còn sử dụng.",
                severity="MEDIUM",
                flags={},
                evidence={**base_evidence, "groups": priv_names},
            )
        if user["unconstrained"] or user["allowed_to_delegate"] or user["trusted_to_auth"]:
            delegation_type = "UNCONSTRAINED" if user["unconstrained"] else ("CONSTRAINED" if user["allowed_to_delegate"] else "PROTOCOL_TRANSITION")
            _add_ad_finding(
                writer,
                asset_key=user["key"],
                rule_code="EVAT-AD-005",
                suffix="delegation",
                title="Tài khoản có quyền ủy nhiệm (delegation)",
                description=f"Tài khoản {user['domain']}\\{user['name']} có cấu hình delegation ({delegation_type}), có thể bị lợi dụng để mạo danh người dùng khác.",
                recommendation="Loại bỏ unconstrained delegation; chuyển sang constrained delegation có giới hạn dịch vụ hoặc dùng gMSA.",
                severity="HIGH",
                flags={"privileged": True},
                evidence={**base_evidence, "delegation_type": delegation_type},
            )
        match = CLEARTEXT_DESC_RE.search(user["description"] or "")
        if match and user["enabled"]:
            redacted_desc = CLEARTEXT_DESC_RE.sub(lambda m: m.group(0).replace(m.group(1), REDACTED), user["description"])
            _add_ad_finding(
                writer,
                asset_key=user["key"],
                rule_code="EVAT-AD-007",
                suffix="cleartext-description",
                title="Mật khẩu lưu dạng rõ trong trường mô tả tài khoản",
                description=f"Mô tả tài khoản {user['domain']}\\{user['name']} chứa chuỗi giống mật khẩu (đã che trong bằng chứng).",
                recommendation="Xóa mật khẩu khỏi trường Description, đổi mật khẩu tài khoản và kiểm tra log truy cập.",
                severity="HIGH",
                flags={"cleartext_secret": True},
                evidence={**base_evidence, "description": redacted_desc},
            )

    # Computer delegation findings
    for computer in objects_by_kind["computers"]:
        if computer["unconstrained"] or computer["allowed_to_delegate"]:
            delegation_type = "UNCONSTRAINED" if computer["unconstrained"] else "CONSTRAINED"
            _add_ad_finding(
                writer,
                asset_key=computer["key"],
                rule_code="EVAT-AD-005",
                suffix="delegation",
                title="Máy tính có quyền ủy nhiệm (delegation)",
                description=f"Máy {computer['name']} có cấu hình delegation ({delegation_type}).",
                recommendation="Rà soát và loại bỏ delegation không cần thiết; giới hạn dịch vụ được phép ủy nhiệm.",
                severity="HIGH",
                flags={"privileged": True},
                evidence={"sid": computer["sid"], "hostname": computer["short"], "delegation_type": delegation_type},
            )

    # Relationships: LocalAdmins / Sessions / RDP / PSRemote / Aces / AllowedToDelegate
    admin_to_count: dict[str, int] = defaultdict(int)
    admin_to_targets: dict[str, list[str]] = defaultdict(list)

    def add_edge_safe(src_sid: str | None, dst_key: str, kind: str, label: str, attrs: dict[str, Any] | None = None) -> None:
        if not src_sid or src_sid not in sid_to_key:
            return
        writer.upsert_edge(
            {
                "source_key": sid_to_key[src_sid],
                "target_key": dst_key,
                "layer": "AD",
                "kind": kind,
                "label": label,
                "provenance": "OBSERVED",
                "attributes": attrs or {},
            }
        )

    for computer in objects_by_kind["computers"]:
        raw = computer["raw"]
        for entry in _as_list(raw.get("LocalAdmins")):
            principal_sid = _sid_of(entry)
            if principal_sid:
                add_edge_safe(principal_sid, computer["key"], "ADMIN_TO", "Local Admin", {"computer": computer["name"]})
                admin_to_count[principal_sid] += 1
                admin_to_targets[principal_sid].append(computer["name"])
        for entry in _as_list(raw.get("RemoteDesktopUsers")):
            principal_sid = _sid_of(entry)
            if principal_sid:
                add_edge_safe(principal_sid, computer["key"], "CAN_RDP", "Remote Desktop", {"computer": computer["name"]})
        for entry in _as_list(raw.get("PSRemoteUsers")):
            principal_sid = _sid_of(entry)
            if principal_sid:
                add_edge_safe(principal_sid, computer["key"], "CAN_PSREMOTE", "PowerShell Remoting", {"computer": computer["name"]})
        for entry in _as_list(raw.get("Sessions")):
            user_sid = _sid_of(entry) or (entry.get("UserSID") if isinstance(entry, dict) else None)
            if user_sid:
                add_edge_safe(str(user_sid), computer["key"], "HAS_SESSION", "Phiên đăng nhập", {"computer": computer["name"]})

    for user in objects_by_kind["users"]:
        raw = user["raw"]
        for entry in _as_list(raw.get("Sessions")):
            computer_sid = (entry.get("ComputerSID") if isinstance(entry, dict) else None) or _sid_of(entry)
            if computer_sid and computer_sid in sid_to_key:
                writer.upsert_edge(
                    {
                        "source_key": user["key"],
                        "target_key": sid_to_key[computer_sid],
                        "layer": "AD",
                        "kind": "HAS_SESSION",
                        "label": "Phiên đăng nhập",
                        "provenance": "OBSERVED",
                        "attributes": {},
                    }
                )
        for target_sid in user["allowed_to_delegate"]:
            if target_sid in sid_to_key:
                writer.upsert_edge(
                    {
                        "source_key": user["key"],
                        "target_key": sid_to_key[target_sid],
                        "layer": "AD",
                        "kind": "GENERIC_WRITE",
                        "label": "AllowedToDelegate",
                        "provenance": "OBSERVED",
                        "attributes": {"delegation": True},
                    }
                )

    for computer in objects_by_kind["computers"]:
        for target_sid in computer["allowed_to_delegate"]:
            if target_sid in sid_to_key:
                writer.upsert_edge(
                    {
                        "source_key": computer["key"],
                        "target_key": sid_to_key[target_sid],
                        "layer": "AD",
                        "kind": "GENERIC_WRITE",
                        "label": "AllowedToDelegate",
                        "provenance": "OBSERVED",
                        "attributes": {"delegation": True},
                    }
                )

    # ACEs: collect per (principal, target) rights; DCSync requires GetChanges + GetChangesAll on a domain
    rights_by_pair: dict[tuple[str, str], set[str]] = defaultdict(set)
    target_by_sid: dict[str, dict[str, Any]] = {}
    for kind in ("users", "groups", "computers"):
        for obj in objects_by_kind[kind]:
            target_by_sid[obj["sid"]] = obj
    for domain in buckets["domains"]:
        sid = _sid_of(domain)
        if sid:
            target_by_sid[sid] = {"sid": sid, "key": sid_to_key.get(sid, ""), "name": _pget(_props(domain), "name", default=sid), "domain": _pget(_props(domain), "name", default=""), "kind": "DOMAIN", "raw": domain}

    for target_sid, target in target_by_sid.items():
        raw = target.get("raw") or {}
        for ace in _as_list(raw.get("Aces")):
            if not isinstance(ace, dict):
                continue
            if str(ace.get("AceType") or "Allowed").lower() == "denied":
                continue
            principal_sid = _sid_of(ace)
            right = str(ace.get("RightName") or "")
            if not principal_sid or principal_sid not in sid_to_key or not right:
                continue
            rights_by_pair[(principal_sid, target_sid)].add(right)

    dcsync_principals: set[str] = set()
    for (principal_sid, target_sid), rights in rights_by_pair.items():
        target = target_by_sid.get(target_sid)
        if not target:
            continue
        target_key = target.get("key") or sid_to_key.get(target_sid)
        if not target_key:
            continue
        target_is_domain = sid_to_kind.get(target_sid) == "DOMAIN" or target_sid in domain_sids
        if target_is_domain and {"GetChanges", "GetChangesAll"} <= rights:
            dcsync_principals.add(principal_sid)
            add_edge_safe(principal_sid, target_key, "DCSYNC", "DCSync", {"rights": sorted(rights)})
        for right, kind in ACE_KIND_MAP.items():
            if right in rights:
                add_edge_safe(principal_sid, target_key, kind, right, {"right": right})

    # Privileged groups -> Domain DCSync (effective by default)
    for group in objects_by_kind["groups"]:
        if group["privileged"] and group["sid"] in sid_to_key:
            domain_key = domain_node_by_name.get(group["domain"])
            if domain_key:
                writer.upsert_edge(
                    {
                        "source_key": group["key"],
                        "target_key": domain_key,
                        "layer": "AD",
                        "kind": "DCSYNC",
                        "label": "DCSync",
                        "provenance": "OBSERVED",
                        "attributes": {"effective": True, "group": group["name"]},
                    }
                )

    # DCSync finding for non-privileged principals
    for principal_sid in sorted(dcsync_principals):
        principal_key = sid_to_key.get(principal_sid)
        if not principal_key:
            continue
        principal_obj = target_by_sid.get(principal_sid)
        is_privileged = False
        if principal_obj:
            if sid_to_kind.get(principal_sid) == "USER":
                is_privileged = bool(principal_obj.get("privileged"))
            elif sid_to_kind.get(principal_sid) == "GROUP":
                is_privileged = bool(principal_obj.get("privileged"))
            elif sid_to_kind.get(principal_sid) == "COMPUTER":
                is_privileged = bool(principal_obj.get("privileged"))
        if is_privileged:
            continue
        _add_ad_finding(
            writer,
            asset_key=principal_key,
            rule_code="EVAT-AD-006",
            suffix="dcsync",
            title="Quyền DCSync trên domain (GetChanges + GetChangesAll)",
            description="Chủ thể không thuộc nhóm quản trị mặc định nhưng có quyền GetChanges và GetChangesAll trên domain, có thể trích xuất hash mật khẩu toàn bộ tài khoản.",
            recommendation="Gỡ quyền DCSync khỏi chủ thể không cần thiết; giám sát sự kiện 4662 với GUID replication.",
            severity="CRITICAL",
            flags={"dcsync": True},
            evidence={"principal_sid": principal_sid, "rights": ["GetChanges", "GetChangesAll"]},
        )
        node = writer.get_node(principal_key)
        if node is not None:
            attrs = dict(node.attributes or {})
            attrs["dcsync"] = True
            node.attributes = attrs

    # Local admin on multiple computers
    for principal_sid, count in admin_to_count.items():
        if count < 2:
            continue
        principal_key = sid_to_key.get(principal_sid)
        if not principal_key:
            continue
        _add_ad_finding(
            writer,
            asset_key=principal_key,
            rule_code="EVAT-AD-009",
            suffix="local-admin-multi",
            title="Quyền local admin trên nhiều máy trạm/máy chủ",
            description=f"Chủ thể có quyền local admin trên {count} máy tính, tạo điều kiện di chuyển ngang và trích xuất credential (LSASS).",
            recommendation="Loại bỏ quyền local admin không cần thiết; dùng LAPS và quản lý đặc quyền theo máy (PAW).",
            severity="HIGH",
            flags={"privileged": True},
            evidence={"computers": sorted(set(admin_to_targets[principal_sid]))[:20], "count": count},
        )
        node = writer.get_node(principal_key)
        if node is not None:
            attrs = dict(node.attributes or {})
            attrs["privileged"] = True
            node.attributes = attrs

    # Domain trusts
    for domain in buckets["domains"]:
        props = _props(domain)
        name = str(_pget(props, "name", default="") or "").upper()
        source_key = domain_node_by_name.get(name)
        if not source_key:
            continue
        for trusted in _as_list(domain.get("TrustedBy")):
            trusted_sid = _sid_of(trusted)
            trusted_name = ""
            if isinstance(trusted, dict):
                trusted_name = str(_pget(_props(trusted), "name", default="") or trusted.get("TrustedDomainName") or "").upper()
            if not trusted_name and trusted_sid and trusted_sid in domain_sids:
                trusted_name = domain_sids[trusted_sid]
            if not trusted_name:
                continue
            target_key = domain_node_by_name.get(trusted_name)
            if target_key:
                writer.upsert_edge(
                    {
                        "source_key": source_key,
                        "target_key": target_key,
                        "layer": "AD",
                        "kind": "TRUST",
                        "label": "Trust",
                        "provenance": "OBSERVED",
                        "attributes": {"trusted_domain": trusted_name},
                    }
                )

    writer.deactivate_missing_findings("AD", scope_assets=None)
    return {
        "source_mode": "BLOODHOUND",
        "users": len(objects_by_kind["users"]),
        "groups": len(objects_by_kind["groups"]),
        "computers": len(objects_by_kind["computers"]),
        "domains": len(domain_node_by_name),
        "ous": len(buckets["ous"]),
        "domain_controllers": len(domain_controllers),
        "dcsync_principals": len(dcsync_principals),
    }


def detect(data: bytes, filename: str) -> bool:
    lower = str(filename or "").lower()
    if lower.endswith(".json"):
        text = (data or b"")[:6000].decode("utf-8", errors="ignore")
        return any(token in text for token in ('"domains"', '"computers"', '"groups"', '"users"', "ObjectIdentifier")) and "apiVersion" not in text
    return False


def ingest(data: bytes, filename: str, writer) -> dict[str, Any]:
    return ingest_ad(writer, data, filename)
