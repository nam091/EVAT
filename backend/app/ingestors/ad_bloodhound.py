from __future__ import annotations

import io
import json
import re
import zipfile
from dataclasses import dataclass, field
from typing import Any, Iterable

from app.models.ad import AD_ACL_EDGE_TYPES, AD_EDGE_TYPES, AD_PRINCIPAL_KINDS

MAX_AD_UPLOAD_BYTES = 100 * 1024 * 1024
MAX_AD_UNCOMPRESSED_BYTES = 200 * 1024 * 1024
MAX_AD_JSON_BYTES = 100 * 1024 * 1024
MAX_AD_ZIP_ENTRIES = 1000
MAX_AD_RECORDS = 250_000

_KIND_BY_FILE = (
    ("user", "USER"),
    ("group", "GROUP"),
    ("computer", "COMPUTER"),
    ("gpo", "GPO"),
    ("ou", "OU"),
    ("domain", "DOMAIN"),
)
_FILE_KIND_RE = re.compile(r"(^|[^a-z])(users?|groups?|computers?|gpos?|ous?|domains?)([^a-z]|$)", re.I)
_ACE_ALIASES = {
    "WRITESPN": "GenericWrite",
    "EXTENDEDRIGHT": "AllExtendedRights",
    "DCSYNC": "DCSync",
}
_EDGE_BY_UPPER = {edge.upper(): edge for edge in AD_EDGE_TYPES}


class AdIngestError(ValueError):
    """Raised for malformed, empty, oversized or unsafe BloodHound input (mapped to HTTP 422)."""


@dataclass(frozen=True)
class ParsedPrincipal:
    object_id: str
    kind: str
    name: str
    domain: str
    enabled: bool
    is_tier0: bool
    properties: dict[str, Any]


@dataclass(frozen=True)
class ParsedRelation:
    source_object_id: str
    target_object_id: str
    edge_type: str
    is_acl: bool
    properties: dict[str, Any] = field(default_factory=dict)


@dataclass
class ParsedAdGraph:
    principals: list[ParsedPrincipal] = field(default_factory=list)
    relations: list[ParsedRelation] = field(default_factory=list)
    files: list[str] = field(default_factory=list)
    records: int = 0
    skipped_relations: int = 0


def _as_bool(value: Any, default: bool = False) -> bool:
    if value is None:
        return default
    if isinstance(value, bool):
        return value
    if isinstance(value, (int, float)):
        return value != 0
    if isinstance(value, str):
        normalized = value.strip().lower()
        if normalized in {"true", "1", "yes", "y", "enabled", "on"}:
            return True
        if normalized in {"false", "0", "no", "n", "disabled", "off", ""}:
            return False
    return default


def _as_str(value: Any, default: str = "") -> str:
    if value is None:
        return default
    if isinstance(value, str):
        return value.strip()
    if isinstance(value, (int, float, bool)):
        return str(value).strip()
    return default


def _as_str_list(value: Any) -> list[str]:
    if value is None:
        return []
    if isinstance(value, str):
        text = value.strip()
        return [text] if text else []
    if isinstance(value, (list, tuple, set)):
        out: list[str] = []
        for item in value:
            if isinstance(item, dict):
                candidate = (
                    item.get("ObjectIdentifier")
                    or item.get("object_id")
                    or item.get("SID")
                    or item.get("sid")
                    or item.get("GUID")
                    or item.get("guid")
                    or item.get("Target")
                    or item.get("target")
                    or item.get("TargetDomainSid")
                    or item.get("target_domain_sid")
                    or item.get("TargetDomainName")
                    or item.get("target_domain_name")
                    or item.get("id")
                )
                text = _as_str(candidate)
            else:
                text = _as_str(item)
            if text:
                out.append(text)
        return out
    return []


def _ref_id(value: Any) -> str:
    if isinstance(value, dict):
        for key in (
            "ObjectIdentifier",
            "object_id",
            "SID",
            "sid",
            "GUID",
            "guid",
            "TargetSID",
            "target_sid",
            "TargetObjectIdentifier",
            "target_object_identifier",
            "Target",
            "target",
            "TargetDomainSid",
            "target_domain_sid",
            "TargetDomainName",
            "target_domain_name",
            "id",
        ):
            candidate = value.get(key)
            if isinstance(candidate, str) and candidate.strip():
                return candidate.strip()
        return ""
    return _as_str(value)


def _session_ref(value: Any, record_kind: str) -> str:
    if isinstance(value, dict):
        if record_kind == "COMPUTER":
            keys = (
                "UserSID",
                "user_sid",
                "UserObjectIdentifier",
                "user_object_id",
                "ObjectIdentifier",
                "object_id",
                "SID",
                "sid",
                "GUID",
                "guid",
            )
        else:
            keys = (
                "ComputerSID",
                "computer_sid",
                "ComputerObjectIdentifier",
                "computer_object_id",
                "ObjectIdentifier",
                "object_id",
                "SID",
                "sid",
                "GUID",
                "guid",
            )
        for key in keys:
            candidate = value.get(key)
            if isinstance(candidate, str) and candidate.strip():
                return candidate.strip()
        return ""
    return _as_str(value)


def _normalize_object_id(value: Any, *, field_name: str = "ObjectIdentifier") -> str:
    if not isinstance(value, str):
        raise AdIngestError(f"BloodHound record is missing a valid {field_name}")
    text = value.strip()
    if not text:
        raise AdIngestError(f"BloodHound record has an empty {field_name}")
    if len(text) > 512:
        raise AdIngestError(f"BloodHound {field_name} exceeds 512 characters")
    return text


def _filename_kind(name: str) -> str | None:
    base = name.replace("\\", "/").rsplit("/", 1)[-1]
    stem = base.rsplit(".", 1)[0].lower()
    match = _FILE_KIND_RE.search(stem)
    if not match:
        return None
    token = match.group(2).lower()
    for prefix, kind in _KIND_BY_FILE:
        if token.startswith(prefix):
            return kind
    return None


def _explicit_kind(record: dict[str, Any]) -> str | None:
    for key in ("kind", "object_type", "ObjectType", "type", "label"):
        value = record.get(key)
        if isinstance(value, str):
            candidate = value.strip().upper()
            if candidate in AD_PRINCIPAL_KINDS:
                return candidate
    return None


def _infer_kind(record: dict[str, Any], raw_props: dict[str, Any], filename_hint: str | None) -> str:
    explicit = _explicit_kind(record)
    if explicit:
        return explicit
    if filename_hint:
        return filename_hint
    name = _as_str(raw_props.get("name") or raw_props.get("samaccountname") or raw_props.get("displayname"))
    lower_name = name.lower()
    if raw_props.get("gpcpath") or raw_props.get("gplink") or raw_props.get("gpcmachineextensionnames"):
        return "GPO"
    if (
        raw_props.get("os")
        or raw_props.get("operatingsystem")
        or raw_props.get("os_version")
        or raw_props.get("haslaps")
        or raw_props.get("laps_enabled")
        or raw_props.get("is_dc")
        or raw_props.get("domain_controller")
        or raw_props.get("device_type") == "domain_controller"
        or name.endswith("$")
    ):
        return "COMPUTER"
    distinguished = _as_str(raw_props.get("distinguishedname") or raw_props.get("distinguished_name")).lower()
    if distinguished.startswith("ou=") or lower_name.startswith("ou="):
        return "OU"
    if record.get("Trusts") or raw_props.get("domainsid") or raw_props.get("domain_sid"):
        return "DOMAIN"
    if raw_props.get("name") and raw_props.get("domain") and lower_name == _as_str(raw_props.get("domain")).lower():
        return "DOMAIN"
    if record.get("Links") and not record.get("Aces"):
        return "GPO"
    if record.get("Members"):
        return "GROUP"
    if record.get("ChildObjects") and not record.get("PrimaryGroupSID"):
        return "OU"
    if (
        record.get("PrimaryGroupSID")
        or record.get("Sessions")
        or record.get("LocalAdmins")
        or record.get("RemoteDesktopUsers")
        or record.get("PSRemoteUsers")
        or record.get("DcomUsers")
        or record.get("AllowedToDelegate")
        or record.get("AllowedToAct")
        or raw_props.get("hasspn")
        or raw_props.get("has_spn")
        or raw_props.get("dontreqpreauth")
        or raw_props.get("pwdneverexpires")
        or raw_props.get("service_account")
        or raw_props.get("is_service_account")
        or raw_props.get("enabled") is not None
    ):
        return "USER"
    if raw_props.get("admincount") or raw_props.get("admin_count") or raw_props.get("description"):
        return "GROUP"
    raise AdIngestError(f"Cannot determine BloodHound object kind for {name or 'record'}")


def _normalize_properties(raw_props: dict[str, Any], kind: str) -> dict[str, Any]:
    spn_list = _as_str_list(
        raw_props.get("serviceprincipalnames")
        or raw_props.get("service_principal_names")
        or raw_props.get("spns")
    )
    allowed_delegate = _as_str_list(raw_props.get("allowedtodelegate") or raw_props.get("allowed_to_delegate"))
    allowed_act = _as_str_list(raw_props.get("allowedtoact") or raw_props.get("allowed_to_act"))
    has_spn = _as_bool(raw_props.get("hasspn") if "hasspn" in raw_props else raw_props.get("has_spn"), default=bool(spn_list))
    dontreqpreauth = _as_bool(
        raw_props.get("dontreqpreauth") if "dontreqpreauth" in raw_props else raw_props.get("dont_req_preauth")
    )
    unconstrained = _as_bool(
        raw_props.get("unconstraineddelegation")
        if "unconstraineddelegation" in raw_props
        else raw_props.get("unconstrained_delegation")
    )
    constrained = _as_bool(
        raw_props.get("constraineddelegation")
        if "constraineddelegation" in raw_props
        else raw_props.get("constrained_delegation"),
        default=bool(allowed_delegate),
    )
    rbcd = _as_bool(raw_props.get("rbcd"), default=bool(allowed_act))
    pwd_never_expires = _as_bool(
        raw_props.get("pwdneverexpires") if "pwdneverexpires" in raw_props else raw_props.get("pwd_never_expires")
    )
    admin_count = _as_bool(raw_props.get("admincount") if "admincount" in raw_props else raw_props.get("admin_count"))
    laps_enabled = _as_bool(
        raw_props.get("haslaps") if "haslaps" in raw_props else raw_props.get("laps_enabled")
    )
    os_version = _as_str(
        raw_props.get("os")
        or raw_props.get("operatingsystem")
        or raw_props.get("os_version")
    )
    is_service_account = _as_bool(
        raw_props.get("service_account")
        if "service_account" in raw_props
        else raw_props.get("is_service_account")
    )
    is_dc = _as_bool(
        raw_props.get("is_dc")
        if "is_dc" in raw_props
        else raw_props.get("domain_controller")
        if "domain_controller" in raw_props
        else raw_props.get("isdomaincontroller")
    ) or _as_str(raw_props.get("device_type")).lower() == "domain_controller"
    high_value = _as_bool(
        raw_props.get("highvalue")
        if "highvalue" in raw_props
        else raw_props.get("high_value")
        if "high_value" in raw_props
        else raw_props.get("is_high_value")
    )
    explicit_tier0 = _as_bool(
        raw_props.get("is_tier0")
        if "is_tier0" in raw_props
        else raw_props.get("istierzero")
        if "istierzero" in raw_props
        else raw_props.get("tier0")
        if "tier0" in raw_props
        else raw_props.get("is_tier_zero")
    )
    is_tier0 = bool(
        explicit_tier0
        or high_value
        or kind == "DOMAIN"
        or (kind == "COMPUTER" and is_dc)
        or (kind == "GROUP" and admin_count)
    )
    props: dict[str, Any] = {
        "has_spn": has_spn,
        "dontreqpreauth": dontreqpreauth,
        "unconstrained_delegation": unconstrained,
        "constrained_delegation": constrained,
        "rbcd": rbcd,
        "pwd_never_expires": pwd_never_expires,
        "admin_count": admin_count,
        "laps_enabled": laps_enabled,
        "os_version": os_version,
        "is_service_account": is_service_account,
        "is_dc": is_dc,
        "high_value": high_value,
        "is_tier0": is_tier0,
    }
    if spn_list:
        props["service_principal_names"] = spn_list
    if allowed_delegate:
        props["allowed_to_delegate"] = allowed_delegate
    if allowed_act:
        props["allowed_to_act"] = allowed_act
    for source_key, target_key in (
        ("samaccountname", "sam_account_name"),
        ("distinguishedname", "distinguished_name"),
        ("description", "description"),
        ("department", "department"),
        ("device_type", "device_type"),
        ("location", "location"),
        ("protected_users", "protected_users"),
        ("protectedusers", "protected_users"),
        ("compromised", "compromised"),
        ("lateral", "lateral"),
        ("is_lateral", "lateral"),
    ):
        value = raw_props.get(source_key)
        if isinstance(value, str) and value.strip():
            props[target_key] = value.strip()[:500]
        elif isinstance(value, bool):
            props[target_key] = value
    return props


def _record_list(record: dict[str, Any], *keys: str) -> list[Any]:
    for key in keys:
        value = record.get(key)
        if isinstance(value, list):
            return value
    return []


def _extract_relations(
    record: dict[str, Any],
    object_id: str,
    kind: str,
    relations: dict[tuple[str, str, str], ParsedRelation],
    skipped: list[int],
) -> None:
    def add(source: Any, target: Any, edge_type: str, *, is_acl: bool | None = None, props: dict[str, Any] | None = None) -> None:
        if not isinstance(source, str) or not isinstance(target, str):
            skipped[0] += 1
            return
        src = source.strip()
        dst = target.strip()
        if not src or not dst or src == dst:
            skipped[0] += 1
            return
        normalized_type = edge_type.strip()
        if normalized_type not in AD_EDGE_TYPES:
            skipped[0] += 1
            return
        key = (src, dst, normalized_type)
        if key in relations:
            return
        relations[key] = ParsedRelation(
            source_object_id=src,
            target_object_id=dst,
            edge_type=normalized_type,
            is_acl=(normalized_type in AD_ACL_EDGE_TYPES) if is_acl is None else is_acl,
            properties=props or {},
        )

    for ace in _record_list(record, "Aces", "aces"):
        if not isinstance(ace, dict):
            skipped[0] += 1
            continue
        principal = (
            ace.get("PrincipalSID")
            or ace.get("principal_sid")
            or ace.get("PrincipalObjectIdentifier")
            or ace.get("principal_object_id")
            or ace.get("PrincipalGUID")
            or ace.get("principal_guid")
            or ace.get("PrincipalId")
        )
        right = _as_str(ace.get("RightName") or ace.get("right_name") or ace.get("Right") or ace.get("EdgeType"))
        if not principal or not right:
            skipped[0] += 1
            continue
        right_key = right.upper().replace(" ", "").replace("_", "")
        mapped = _ACE_ALIASES.get(right_key, _EDGE_BY_UPPER.get(right_key, right))
        if mapped == "DCSync":
            add(principal, object_id, "GetChanges", is_acl=True, props={"source": "ace"})
            add(principal, object_id, "GetChangesAll", is_acl=True, props={"source": "ace"})
            continue
        if mapped not in AD_EDGE_TYPES:
            skipped[0] += 1
            continue
        props: dict[str, Any] = {"source": "ace"}
        inherited_key = next((key for key in ("IsInherited", "is_inherited", "Inherited", "inherited") if key in ace), None)
        if inherited_key is not None:
            props["inherited"] = _as_bool(ace.get(inherited_key))
        add(principal, object_id, mapped, is_acl=True, props=props)

    primary_group = record.get("PrimaryGroupSID") or record.get("primary_group_sid")
    if isinstance(primary_group, str) and primary_group.strip():
        add(object_id, primary_group, "MemberOf", is_acl=False)

    for member in _record_list(record, "Members", "members"):
        add(_ref_id(member), object_id, "MemberOf", is_acl=False)

    for session in _record_list(record, "Sessions", "sessions"):
        session_id = _session_ref(session, kind)
        if kind == "COMPUTER":
            add(object_id, session_id, "HasSession", is_acl=False)
        else:
            add(session_id, object_id, "HasSession", is_acl=False)

    for key, edge_type in (
        ("LocalAdmins", "AdminTo"),
        ("local_admins", "AdminTo"),
        ("RemoteDesktopUsers", "CanRDP"),
        ("remote_desktop_users", "CanRDP"),
        ("PSRemoteUsers", "CanPSRemote"),
        ("ps_remote_users", "CanPSRemote"),
        ("DcomUsers", "ExecuteDCOM"),
        ("dcom_users", "ExecuteDCOM"),
    ):
        for principal in _record_list(record, key):
            add(_ref_id(principal), object_id, edge_type, is_acl=False)

    for target in _record_list(record, "AllowedToDelegate", "allowed_to_delegate"):
        add(object_id, _ref_id(target), "AllowedToDelegate", is_acl=True)

    for principal in _record_list(record, "AllowedToAct", "allowed_to_act"):
        principal_id = _ref_id(principal)
        if kind == "COMPUTER":
            add(principal_id, object_id, "AllowedToAct", is_acl=True)
        else:
            add(object_id, principal_id, "AllowedToAct", is_acl=True)

    for link in _record_list(record, "Links", "links"):
        add(object_id, _ref_id(link), "GpLink", is_acl=False)

    for child in _record_list(record, "ChildObjects", "child_objects"):
        add(object_id, _ref_id(child), "Contains", is_acl=False)

    for trust in _record_list(record, "Trusts", "trusts"):
        add(object_id, _ref_id(trust), "TrustedBy", is_acl=False)


def _parse_records(
    records: Iterable[Any],
    *,
    filename_hint: str | None,
    graph: ParsedAdGraph,
    relations: dict[tuple[str, str, str], ParsedRelation],
    skipped: list[int],
) -> None:
    for record in records:
        if not isinstance(record, dict):
            raise AdIngestError("BloodHound data[] entries must be JSON objects")
        graph.records += 1
        if graph.records > MAX_AD_RECORDS:
            raise AdIngestError("BloodHound input exceeds maximum record count")
        object_id = _normalize_object_id(record.get("ObjectIdentifier") or record.get("object_id"))
        raw_props = record.get("Properties")
        if not isinstance(raw_props, dict):
            raise AdIngestError("BloodHound record Properties must be a JSON object")
        name = _as_str(raw_props.get("name") or raw_props.get("samaccountname") or raw_props.get("displayname"))
        if not name:
            raise AdIngestError("BloodHound record Properties.name is required")
        if len(name) > 512:
            raise AdIngestError("BloodHound record Properties.name exceeds 512 characters")
        kind = _infer_kind(record, raw_props, filename_hint)
        domain = _as_str(raw_props.get("domain"))[:512]
        enabled = _as_bool(raw_props.get("enabled"), default=True)
        properties = _normalize_properties(raw_props, kind)
        is_tier0 = bool(properties.get("is_tier0"))
        graph.principals.append(
            ParsedPrincipal(
                object_id=object_id,
                kind=kind,
                name=name,
                domain=domain,
                enabled=enabled,
                is_tier0=is_tier0,
                properties=properties,
            )
        )
        _extract_relations(record, object_id, kind, relations, skipped)


def _parse_json_bytes(name: str, data: bytes, graph: ParsedAdGraph, relations: dict[tuple[str, str, str], ParsedRelation], skipped: list[int]) -> None:
    if not data:
        raise AdIngestError(f"File {name} is empty")
    if len(data) > MAX_AD_JSON_BYTES:
        raise AdIngestError(f"File {name} exceeds the BloodHound JSON size limit")
    try:
        text = data.decode("utf-8-sig")
    except UnicodeDecodeError as exc:
        raise AdIngestError(f"File {name} is not valid UTF-8 JSON") from exc
    try:
        payload = json.loads(text)
    except json.JSONDecodeError as exc:
        raise AdIngestError(f"File {name} is not valid JSON: {exc.msg}") from exc

    filename_hint = _filename_kind(name)
    if isinstance(payload, list):
        records = payload
        if not records:
            raise AdIngestError(f"File {name} contains no BloodHound records")
        _parse_records(records, filename_hint=filename_hint, graph=graph, relations=relations, skipped=skipped)
        return
    if not isinstance(payload, dict):
        raise AdIngestError(f"File {name} must contain a BloodHound JSON object or data array")
    if "data" in payload:
        records = payload.get("data")
        if not isinstance(records, list):
            raise AdIngestError(f"File {name} data must be a JSON array")
        if not records:
            raise AdIngestError(f"File {name} contains no BloodHound records")
        _parse_records(records, filename_hint=filename_hint, graph=graph, relations=relations, skipped=skipped)
        return
    grouped_keys = [key for key in ("users", "groups", "computers", "gpos", "ous", "domains") if key in payload]
    if grouped_keys:
        total = 0
        for key in grouped_keys:
            records = payload.get(key)
            if not isinstance(records, list):
                raise AdIngestError(f"File {name} {key} must be a JSON array")
            total += len(records)
            hint = key[:-1].upper() if key.endswith("s") else key.upper()
            if hint not in AD_PRINCIPAL_KINDS:
                hint = _filename_kind(key) or hint
            _parse_records(records, filename_hint=hint, graph=graph, relations=relations, skipped=skipped)
        if total == 0:
            raise AdIngestError(f"File {name} contains no BloodHound records")
        return
    if "ObjectIdentifier" in payload or "object_id" in payload:
        _parse_records([payload], filename_hint=filename_hint, graph=graph, relations=relations, skipped=skipped)
        return
    raise AdIngestError(f"File {name} is not a BloodHound JSON payload (missing data[])")


def _safe_zip_member_name(name: str) -> str:
    normalized = name.replace("\\", "/")
    if normalized.startswith("/") or re.match(r"^[A-Za-z]:", normalized):
        raise AdIngestError("ZIP contains an absolute path entry")
    parts = [part for part in normalized.split("/") if part]
    if any(part == ".." for part in parts):
        raise AdIngestError("ZIP contains a path traversal entry")
    return normalized


def _parse_zip_bytes(name: str, data: bytes, graph: ParsedAdGraph, relations: dict[tuple[str, str, str], ParsedRelation], skipped: list[int]) -> None:
    if not data:
        raise AdIngestError(f"File {name} is empty")
    if len(data) > MAX_AD_UPLOAD_BYTES:
        raise AdIngestError(f"File {name} exceeds the BloodHound ZIP size limit")
    try:
        archive = zipfile.ZipFile(io.BytesIO(data))
    except zipfile.BadZipFile as exc:
        raise AdIngestError(f"File {name} is not a valid ZIP archive") from exc
    with archive:
        infos = archive.infolist()
        if len(infos) > MAX_AD_ZIP_ENTRIES:
            raise AdIngestError(f"ZIP {name} contains too many entries")
        total_uncompressed = 0
        json_members = 0
        for info in infos:
            if info.is_dir():
                continue
            member_name = _safe_zip_member_name(info.filename)
            if info.flag_bits & 0x1:
                raise AdIngestError(f"ZIP {name} contains an encrypted entry")
            if not member_name.lower().endswith(".json"):
                continue
            json_members += 1
            if info.file_size > MAX_AD_JSON_BYTES:
                raise AdIngestError(f"ZIP entry {member_name} exceeds the JSON size limit")
            total_uncompressed += info.file_size
            if total_uncompressed > MAX_AD_UNCOMPRESSED_BYTES:
                raise AdIngestError(f"ZIP {name} exceeds the uncompressed size limit")
            with archive.open(info, "r") as handle:
                chunks: list[bytes] = []
                size = 0
                while True:
                    chunk = handle.read(1024 * 1024)
                    if not chunk:
                        break
                    size += len(chunk)
                    if size > MAX_AD_JSON_BYTES:
                        raise AdIngestError(f"ZIP entry {member_name} exceeds the JSON size limit")
                    chunks.append(chunk)
            _parse_json_bytes(member_name, b"".join(chunks), graph, relations, skipped)
        if json_members == 0:
            raise AdIngestError(f"ZIP {name} contains no JSON files")


def parse_bloodhound_files(files: list[tuple[str, bytes]]) -> ParsedAdGraph:
    if not files:
        raise AdIngestError("At least one BloodHound JSON or ZIP file is required")
    graph = ParsedAdGraph()
    relations: dict[tuple[str, str, str], ParsedRelation] = {}
    skipped = [0]
    total_bytes = 0
    for raw_name, data in files:
        name = (raw_name or "upload.json").replace("\\", "/").rsplit("/", 1)[-1] or "upload.json"
        if not isinstance(data, (bytes, bytearray)):
            raise AdIngestError(f"File {name} has invalid content")
        blob = bytes(data)
        if not blob:
            raise AdIngestError(f"File {name} is empty")
        total_bytes += len(blob)
        if total_bytes > MAX_AD_UNCOMPRESSED_BYTES:
            raise AdIngestError("BloodHound upload exceeds the total size limit")
        graph.files.append(name)
        lower = name.lower()
        if lower.endswith(".zip"):
            _parse_zip_bytes(name, blob, graph, relations, skipped)
        elif lower.endswith(".json"):
            _parse_json_bytes(name, blob, graph, relations, skipped)
        else:
            raise AdIngestError(f"Unsupported BloodHound file type: {name} (expected .json or .zip)")
    if not graph.principals:
        raise AdIngestError("BloodHound input contains no principals")
    graph.relations = sorted(
        relations.values(),
        key=lambda item: (item.source_object_id, item.target_object_id, item.edge_type),
    )
    graph.skipped_relations = skipped[0]
    return graph


def parse_bloodhound_json_payloads(payloads: list[tuple[str, bytes]]) -> ParsedAdGraph:
    return parse_bloodhound_files(payloads)
