from __future__ import annotations

import hashlib
import json
import re
from typing import Any

SEVERITY_ORDER = ("NONE", "INFO", "LOW", "MEDIUM", "HIGH", "CRITICAL")
SEVERITY_RANK = {name: index for index, name in enumerate(SEVERITY_ORDER)}
FINDING_SEVERITIES = ("INFO", "LOW", "MEDIUM", "HIGH", "CRITICAL")

STRIDE_ORDER = ("S", "T", "R", "I", "D", "E")
STRIDE_NAMES_VI = {
    "S": "Giả mạo (Spoofing)",
    "T": "Can thiệp dữ liệu (Tampering)",
    "R": "Chối bỏ hành vi (Repudiation)",
    "I": "Lộ thông tin (Information Disclosure)",
    "D": "Từ chối dịch vụ (Denial of Service)",
    "E": "Leo thang đặc quyền (Elevation of Privilege)",
}

LATERAL_STRUCTURED_FLAGS = (
    "critical_cve",
    "privileged",
    "host_network",
    "any_any",
    "dcsync",
    "cleartext_secret",
)

TRANSIT_KINDS = frozenset(
    {
        "EXTERNAL_ENTITY",
        "FIREWALL",
        "ROUTER",
        "SWITCH",
        "ZONE",
        "NETWORK",
        "INGRESS",
        "SERVICE",
        "NAMESPACE",
        "NODE",
        "DOMAIN",
        "OU",
        "GROUP",
    }
)

ADMIN_PORTS = frozenset({21, 22, 23, 3389, 445, 5985, 5986, 5900, 161})


def norm_severity(value: Any) -> str:
    token = str(value or "").strip().upper()
    return token if token in SEVERITY_RANK else "INFO"


def severity_rank(value: Any) -> int:
    return SEVERITY_RANK.get(str(value or "").strip().upper(), 0)


def max_severity(values: list[str] | tuple[str, ...] | set[str]) -> str:
    best = "NONE"
    for value in values:
        token = str(value or "").strip().upper()
        if SEVERITY_RANK.get(token, -1) > SEVERITY_RANK[best]:
            best = token
    return best


def drop_severity(severity: str, steps: int) -> str:
    """Lower a severity by N steps in the scale NONE < INFO < LOW < MEDIUM < HIGH < CRITICAL.

    Residual severities never drop below INFO (NONE is reserved for excluded findings).
    """
    token = str(severity or "").strip().upper()
    if token not in SEVERITY_RANK or token == "NONE":
        return "NONE"
    floor = SEVERITY_RANK["INFO"]
    return SEVERITY_ORDER[max(floor, SEVERITY_RANK[token] - max(0, steps))]


def canonical_hash(payload: Any, length: int = 24) -> str:
    raw = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False, default=str)
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:length]


def stable_finding_ref(source_domain: str, asset_key: str, vuln_id: str, port: int | None = None, protocol: str | None = None) -> str:
    port_token = str(port) if port is not None else "0"
    proto_token = (protocol or "-").strip().lower()
    raw = f"{source_domain.strip().upper()}|{asset_key.strip()}|{vuln_id.strip()}|{port_token}|{proto_token}"
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:24]


def slug_token(value: str) -> str:
    return re.sub(r"[^a-z0-9]+", "-", str(value or "").strip().lower()).strip("-") or "item"


def normalize_identifier(kind: str, value: Any) -> str | None:
    if value is None:
        return None
    text = str(value).strip()
    if not text:
        return None
    kind = kind.lower()
    if kind == "ip":
        return text.lower()
    if kind == "canonical_host":
        return "".join(ch for ch in text.lower().rstrip(".").split(".", 1)[0] if ch not in "-_ ") or None
    if kind in {"fqdn", "hostname", "service", "sid", "namespace_service", "pod", "name"}:
        return text.lower().rstrip(".")
    if kind == "cidr":
        return text.lower()
    return text.lower()
