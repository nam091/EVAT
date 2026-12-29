from __future__ import annotations

import re
from typing import Any, Iterable

from app.engines.common import STRIDE_ORDER
from app.knowledge import EVIDENCE_HINTS, cve_cwe_map, cwe_stride_map, nessus_family_stride_map, rule_stride_map

_CWE_DIGITS = re.compile(r"(\d+)")
_CVSS_METRIC = re.compile(r"([CIA]):([NLH])")

_TIER2_KEYWORDS: tuple[tuple[tuple[str, ...], str], ...] = (
    (("remote code execution", "code execution", "command injection", "rce", "privilege escalation", "privilege escalation", "privesc"), "E"),
    (("authentication bypass", "auth bypass", "default credential", "default password", "weak password", "bypass authentication"), "S"),
    (("sql injection", "cross-site scripting", "cross site scripting", "xss", "injection", "deserialization", "tampering", "request smuggling"), "T"),
    (("denial of service", "denial-of-service", "dos", "resource exhaustion", "infinite loop"), "D"),
    (("information disclosure", "sensitive information", "cleartext", "clear text", "plaintext", "plain text", "unencrypted", "directory traversal", "path traversal", "file read"), "I"),
    (("log forging", "audit log", "repudiation", "missing logging"), "R"),
)


def _ordered(labels: Iterable[str]) -> list[str]:
    present = {str(label).strip().upper() for label in labels}
    return [category for category in STRIDE_ORDER if category in present]


def _normalize_cwe(raw: Any) -> str | None:
    if raw is None:
        return None
    match = _CWE_DIGITS.search(str(raw))
    return match.group(1) if match else None


def _cwes_for(cwe_values: Iterable[Any], cve: str | None, cve_cwe_override: dict | None = None) -> list[str]:
    result: list[str] = []
    for raw in cwe_values or []:
        token = _normalize_cwe(raw)
        if token and token not in result:
            result.append(token)
    if cve:
        for key in str(cve).split(","):
            mapped = cve_cwe_map(cve_cwe_override).get(key.strip().upper(), [])
            for item in mapped:
                token = _normalize_cwe(item)
                if token and token not in result:
                    result.append(token)
    return result


def _tier2_cvss(cvss_vector: str | None) -> list[str]:
    if not cvss_vector:
        return []
    metrics = dict(_CVSS_METRIC.findall(cvss_vector.upper()))
    labels: list[str] = []
    if metrics.get("C") == "H":
        labels.append("I")
    if metrics.get("I") == "H":
        labels.append("T")
    if metrics.get("A") == "H":
        labels.append("D")
    return labels


def _tier2_keywords(text: str) -> list[str]:
    haystack = text.lower()
    labels: list[str] = []
    for tokens, category in _TIER2_KEYWORDS:
        if any(token in haystack for token in tokens):
            labels.append(category)
    return labels


def map_nessus_stride(
    *,
    cwe: Iterable[Any] | None = None,
    cve: str | None = None,
    cvss_vector: str | None = None,
    plugin_family: str = "",
    title: str = "",
    description: str = "",
    cve_cwe_override: dict | None = None,
) -> tuple[list[str], str]:
    """3-tier deterministic CVE/CWE -> STRIDE mapper.

    Returns (labels, tier) where tier is TIER1 | TIER2 | UNMAPPED.
    """
    cwe_table = cwe_stride_map()
    cwes = _cwes_for(cwe or [], cve, cve_cwe_override)
    tier1: list[str] = []
    for token in cwes:
        for category in cwe_table.get(token, []):
            tier1.append(category)
    if tier1:
        return _ordered(tier1), "TIER1"

    fallback = _tier2_cvss(cvss_vector)
    fallback.extend(_tier2_keywords(f"{plugin_family} {title} {description}"))
    family_key = str(plugin_family or "").strip()
    if family_key:
        family_table = nessus_family_stride_map()
        matched_family = family_table.get(family_key)
        if matched_family is None:
            lowered = family_key.lower()
            for name, labels in family_table.items():
                if name.lower() == lowered:
                    matched_family = labels
                    break
        if matched_family:
            fallback.extend(matched_family)
    if fallback:
        return _ordered(fallback), "TIER2"
    return [], "UNMAPPED"


def map_rule_stride(rule_code: str) -> list[str]:
    return _ordered(rule_stride_map().get(rule_code, []))


def evidence_hint_for(domain: str, rule_code: str | None = None, severity: str | None = None) -> str:
    domain = domain.upper()
    code = (rule_code or "").upper()
    if domain == "VA":
        return EVIDENCE_HINTS["VA"]
    if domain == "K8S":
        number = code.rsplit("-", 1)[-1]
        if number in {"001", "002", "003", "004", "006"}:
            return EVIDENCE_HINTS["K8S_PRIV"]
        if number == "008":
            return EVIDENCE_HINTS["K8S_NETPOL"]
        if number == "009":
            return EVIDENCE_HINTS["K8S_RBAC"]
        if number == "010":
            return EVIDENCE_HINTS["K8S_SECRET"]
        if number in {"007", "014"}:
            return EVIDENCE_HINTS["K8S_EXPOSE"]
        return EVIDENCE_HINTS["K8S_DEFAULT"]
    if domain == "NETWORK":
        if code.endswith("003"):
            return EVIDENCE_HINTS["NET_MGMT"]
        return EVIDENCE_HINTS["NET_ACL"]
    if domain == "AD":
        number = code.rsplit("-", 1)[-1]
        if number in {"001", "002", "003", "007", "010"}:
            return EVIDENCE_HINTS["AD_CRED"]
        if number in {"004", "008", "009"}:
            return EVIDENCE_HINTS["AD_PRIV"]
        if number == "005":
            return EVIDENCE_HINTS["AD_DELEG"]
        if number == "006":
            return EVIDENCE_HINTS["AD_DCSYNC"]
        return EVIDENCE_HINTS["AD_CRED"]
    return "Thu thập bằng chứng gốc (cấu hình, log, ảnh chụp trạng thái) để xác minh phát hiện."
