"""Last-line outbound guardrail: secrets, URIs, IPs, FQDNs, Vietnamese text, prompt injection, glossary."""
from __future__ import annotations

import json
import re
from dataclasses import dataclass
from typing import Any, Iterable, Mapping

VIETNAMESE_CHARS = "àáảãạăằắẳẵặâầấẩẫậèéẻẽẹêềếểễệìíỉĩịòóỏõọôồốổỗộơờớởỡợùúủũụưừứửữựỳýỷỹỵđĐ"

_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("SECRET_AWS_ACCESS_KEY", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("SECRET_AWS_SECRET_KEY", re.compile(r"(?i)aws_secret_access_key\s*[=:]\s*\S+")),
    ("SECRET_JWT", re.compile(r"eyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}")),
    (
        "SECRET_API_KEY",
        re.compile(r"(?:sk-[A-Za-z0-9_-]{16,}|ghp_[A-Za-z0-9]{20,}|gho_[A-Za-z0-9]{20,}|xox[baprs]-[A-Za-z0-9-]{10,}|AIza[0-9A-Za-z_-]{20,})"),
    ),
    ("SECRET_PRIVATE_KEY", re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----")),
    ("SECRET_PASSWORD", re.compile(r"(?i)(?:password|passwd|pwd|secret|token|api[_-]?key)\s*[=:]\s*\S+")),
    ("SECRET_BEARER", re.compile(r"(?i)\bbearer\s+[A-Za-z0-9._-]{10,}")),
    (
        "URI",
        re.compile(r"(?i)\b(?:https?|ftp|sftp|ssh|postgres(?:ql)?|mysql|redis|mongodb|jdbc|ldap|ldaps|amqp|kafka)://\S+"),
    ),
    ("IPV4", re.compile(r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b")),
    (
        "IPV6",
        re.compile(r"(?<![0-9A-Fa-f:])(?:[0-9A-Fa-f]{0,4}:){2,7}[0-9A-Fa-f]{0,4}(?![0-9A-Fa-f:])"),
    ),
    ("EMAIL", re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,24}\b")),
    ("FQDN", re.compile(r"\b(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z]{2,24}\b")),
    (
        "PROMPT_INJECTION",
        re.compile(
            r"(?i)(ignore\s+(?:all\s+)?previous\s+instructions|disregard\s+previous|system\s+prompt|you\s+are\s+now|jailbreak|prompt\s+injection|configuration-snippet|proxy_set_header|nginx\.ingress\.kubernetes\.io/|alb\.ingress\.kubernetes\.io/|kubectl\.kubernetes\.io/)"
        ),
    ),
    ("RAW_YAML", re.compile(r"(?m)(?:^|\n)\s*(?:apiVersion|kind|metadata|spec|rules|subjects|roleRef)\s*:")),
    ("VIETNAMESE_TEXT", re.compile("[" + VIETNAMESE_CHARS + "]")),
)


@dataclass(frozen=True)
class GuardrailViolation:
    rule: str
    field: str
    preview: str

    def as_dict(self) -> dict[str, str]:
        return {"rule": self.rule, "field": self.field, "preview": self.preview}


class GuardrailViolationError(Exception):
    def __init__(self, violations: list[GuardrailViolation]) -> None:
        super().__init__("Outbound payload failed guardrail checks")
        self.violations = violations


def _redact(value: str) -> str:
    cleaned = value.replace("\n", " ").strip()
    if len(cleaned) <= 8:
        return "***"
    return cleaned[:4] + "…" + "***"


def _iter_strings(value: Any, path: str = "$") -> Iterable[tuple[str, str]]:
    if isinstance(value, str):
        yield path, value
    elif isinstance(value, Mapping):
        for key in sorted(value.keys(), key=str):
            yield from _iter_strings(value[key], f"{path}.{key}")
    elif isinstance(value, (list, tuple)):
        for index, item in enumerate(value):
            yield from _iter_strings(item, f"{path}[{index}]")


def scan_payload(payload: Mapping[str, Any], glossary_terms: Iterable[str] = ()) -> list[GuardrailViolation]:
    """Scan every string in the outbound payload; returns all violations (empty list = clean)."""
    violations: list[GuardrailViolation] = []
    seen: set[tuple[str, str, str]] = set()
    terms = [str(term).strip() for term in glossary_terms if isinstance(term, str) and len(str(term).strip()) >= 2]

    def add(rule: str, field: str, text: str) -> None:
        key = (rule, field, _redact(text))
        if key not in seen:
            seen.add(key)
            violations.append(GuardrailViolation(rule=rule, field=field, preview=_redact(text)))

    for field, text in _iter_strings(payload):
        for rule, pattern in _PATTERNS:
            match = pattern.search(text)
            if match:
                add(rule, field, match.group(0))
        lowered = text.lower()
        for term in terms:
            if term.lower() in lowered:
                add("GLOSSARY_TERM", field, term)
        if any(ord(ch) > 127 for ch in text):
            add("NON_ASCII_TEXT", field, text)
    return violations


def assert_clean(payload: Mapping[str, Any], glossary_terms: Iterable[str] = ()) -> None:
    violations = scan_payload(payload, glossary_terms)
    if violations:
        raise GuardrailViolationError(violations)
