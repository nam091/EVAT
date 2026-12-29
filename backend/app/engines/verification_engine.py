"""Deterministic evidence-based verification / residual-risk engine (SAC v4.6.0).

The engine is intentionally pure and deterministic: the same finding overlay input
always yields the same residual severity, effective exposure and lateral-movement
warning. It never depends on wall-clock time, randomness, environment state or
project/finding names.
"""
from __future__ import annotations

from collections.abc import Mapping
from typing import Any

from app.models.verification import (
    COMPENSATING_CONTROL_TYPES,
    EFFECTIVE_EXPOSURES,
    VERIFICATION_SEVERITIES,
    VERIFICATION_SOURCE_DOMAINS,
    VERIFICATION_STATUSES,
)

SEVERITY_ORDER = ("INFO", "LOW", "MEDIUM", "HIGH", "CRITICAL")
STRONG_ISOLATION_CONTROLS = frozenset({"INTERNAL_ONLY", "SEGMENTATION", "K8S_NETWORK_POLICY", "MTLS_AUTH"})
PERIMETER_CONTROLS = frozenset({"PERIMETER_FIREWALL", "WAF"})

LATERAL_TRUE_FLAGS = (
    "is_privileged_or_critical_lateral",
    "privileged",
    "privileged_access",
    "any_any",
    "dcsync",
    "cleartext_secret",
    "critical_cve",
    "is_critical_cve",
    "lateral_movement_risk",
    "lateral_movement_warning",
)
LATERAL_TEXT_TOKENS = (
    "privileged",
    "privilege escalation",
    "domain admin",
    "dcsync",
    "any-any",
    "any any",
    "cleartext",
    "clear-text",
    "clear text",
    "plaintext",
    "plain text",
    "telnet",
    "password",
    "secret",
    "lateral",
    "tier-0",
    "tier0",
    "crown jewel",
)
LATERAL_CONTEXT_KEYS = (
    "title",
    "finding_title",
    "description",
    "summary",
    "evidence",
    "evidence_summary",
    "rule_id",
    "technique",
    "mitre_technique",
    "target_key",
    "target",
    "asset_key",
    "detail",
    "recommendation",
)


class VerificationValidationError(ValueError):
    """Raised when an evidence verification overlay payload violates business rules."""


def normalize_severity(value: Any) -> str:
    return str(value or "").strip().upper()


def normalize_token(value: Any) -> str:
    return str(value or "").strip().upper()


def _context_bool(context: Mapping[str, Any] | None, key: str) -> bool:
    if not context:
        return False
    return bool(context.get(key))


def is_privileged_or_critical_lateral(
    finding_context: Mapping[str, Any] | None = None,
    *,
    source_domain: str | None = None,
    original_severity: str | None = None,
) -> bool:
    context = finding_context or {}
    for key in LATERAL_TRUE_FLAGS:
        if context.get(key) is True:
            return True
    nested = context.get("va_metadata")
    if isinstance(nested, Mapping):
        for key in LATERAL_TRUE_FLAGS:
            if nested.get(key) is True:
                return True

    is_cve = bool(context.get("is_cve") or context.get("cve_id") or context.get("cve"))
    if is_cve and normalize_severity(original_severity or context.get("original_severity")) == "CRITICAL":
        return True

    text_parts: list[str] = []
    for key in LATERAL_CONTEXT_KEYS:
        value = context.get(key)
        if value is not None and not isinstance(value, (dict, list, tuple, set)):
            text_parts.append(str(value))
    haystack = " ".join(text_parts).lower()
    if haystack and any(token in haystack for token in LATERAL_TEXT_TOKENS):
        return True
    return False


def _default_exposure(source_domain: str) -> str:
    if source_domain == "AD":
        return "INTERNAL"
    if source_domain == "K8S":
        return "FILTERED_INTERNAL"
    return "PUBLIC"


def derive_effective_exposure(
    source_domain: str,
    verification_status: str,
    compensating_control_type: str | None = None,
    finding_context: Mapping[str, Any] | None = None,
) -> str:
    if verification_status in ("FALSE_POSITIVE", "NOT_APPLICABLE"):
        return "NOT_APPLICABLE"
    if verification_status == "MITIGATED_BY_CONTROL":
        control = normalize_token(compensating_control_type)
        if control in ("SEGMENTATION", "K8S_NETWORK_POLICY"):
            return "ISOLATED"
        if control in ("PERIMETER_FIREWALL", "WAF", "MTLS_AUTH"):
            return "FILTERED_INTERNAL"
        if control == "INTERNAL_ONLY":
            return "INTERNAL"
        return "INTERNAL"
    context = finding_context or {}
    explicit = normalize_token(context.get("effective_exposure") or context.get("exposure"))
    if explicit in EFFECTIVE_EXPOSURES and explicit != "NOT_APPLICABLE":
        return explicit
    if context.get("is_isolated") is True:
        return "ISOLATED"
    if context.get("is_filtered") is True or context.get("is_filtered_internal") is True:
        return "FILTERED_INTERNAL"
    if context.get("is_internal") is True:
        return "INTERNAL"
    if context.get("is_public") is True or context.get("public") is True:
        return "PUBLIC"
    return _default_exposure(source_domain)


def compute_residual_severity(
    original_severity: str,
    verification_status: str,
    compensating_control_type: str | None = None,
    lateral_movement_warning: bool = False,
) -> str:
    original = normalize_severity(original_severity)
    status = normalize_token(verification_status)
    if original not in VERIFICATION_SEVERITIES:
        raise VerificationValidationError(f"Invalid original_severity: {original_severity!r}")
    if status not in VERIFICATION_STATUSES:
        raise VerificationValidationError(f"Invalid verification_status: {verification_status!r}")
    if status in ("UNVERIFIED", "CONFIRMED"):
        return original
    if status in ("FALSE_POSITIVE", "NOT_APPLICABLE"):
        return "INFO"
    control = normalize_token(compensating_control_type)
    if control not in COMPENSATING_CONTROL_TYPES:
        raise VerificationValidationError(
            "MITIGATED_BY_CONTROL requires a valid compensating_control_type"
        )
    if control in STRONG_ISOLATION_CONTROLS:
        steps = 1 if lateral_movement_warning else 2
    else:
        steps = 0 if lateral_movement_warning else 1
    index = SEVERITY_ORDER.index(original)
    return SEVERITY_ORDER[max(0, index - steps)]


def validate_verification_payload(
    *,
    source_domain: Any,
    finding_ref_id: Any,
    original_severity: Any,
    verification_status: Any,
    compensating_control_type: Any = None,
    evidence_note: Any = None,
    evidence_ref: Any = None,
) -> dict[str, Any]:
    domain = normalize_token(source_domain)
    if domain not in VERIFICATION_SOURCE_DOMAINS:
        raise VerificationValidationError(
            f"source_domain must be one of {', '.join(VERIFICATION_SOURCE_DOMAINS)}"
        )
    ref = str(finding_ref_id or "").strip()
    if not ref:
        raise VerificationValidationError("finding_ref_id must not be blank")
    severity = normalize_severity(original_severity)
    if severity not in VERIFICATION_SEVERITIES:
        raise VerificationValidationError(
            f"original_severity must be one of {', '.join(VERIFICATION_SEVERITIES)}"
        )
    status = normalize_token(verification_status)
    if status not in VERIFICATION_STATUSES:
        raise VerificationValidationError(
            f"verification_status must be one of {', '.join(VERIFICATION_STATUSES)}"
        )
    control = normalize_token(compensating_control_type) or None
    if control is not None and control not in COMPENSATING_CONTROL_TYPES:
        raise VerificationValidationError(
            f"compensating_control_type must be one of {', '.join(COMPENSATING_CONTROL_TYPES)}"
        )
    note = str(evidence_note or "").strip()
    ref_evidence = str(evidence_ref or "").strip() or None
    if status == "MITIGATED_BY_CONTROL":
        if control is None:
            raise VerificationValidationError(
                "compensating_control_type is required when verification_status is MITIGATED_BY_CONTROL"
            )
        if not note:
            raise VerificationValidationError(
                "evidence_note is required when verification_status is MITIGATED_BY_CONTROL"
            )
    if status == "FALSE_POSITIVE" and not note:
        raise VerificationValidationError(
            "evidence_note is required when verification_status is FALSE_POSITIVE"
        )
    return {
        "source_domain": domain,
        "finding_ref_id": ref,
        "original_severity": severity,
        "verification_status": status,
        "compensating_control_type": control,
        "evidence_note": note,
        "evidence_ref": ref_evidence,
    }


def compute_verification_outcome(
    *,
    source_domain: Any,
    finding_ref_id: Any,
    original_severity: Any,
    verification_status: Any,
    compensating_control_type: Any = None,
    evidence_note: Any = None,
    evidence_ref: Any = None,
    finding_context: Mapping[str, Any] | None = None,
    is_privileged_or_critical_lateral_flag: bool | None = None,
) -> dict[str, Any]:
    cleaned = validate_verification_payload(
        source_domain=source_domain,
        finding_ref_id=finding_ref_id,
        original_severity=original_severity,
        verification_status=verification_status,
        compensating_control_type=compensating_control_type,
        evidence_note=evidence_note,
        evidence_ref=evidence_ref,
    )
    context = finding_context or {}
    lateral_risk = (
        bool(is_privileged_or_critical_lateral_flag)
        if is_privileged_or_critical_lateral_flag is not None
        else is_privileged_or_critical_lateral(
            context,
            source_domain=cleaned["source_domain"],
            original_severity=cleaned["original_severity"],
        )
    )
    lateral_warning = cleaned["verification_status"] == "MITIGATED_BY_CONTROL" and lateral_risk
    residual = compute_residual_severity(
        cleaned["original_severity"],
        cleaned["verification_status"],
        cleaned["compensating_control_type"],
        lateral_warning,
    )
    exposure = derive_effective_exposure(
        cleaned["source_domain"],
        cleaned["verification_status"],
        cleaned["compensating_control_type"],
        context,
    )
    return {
        **cleaned,
        "residual_severity": residual,
        "effective_exposure": exposure,
        "lateral_movement_warning": lateral_warning,
    }


def compute_residual_risk(**kwargs: Any) -> dict[str, Any]:
    """Backwards-friendly alias for the deterministic outcome function."""
    return compute_verification_outcome(**kwargs)


def evaluate_verification(**kwargs: Any) -> dict[str, Any]:
    return compute_verification_outcome(**kwargs)
