from __future__ import annotations

from collections.abc import Iterable, Mapping
from typing import Any

from app.engines.common import LATERAL_STRUCTURED_FLAGS, drop_severity, norm_severity, severity_rank
from app.models import COMPENSATING_CONTROL_TYPES, VERIFICATION_STATUSES

STRONG_ISOLATION_CONTROLS = frozenset({"SEGMENTATION", "K8S_NETWORK_POLICY"})
PERIMETER_CONTROLS = frozenset({"PERIMETER_FIREWALL", "WAF", "MTLS_AUTH", "INTERNAL_ONLY", "OTHER"})
EXCLUDED_STATUSES = frozenset({"FALSE_POSITIVE", "NOT_APPLICABLE", "PATCHED"})


class VerificationValidationError(ValueError):
    """Business-rule violation for evidence verification (mapped to HTTP 422)."""


def normalize_status(value: Any) -> str:
    return str(value or "").strip().upper()


def validate_verification_payload(
    *,
    status: Any,
    evidence_note: Any,
    compensating_control_type: Any,
) -> tuple[str, str, str | None]:
    normalized_status = normalize_status(status)
    if normalized_status not in VERIFICATION_STATUSES:
        raise VerificationValidationError(
            "Trạng thái xác minh không hợp lệ. Chỉ chấp nhận: UNVERIFIED, CONFIRMED, MITIGATED_BY_CONTROL, FALSE_POSITIVE, NOT_APPLICABLE."
        )
    note = str(evidence_note or "").strip()
    if len(note) < 3:
        raise VerificationValidationError("Bắt buộc nhập ghi chú bằng chứng (evidence_note) tối thiểu 3 ký tự.")
    control = str(compensating_control_type or "").strip().upper() or None
    if control is not None and control not in COMPENSATING_CONTROL_TYPES:
        raise VerificationValidationError(
            "Loại kiểm soát bù không hợp lệ. Chỉ chấp nhận: " + ", ".join(COMPENSATING_CONTROL_TYPES) + "."
        )
    if normalized_status == "MITIGATED_BY_CONTROL":
        if control is None:
            raise VerificationValidationError("Khi chọn MITIGATED_BY_CONTROL bắt buộc phải chỉ định compensating_control_type.")
    else:
        control = None
    return normalized_status, note, control


NODE_LATERAL_FLAGS = ("privileged", "dcsync", "exposed_admin_port", "host_network", "host_path")


def infer_lateral_movement_warning(
    *,
    finding_flags: Mapping[str, Any] | None = None,
    finding_severity: str | None = None,
    node_flags: Mapping[str, Any] | None = None,
    node_attributes: Mapping[str, Any] | None = None,
    is_crown_jewel: bool = False,
    exploited_on_path: bool = False,
) -> bool:
    """Derive lateral-movement warning strictly from structured risk evidence (never free text).

    Rules:
    - Any structured flag on the finding itself (critical_cve, privileged, host_network, any_any, dcsync,
      cleartext_secret) always triggers the warning.
    - For a HIGH/CRITICAL finding, the warning is also raised when the asset node is privileged/dcsync/
      exposed_admin_port or a Crown Jewel, or when the finding is an exploit step on an internal attack path.
    - LOW/INFO and MEDIUM transport configuration findings (e.g. weak TLS) never trigger it unless the
      finding itself carries a structured lateral flag.
    """
    f_flags = finding_flags or {}
    for flag in LATERAL_STRUCTURED_FLAGS:
        if f_flags.get(flag) is True:
            return True
    if finding_severity is None:
        sources: list[Mapping[str, Any]] = [node_flags or {}, node_attributes or {}]
        for source in sources:
            for flag in LATERAL_STRUCTURED_FLAGS:
                if source.get(flag) is True:
                    return True
        return False
    if severity_rank(finding_severity) < severity_rank("HIGH"):
        return False
    node_ctx: dict[str, Any] = {}
    node_ctx.update(node_attributes or {})
    node_ctx.update(node_flags or {})
    if is_crown_jewel:
        return True
    if exploited_on_path:
        return True
    for flag in NODE_LATERAL_FLAGS:
        if node_ctx.get(flag) is True:
            return True
    return False


def compute_residual(
    *,
    original_severity: str,
    status: str,
    compensating_control_type: str | None,
    lateral_movement_warning: bool,
) -> tuple[str, str]:
    """Deterministic residual-risk matrix.

    Returns (residual_severity, effective_exposure).

    Strong isolation (SEGMENTATION, K8S_NETWORK_POLICY):
      - drop at most 2 steps, or at most 1 step when lateral_movement_warning is true
      - effective_exposure = ISOLATED (FILTERED_INTERNAL when lateral warning)
    Perimeter/internal controls (PERIMETER_FIREWALL, WAF, MTLS_AUTH, INTERNAL_ONLY, OTHER):
      - drop at most 1 step, or 0 steps when lateral_movement_warning is true
      - effective_exposure = FILTERED_INTERNAL
    FALSE_POSITIVE / NOT_APPLICABLE:
      - residual_severity = NONE, effective_exposure = NOT_APPLICABLE
    """
    original = norm_severity(original_severity)
    normalized_status = normalize_status(status)
    if normalized_status in {"UNVERIFIED", "CONFIRMED"}:
        return original, "PUBLIC"
    if normalized_status in EXCLUDED_STATUSES:
        return "NONE", "NOT_APPLICABLE"
    if normalized_status == "MITIGATED_BY_CONTROL":
        control = str(compensating_control_type or "").strip().upper()
        if control in STRONG_ISOLATION_CONTROLS:
            steps = 1 if lateral_movement_warning else 2
            exposure = "FILTERED_INTERNAL" if lateral_movement_warning else "ISOLATED"
            return drop_severity(original, steps), exposure
        if control in PERIMETER_CONTROLS:
            steps = 0 if lateral_movement_warning else 1
            return drop_severity(original, steps), "FILTERED_INTERNAL"
        raise VerificationValidationError("Loại kiểm soát bù không hợp lệ cho trạng thái MITIGATED_BY_CONTROL.")
    raise VerificationValidationError("Trạng thái xác minh không hợp lệ.")


def _vget(verification: Any, key: str, default: Any = "") -> Any:
    if verification is None:
        return default
    if isinstance(verification, Mapping):
        return verification.get(key, default)
    return getattr(verification, key, default)


def effective_severity(finding_severity: str, verification: Any | None) -> str:
    if verification is None:
        return norm_severity(finding_severity)
    if str(_vget(verification, "status")).upper() == "PATCHED":
        return "NONE"
    residual = str(_vget(verification, "residual_severity") or "").strip().upper()
    return residual if residual in {"NONE", "INFO", "LOW", "MEDIUM", "HIGH", "CRITICAL"} else norm_severity(finding_severity)


def is_finding_excluded(verification: Any | None) -> bool:
    return verification is not None and str(_vget(verification, "status")).upper() in EXCLUDED_STATUSES


def is_finding_exploitable(finding_severity: str, verification: Any | None) -> bool:
    if is_finding_excluded(verification):
        return False
    return severity_rank(effective_severity(finding_severity, verification)) >= severity_rank("MEDIUM")


def finding_exploit_cost(finding_severity: str, verification: Any | None) -> int:
    residual = effective_severity(finding_severity, verification)
    rank = severity_rank(residual)
    if rank >= severity_rank("CRITICAL"):
        return 1
    if rank >= severity_rank("HIGH"):
        return 2
    if rank >= severity_rank("MEDIUM"):
        return 4
    return 0


def iter_finding_flags(findings: Iterable[Any]) -> list[dict[str, Any]]:
    return [dict(getattr(f, "structured_flags", {}) or {}) for f in findings]
