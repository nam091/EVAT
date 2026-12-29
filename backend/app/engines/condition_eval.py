"""Kleene 3-valued AND/OR condition evaluator for attack simulation.

Truth values: TRUE, FALSE, UNKNOWN. AND: any FALSE -> FALSE; all TRUE -> TRUE; else UNKNOWN.
OR: any TRUE -> TRUE; all FALSE -> FALSE; else UNKNOWN. Every leaf emits a Vietnamese trace line.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Mapping

TRUE = "TRUE"
FALSE = "FALSE"
UNKNOWN = "UNKNOWN"

_ACTIVE_FINDING_STATUSES = ("OPEN", "IN_PROGRESS", "READY_FOR_RETEST", "NEEDS_CHECK")


@dataclass
class EvalResult:
    value: str
    trace: list[str] = field(default_factory=list)

    @property
    def is_true(self) -> bool:
        return self.value == TRUE

    @property
    def is_false(self) -> bool:
        return self.value == FALSE

    @property
    def is_unknown(self) -> bool:
        return self.value == UNKNOWN


def _bool_label(value: Any) -> str:
    if value is True:
        return "Bật"
    if value is False:
        return "Tắt"
    return "Chưa rõ"


def _compare(actual: Any, op: str, expected: Any) -> bool:
    if op == "eq":
        return actual == expected
    if op == "ne":
        return actual != expected
    if op == "in":
        return actual in (expected or [])
    if op == "contains_any":
        return bool(set(actual or []) & set(expected or []))
    if op == "contains_all":
        return set(expected or []).issubset(set(actual or []))
    return False


def _finding_matches(finding: Mapping[str, Any], leaf: Mapping[str, Any], patched: set[str]) -> bool:
    finding_id = str(finding.get("finding_id") or "")
    if finding_id and finding_id in patched:
        return False
    status = str(finding.get("status") or "OPEN")
    statuses = leaf.get("statuses") or list(_ACTIVE_FINDING_STATUSES)
    if status not in statuses:
        return False
    jira_tag = leaf.get("jira_tag")
    if jira_tag and finding.get("jira_tag") != jira_tag:
        return False
    severities = leaf.get("severities")
    if severities and finding.get("severity") not in severities:
        return False
    rule_ids = leaf.get("rule_ids")
    if rule_ids and finding.get("rule_id") not in rule_ids:
        return False
    return True



def _as_values(value: Any) -> list[str]:
    if isinstance(value, (list, tuple, set)):
        return [str(item).upper() for item in value if item is not None]
    if value is None:
        return []
    return [str(value).upper()]


def _eval_cvss_match(leaf: Mapping[str, Any], context: Mapping[str, Any]) -> EvalResult:
    asset = context.get("asset") if isinstance(context.get("asset"), Mapping) else {}
    zone = str(asset.get("zone") or context.get("zone") or "").strip().upper()
    tier = str(asset.get("privilege_tier") or context.get("privilege_tier") or "").strip().upper()
    zones = _as_values(leaf.get("zones"))
    tiers = _as_values(leaf.get("privilege_tiers"))
    if zones:
        if not zone:
            return EvalResult(UNKNOWN, [f"CVSS match: chưa rõ Zone tài sản (cần {zones!r})"])
        if zone not in zones:
            return EvalResult(FALSE, [f"CVSS match: Zone {zone} không thuộc {zones!r} → TRƯỢT"])
    if tiers:
        if not tier:
            return EvalResult(UNKNOWN, [f"CVSS match: chưa rõ bậc quyền tài sản (cần {tiers!r})"])
        if tier not in tiers:
            return EvalResult(FALSE, [f"CVSS match: bậc quyền {tier} không thuộc {tiers!r} → TRƯỢT"])

    findings = context.get("findings") or []
    patched = {str(item) for item in (context.get("patched_finding_ids") or set())}
    statuses = leaf.get("statuses") or list(_ACTIVE_FINDING_STATUSES)
    jira_tag = leaf.get("jira_tag") or "VA-CVE"
    severities = leaf.get("severities")
    rule_ids = leaf.get("rule_ids")
    expected_av = _as_values(leaf.get("attack_vector"))
    expected_pr = _as_values(leaf.get("privileges_required"))
    min_score = leaf.get("min_cvss3_score")
    expected_exploit = leaf.get("exploit_available")
    expected_cisa = leaf.get("cisa_known_exploited")

    candidates: list[Mapping[str, Any]] = []
    for finding in findings:
        if not isinstance(finding, Mapping):
            continue
        finding_id = str(finding.get("finding_id") or "")
        if finding_id and finding_id in patched:
            continue
        if str(finding.get("status") or "OPEN") not in statuses:
            continue
        if jira_tag and finding.get("jira_tag") != jira_tag:
            continue
        if severities and finding.get("severity") not in severities:
            continue
        if rule_ids and finding.get("rule_id") not in rule_ids:
            continue
        candidates.append(finding)
    if not candidates:
        return EvalResult(FALSE, [f"CVSS match: không có finding {jira_tag} đang mở khớp bộ lọc → TRƯỢT"])

    unknown_reasons: list[str] = []
    for finding in candidates:
        metadata = finding.get("va_metadata") if isinstance(finding.get("va_metadata"), Mapping) else {}
        missing: list[str] = []
        mismatch: list[str] = []
        if expected_av:
            actual_av = metadata.get("attack_vector")
            if actual_av is None:
                missing.append("attack_vector")
            elif str(actual_av).upper() not in expected_av:
                mismatch.append(f"AV={actual_av} ∉ {expected_av}")
        if expected_pr:
            actual_pr = metadata.get("privileges_required")
            if actual_pr is None:
                missing.append("privileges_required")
            elif str(actual_pr).upper() not in expected_pr:
                mismatch.append(f"PR={actual_pr} ∉ {expected_pr}")
        if min_score is not None:
            actual_score = metadata.get("cvss3_base_score")
            if actual_score is None:
                missing.append("cvss3_base_score")
            else:
                try:
                    if float(actual_score) < float(min_score):
                        mismatch.append(f"score={actual_score} < {min_score}")
                except (TypeError, ValueError):
                    missing.append("cvss3_base_score")
        if expected_exploit is not None:
            actual_exploit = metadata.get("exploit_available")
            if actual_exploit is None:
                missing.append("exploit_available")
            elif bool(actual_exploit) != bool(expected_exploit):
                mismatch.append(f"exploit_available={actual_exploit}")
        if expected_cisa is not None:
            actual_cisa = metadata.get("cisa_known_exploited")
            if actual_cisa is None:
                missing.append("cisa_known_exploited")
            elif bool(actual_cisa) != bool(expected_cisa):
                mismatch.append(f"cisa_known_exploited={actual_cisa}")
        if missing:
            unknown_reasons.append(f"finding {finding.get('rule_id') or finding.get('finding_id')} thiếu {', '.join(missing)}")
            continue
        if mismatch:
            continue
        av_label = metadata.get("attack_vector") or "?"
        pr_label = metadata.get("privileges_required") or "?"
        score_label = metadata.get("cvss3_base_score")
        trace = f"CVSS match: AV:{av_label}/PR:{pr_label}"
        if score_label is not None:
            trace += f"/score:{score_label}"
        if zone:
            trace += f" · Zone {zone}"
        if tier:
            trace += f" · bậc {tier}"
        trace += " → ĐẠT"
        return EvalResult(TRUE, [trace])
    if unknown_reasons:
        return EvalResult(UNKNOWN, [f"CVSS match: {unknown_reasons[0]} → CHƯA RÕ"])
    return EvalResult(FALSE, ["CVSS match: finding có metadata CVSS không khớp điều kiện → TRƯỢT"])


def _eval_leaf(leaf: Mapping[str, Any], context: Mapping[str, Any]) -> EvalResult:
    kind = leaf.get("type")
    if kind == "exposure_flag":
        flag = str(leaf.get("flag") or "")
        expected = leaf.get("value") is True
        flags = context.get("exposure_flags") or {}
        if flag not in flags or flags.get(flag) is None:
            return EvalResult(UNKNOWN, [f"Cờ phơi nhiễm {flag}: chưa rõ (cần {_bool_label(expected)})"])
        actual = flags.get(flag) is True
        ok = actual == expected
        return EvalResult(
            TRUE if ok else FALSE,
            [f"Cờ phơi nhiễm {flag} = {_bool_label(actual)} (cần {_bool_label(expected)}) → {'ĐẠT' if ok else 'TRƯỢT'}"],
        )
    if kind == "finding_match":
        findings = context.get("findings") or []
        patched = {str(item) for item in (context.get("patched_finding_ids") or set())}
        matches = [f for f in findings if isinstance(f, Mapping) and _finding_matches(f, leaf, patched)]
        label = leaf.get("jira_tag") or "finding"
        if matches:
            return EvalResult(TRUE, [f"Finding {label} khớp {len(matches)} bản ghi đang mở → ĐẠT"])
        return EvalResult(FALSE, [f"Không có finding {label} đang mở khớp điều kiện → TRƯỢT"])
    if kind == "flow_attr":
        flow = context.get("flow")
        field_name = str(leaf.get("field") or "")
        if not isinstance(flow, Mapping) or field_name not in flow:
            return EvalResult(UNKNOWN, [f"Thuộc tính luồng {field_name}: chưa rõ"])
        actual = flow.get(field_name)
        op = str(leaf.get("op") or "eq")
        expected = leaf.get("value")
        ok = _compare(actual, op, expected)
        return EvalResult(
            TRUE if ok else FALSE,
            [f"Thuộc tính luồng {field_name} = {actual!r} ({op} {expected!r}) → {'ĐẠT' if ok else 'TRƯỢT'}"],
        )
    if kind == "control":
        control = str(leaf.get("control") or "")
        expected = leaf.get("value") is True
        controls = context.get("controls") or {}
        actual = controls.get(control) is True
        ok = actual == expected
        return EvalResult(
            TRUE if ok else FALSE,
            [f"Kiểm soát bù trừ {control} = {_bool_label(actual)} (cần {_bool_label(expected)}) → {'ĐẠT' if ok else 'TRƯỢT'}"],
        )
    if kind == "actor_mode":
        actual = context.get("actor_mode")
        expected = leaf.get("value")
        if actual is None:
            return EvalResult(UNKNOWN, [f"Ngữ cảnh tác nhân: chưa rõ (cần {expected!r})"])
        values = expected if isinstance(expected, list) else [expected]
        ok = actual in values
        return EvalResult(
            TRUE if ok else FALSE,
            [f"Ngữ cảnh tác nhân = {actual} (cần {values!r}) → {'ĐẠT' if ok else 'TRƯỢT'}"],
        )
    if kind == "cvss_match":
        return _eval_cvss_match(leaf, context)
    return EvalResult(UNKNOWN, [f"Toán tử điều kiện không xác định: {kind!r}"])


def evaluate_condition(tree: Mapping[str, Any] | None, context: Mapping[str, Any]) -> EvalResult:
    if not isinstance(tree, Mapping):
        return EvalResult(UNKNOWN, ["Cây điều kiện rỗng hoặc không hợp lệ"])
    if "children" not in tree:
        return _eval_leaf(tree, context)
    op = str(tree.get("op") or "").upper()
    children = tree.get("children") or []
    if not children:
        return EvalResult(UNKNOWN, ["Nhóm điều kiện không có vế nào"])
    results = [evaluate_condition(child, context) for child in children]
    trace: list[str] = []
    for index, result in enumerate(results, start=1):
        prefix = f"Vế {index}: "
        trace.extend(prefix + line for line in result.trace)
    if op == "AND":
        if any(result.is_false for result in results):
            value = FALSE
        elif all(result.is_true for result in results):
            value = TRUE
        else:
            value = UNKNOWN
    elif op == "OR":
        if any(result.is_true for result in results):
            value = TRUE
        elif all(result.is_false for result in results):
            value = FALSE
        else:
            value = UNKNOWN
    else:
        return EvalResult(UNKNOWN, [f"Toán tử {op!r} không hợp lệ"])
    trace.append(f"Kết luận {op}: {value}")
    return EvalResult(value, trace)



def _leaf_false_is_blocking(leaf: Mapping[str, Any], context: Mapping[str, Any]) -> bool:
    kind = leaf.get("type")
    if kind in ("finding_match", "cvss_match"):
        findings = context.get("findings") or []
        patched = {str(item) for item in (context.get("patched_finding_ids") or set())}
        return any(
            isinstance(finding, Mapping) and str(finding.get("finding_id") or "") in patched
            for finding in findings
        )
    if kind == "actor_mode":
        return False
    if kind in ("exposure_flag", "control"):
        return True
    if kind == "flow_attr":
        field = str(leaf.get("field") or "")
        flow = context.get("flow") if isinstance(context.get("flow"), Mapping) else {}
        actual = flow.get(field) if isinstance(flow, Mapping) else None
        expected = leaf.get("value")
        if field == "auth_mode":
            return actual in ("JWT", "MTLS", "OAUTH2", "API_KEY", "PUBLIC_AUTH_ENDPOINT", "WEBHOOK_SIGNATURE") and actual != expected
        if field in (
            "object_level_authz_verified",
            "idempotency_implemented",
            "sensitive_logging_masked",
            "rate_limit_and_lockout_verified",
            "webhook_hmac_and_replay_verified",
        ):
            return actual in ("VERIFIED_TRUE", True)
        return False
    return False


def evaluate_condition_classified(tree: Mapping[str, Any] | None, context: Mapping[str, Any]) -> tuple[EvalResult, bool]:
    """Evaluate a condition tree and classify FALSE as control-blocking vs not-applicable.

    Returns (EvalResult, blocked). blocked=True means FALSE because a protective control is active;
    blocked=False with value FALSE means the rule's prerequisites do not apply (N/A).
    """
    if not isinstance(tree, Mapping):
        return EvalResult(UNKNOWN, ["Cây điều kiện rỗng hoặc không hợp lệ"]), False
    if "children" not in tree:
        result = _eval_leaf(tree, context)
        if result.value == FALSE:
            blocked = _leaf_false_is_blocking(tree, context)
            result.trace.append("→ BỊ CHẶN (kiểm soát bảo vệ đang bật)" if blocked else "→ KHÔNG ÁP DỤNG (điều kiện tiên quyết không xảy ra)")
            return result, blocked
        return result, False
    op = str(tree.get("op") or "").upper()
    children = tree.get("children") or []
    if not children:
        return EvalResult(UNKNOWN, ["Nhóm điều kiện không có vế nào"]), False
    results = [evaluate_condition_classified(child, context) for child in children]
    trace: list[str] = []
    for index, (result, _blocked) in enumerate(results, start=1):
        prefix = f"Vế {index}: "
        trace.extend(prefix + line for line in result.trace)
    if op == "AND":
        false_na = any(result.value == FALSE and not blocked for result, blocked in results)
        false_blocked = any(result.value == FALSE and blocked for result, blocked in results)
        unknown = any(result.value == UNKNOWN for result, _blocked in results)
        if false_na:
            value, blocked = FALSE, False
        elif false_blocked:
            value, blocked = FALSE, True
        elif unknown:
            value, blocked = UNKNOWN, False
        else:
            value, blocked = TRUE, False
    elif op == "OR":
        if any(result.value == TRUE for result, _blocked in results):
            value, blocked = TRUE, False
        elif any(result.value == UNKNOWN for result, _blocked in results):
            value, blocked = UNKNOWN, False
        elif any(result.value == FALSE and blocked for result, blocked in results):
            value, blocked = FALSE, True
        else:
            value, blocked = FALSE, False
    else:
        return EvalResult(UNKNOWN, [f"Toán tử {op!r} không hợp lệ"]), False
    suffix = " (KHÔNG ÁP DỤNG)" if value == FALSE and not blocked else (" (BỊ CHẶN)" if value == FALSE and blocked else "")
    trace.append(f"Kết luận {op}: {value}{suffix}")
    return EvalResult(value, trace), blocked

def condition_summary(tree: Mapping[str, Any] | None) -> str:
    """Short human-readable summary for UI/logs (no raw JSON)."""
    if not isinstance(tree, Mapping):
        return "Không có điều kiện"
    if "children" not in tree:
        return _leaf_summary(tree)
    op = str(tree.get("op") or "AND").upper()
    parts = [condition_summary(child) for child in (tree.get("children") or [])]
    joiner = " VÀ " if op == "AND" else " HOẶC "
    return joiner.join(parts) if parts else "Không có điều kiện"


def _leaf_summary(leaf: Mapping[str, Any]) -> str:
    kind = leaf.get("type")
    if kind == "exposure_flag":
        return f"{leaf.get('flag')} = {'Bật' if leaf.get('value') is True else 'Tắt'}"
    if kind == "finding_match":
        return f"Finding {leaf.get('jira_tag') or 'bất kỳ'} mức {', '.join(leaf.get('severities') or []) or 'bất kỳ'}"
    if kind == "flow_attr":
        return f"{leaf.get('field')} {leaf.get('op')} {leaf.get('value')}"
    if kind == "control":
        return f"Kiểm soát {leaf.get('control')} = {'Bật' if leaf.get('value') is True else 'Tắt'}"
    if kind == "actor_mode":
        value = leaf.get("value")
        return f"Tác nhân = {', '.join(value) if isinstance(value, list) else value}"
    if kind == "cvss_match":
        parts = []
        if leaf.get("attack_vector"):
            parts.append(f"AV {leaf.get('attack_vector')}")
        if leaf.get("privileges_required"):
            parts.append(f"PR {leaf.get('privileges_required')}")
        if leaf.get("min_cvss3_score") is not None:
            parts.append(f"score ≥ {leaf.get('min_cvss3_score')}")
        if leaf.get("zones"):
            parts.append(f"Zone {', '.join(leaf.get('zones') or [])}")
        if leaf.get("privilege_tiers"):
            parts.append(f"bậc {', '.join(leaf.get('privilege_tiers') or [])}")
        return "CVSS match: " + (", ".join(parts) if parts else "bất kỳ")
    return "Điều kiện"
