"""Deterministic Design Rule Engine (R1-R8 + configurable TCVN 11930:2017 / CIS rule packs).

Runs completely independently from AI. 3-state verification:
- UNKNOWN -> Co-modeling question (no Jira ticket)
- VERIFIED_FALSE -> TM-Design finding
- VERIFIED_TRUE -> passed control with verification source
No false positives for PUBLIC_AUTH_ENDPOINT (R5b) and WEBHOOK_SIGNATURE (R5c).
"""
from __future__ import annotations

from dataclasses import dataclass, field
from functools import lru_cache
from pathlib import Path
from typing import Any, Mapping

import yaml

from app.engines.fingerprint import make_fingerprint

DEFAULT_RULE_PACK_PATH = Path(__file__).resolve().parent / "rule_packs" / "cis_tcvn_11930.yaml"


@dataclass
class RuleEvaluation:
    findings: list[dict[str, Any]] = field(default_factory=list)
    questions: list[dict[str, Any]] = field(default_factory=list)
    passed_controls: list[dict[str, Any]] = field(default_factory=list)
    asset_flags: dict[str, dict[str, bool]] = field(default_factory=dict)


@lru_cache(maxsize=8)
def load_rule_packs(path: str | None = None) -> list[dict[str, Any]]:
    pack_path = Path(path) if path else DEFAULT_RULE_PACK_PATH
    data = yaml.safe_load(pack_path.read_text(encoding="utf-8")) or {}
    return list(data.get("packs") or [])


def _resolve_field(context: Mapping[str, Any], path: str) -> Any:
    current: Any = context
    for part in path.split("."):
        if isinstance(current, Mapping) and part in current:
            current = current[part]
        else:
            return None
    return current


def _eval_leaf(context: Mapping[str, Any], leaf: Mapping[str, Any]) -> bool:
    actual = _resolve_field(context, str(leaf.get("field", "")))
    op = leaf.get("op")
    expected = leaf.get("value")
    if op == "eq":
        return actual == expected
    if op == "ne":
        return actual != expected
    if op == "in":
        return actual in (expected or [])
    if op == "not_in":
        return actual not in (expected or [])
    if op == "contains_any":
        return bool(set(actual or []) & set(expected or []))
    if op == "contains_all":
        return set(expected or []).issubset(set(actual or []))
    if op == "truthy":
        return bool(actual)
    if op == "falsy":
        return not bool(actual)
    if op == "exists":
        return actual is not None
    if op == "not_exists":
        return actual is None
    return False


def eval_condition(context: Mapping[str, Any], condition: Mapping[str, Any] | None) -> bool:
    if not condition:
        return True
    if "all" in condition:
        return all(eval_condition(context, sub) for sub in condition["all"])
    if "any" in condition:
        return any(eval_condition(context, sub) for sub in condition["any"])
    if "not" in condition:
        return not eval_condition(context, condition["not"])
    return _eval_leaf(context, condition)


def _aggregate_asset_flags(k8s_result: Mapping[str, Any]) -> dict[str, dict[str, bool]]:
    asset_flags: dict[str, dict[str, bool]] = {}
    for wl in k8s_result.get("workloads", []):
        ak = wl.get("asset_key")
        if not ak:
            continue
        cur = asset_flags.setdefault(ak, {k: False for k in wl["exposure_flags"]})
        for key, value in wl["exposure_flags"].items():
            cur[key] = cur.get(key, False) or bool(value)
    for ing in k8s_result.get("ingresses", []):
        ak = ing.get("asset_key")
        if not ak:
            continue
        cur = asset_flags.setdefault(
            ak,
            {
                "is_public_ingress": False,
                "has_custom_nginx_snippet": False,
                "has_cloud_iam_role": False,
                "runs_as_root_or_privileged": False,
                "mounts_host_path": False,
                "has_sensitive_plaintext_env": False,
                "has_sensitive_cli_arg": False,
                "has_network_policy_ingress": False,
                "has_network_policy_egress": False,
                "has_overly_permissive_netpol": False,
            },
        )
        cur["is_public_ingress"] = cur.get("is_public_ingress", False) or bool(ing.get("is_public_ingress"))
        cur["has_custom_nginx_snippet"] = cur.get("has_custom_nginx_snippet", False) or bool(
            ing.get("has_custom_nginx_snippet")
        )
    return asset_flags


def evaluate_design_rules(
    project_id: str,
    assets_by_key: Mapping[str, Any],
    flows_list: list[Mapping[str, Any]],
    k8s_result: Mapping[str, Any],
    *,
    asset_flags_override: Mapping[str, Mapping[str, bool]] | None = None,
    rule_packs: list[Mapping[str, Any]] | None = None,
) -> RuleEvaluation:
    evaluation = RuleEvaluation()
    asset_flags = _aggregate_asset_flags(k8s_result)
    if asset_flags_override:
        for ak, flags in asset_flags_override.items():
            merged = asset_flags.setdefault(ak, {})
            for key, value in flags.items():
                merged[key] = merged.get(key, False) or bool(value)
    evaluation.asset_flags = asset_flags

    def add_finding(
        rule_id: str,
        scope_key: str,
        severity: str,
        title: str,
        evidence: str,
        owner_team: str,
        recommendation: str,
        *,
        sub_id: str = "",
        owner_type: str = "APP",
        affected_asset_keys: list[str] | None = None,
    ) -> None:
        fp_parts = [project_id, scope_key, rule_id] + ([sub_id] if sub_id else [])
        evaluation.findings.append(
            {
                "fingerprint": make_fingerprint(*fp_parts),
                "jira_tag": "TM-Design",
                "rule_id": rule_id,
                "target_key": scope_key,
                "severity": severity,
                "title": title,
                "evidence_summary": evidence,
                "owner_team": owner_team,
                "owner_type": owner_type,
                "recommendation": recommendation,
                "affected_asset_keys": sorted(set(affected_asset_keys or [])),
                "status": "OPEN",
            }
        )

    def add_question(
        rule_id: str,
        flow_key: str,
        owner_team: str,
        field_name: str,
        question: str,
        potential_severity: str,
    ) -> None:
        evaluation.questions.append(
            {
                "rule_id": rule_id,
                "flow_key": flow_key,
                "owner_team": owner_team,
                "verification_field": field_name,
                "current_state": "UNKNOWN",
                "question_for_dev": question,
                "if_false_severity": potential_severity,
            }
        )

    def add_passed(rule_id: str, target_key: str, field_name: str, flow_key: str | None = None) -> None:
        evaluation.passed_controls.append(
            {
                "rule_id": rule_id,
                "target_key": target_key,
                "flow_key": flow_key,
                "verification_field": field_name,
                "source": "flows.verification",
            }
        )

    # ------------------------------------------------------------ Flow rules R1-R5c
    for fl in flows_list:
        fk = fl["flow_key"]
        src, tgt = fl.get("source_asset_key") or fl.get("source", ""), fl.get("target_asset_key") or fl.get("target", "")
        tgt_asset = assets_by_key.get(tgt) or {}
        src_asset = assets_by_key.get(src) or {}
        owner = tgt_asset.get("owner_team") or src_asset.get("owner_team") or "Unassigned-Dev"
        flow_assets = [tgt] if tgt in assets_by_key else ([src] if src in assets_by_key else [])

        data_classes = set(fl.get("data_class") or [])
        auth_mode = str(fl.get("auth_mode") or "NONE").upper()
        op_type = str(fl.get("op_type") or "READ_ONLY").upper()
        has_obj_id = bool(fl.get("has_object_id_param"))

        tgt_flags = asset_flags.get(tgt, {})
        src_flags = asset_flags.get(src, {})
        is_public = bool(
            fl.get("is_public_ingress")
            or tgt_flags.get("is_public_ingress")
            or src_flags.get("is_public_ingress")
            or src_asset.get("zone") == "INTERNET"
        )

        # R1: Race Condition / Double Spend on MONEY_MUTATION
        if op_type == "MONEY_MUTATION":
            state = str(fl.get("idempotency_implemented", "UNKNOWN")).upper()
            if state == "UNKNOWN":
                add_question(
                    "R1", fk, owner, "idempotency_implemented",
                    f"Luồng giao dịch tiền '{fk}' đã cài đặt Idempotency Key + khóa giao dịch DB chống Race Condition/Double Spend chưa?",
                    "High",
                )
            elif state == "VERIFIED_FALSE":
                add_finding(
                    "R1", fk, "High",
                    "Nguy cơ Race Condition / Double Spend trên luồng giao dịch tiền",
                    f"op_type=MONEY_MUTATION, idempotency_implemented=VERIFIED_FALSE trên luồng {fk}",
                    owner,
                    "Bắt buộc áp dụng Idempotency Key phía server kết hợp DB transaction lock / unique constraint.",
                    affected_asset_keys=flow_assets,
                )
            elif state == "VERIFIED_TRUE":
                add_passed("R1", fk, "idempotency_implemented", fk)

        # R2: IDOR / BOLA
        if has_obj_id:
            state = str(fl.get("object_level_authz_verified", "UNKNOWN")).upper()
            if state == "UNKNOWN":
                add_question(
                    "R2", fk, owner, "object_level_authz_verified",
                    f"Luồng '{fk}' nhận tham số định danh đối tượng từ client: backend đã kiểm tra quyền sở hữu đối tượng (BOLA/IDOR) cho từng request chưa?",
                    "High",
                )
            elif state == "VERIFIED_FALSE":
                add_finding(
                    "R2", fk, "High",
                    "Lỗ hổng thiếu kiểm tra phân quyền mức đối tượng (IDOR / BOLA)",
                    f"has_object_id_param=true, object_level_authz_verified=VERIFIED_FALSE trên luồng {fk}",
                    owner,
                    "Áp dụng kiểm tra quyền sở hữu đối tượng phía server dựa trên identity từ token, không tin tham số ID từ client.",
                    affected_asset_keys=flow_assets,
                )
            elif state == "VERIFIED_TRUE":
                add_passed("R2", fk, "object_level_authz_verified", fk)

        # R3: Privilege Change without strong identity context
        if op_type == "PRIVILEGE_CHANGE" and auth_mode in ("API_KEY", "NONE"):
            add_finding(
                "R3", fk, "Critical",
                "Leo thang đặc quyền / Thiếu ngữ cảnh định danh trên luồng thay đổi quyền",
                f"op_type=PRIVILEGE_CHANGE nhưng auth_mode={auth_mode} trên luồng {fk}",
                owner,
                "Chuyển sang xác thực định danh người dùng mạnh (JWT/OAuth2 + MFA/Approval workflow) và ghi vết kiểm toán.",
                affected_asset_keys=flow_assets,
            )

        # R4: Sensitive Logging / Cache Leakage
        if data_classes.intersection({"PII", "AUTH_TOKEN", "FINANCIAL_TX"}):
            state = str(fl.get("sensitive_logging_masked", "UNKNOWN")).upper()
            if state == "UNKNOWN":
                add_question(
                    "R4", fk, owner, "sensitive_logging_masked",
                    f"Luồng '{fk}' chứa dữ liệu {sorted(data_classes)}: đã cấu hình che mờ/loại bỏ PII và Token khỏi application log, trace và cache chưa?",
                    "Medium",
                )
            elif state == "VERIFIED_FALSE":
                add_finding(
                    "R4", fk, "Medium",
                    "Nguy cơ lộ dữ liệu nhạy cảm (PII/Token) qua Log, Trace hoặc Cache",
                    f"data_class={sorted(data_classes)}, sensitive_logging_masked=VERIFIED_FALSE trên luồng {fk}",
                    owner,
                    "Cấu hình log sanitizer loại bỏ header Authorization, token và che mờ trường PII/tài chính trước khi ghi log.",
                    affected_asset_keys=flow_assets,
                )
            elif state == "VERIFIED_TRUE":
                add_passed("R4", fk, "sensitive_logging_masked", fk)

        # R5a / R5b / R5c: Public Ingress Exposure (no false positives on login or webhook)
        if is_public:
            if auth_mode == "NONE" and data_classes != {"PUBLIC"}:
                add_finding(
                    "R5a", fk, "Critical",
                    "Lộ API chứa dữ liệu nhạy cảm ra Internet không có cơ chế xác thực",
                    f"is_public_ingress=true, auth_mode=NONE, data_class={sorted(data_classes)} trên luồng {fk}",
                    owner,
                    "Bổ sung xác thực bắt buộc tại API Gateway/Service hoặc thu hồi public Ingress nếu là dịch vụ nội bộ.",
                    affected_asset_keys=flow_assets,
                )
            elif auth_mode == "PUBLIC_AUTH_ENDPOINT":
                state = str(fl.get("rate_limit_and_lockout_verified", "UNKNOWN")).upper()
                if state == "UNKNOWN":
                    add_question(
                        "R5b", fk, owner, "rate_limit_and_lockout_verified",
                        f"Endpoint đăng nhập/OAuth2 công khai '{fk}' đã bật Rate-Limit, khóa tài khoản chống Brute-force và Credential Stuffing chưa?",
                        "High",
                    )
                elif state == "VERIFIED_FALSE":
                    add_finding(
                        "R5b", fk, "High",
                        "Endpoint xác thực công khai thiếu cơ chế chống Brute-force / Credential Stuffing",
                        f"auth_mode=PUBLIC_AUTH_ENDPOINT, rate_limit_and_lockout_verified=VERIFIED_FALSE trên luồng {fk}",
                        owner,
                        "Áp dụng Rate-Limit theo IP + Account Lockout/Progressive Delay và cảnh báo đăng nhập bất thường.",
                        affected_asset_keys=flow_assets,
                    )
                elif state == "VERIFIED_TRUE":
                    add_passed("R5b", fk, "rate_limit_and_lockout_verified", fk)
            elif auth_mode == "WEBHOOK_SIGNATURE":
                state = str(fl.get("webhook_hmac_and_replay_verified", "UNKNOWN")).upper()
                if state == "UNKNOWN":
                    add_question(
                        "R5c", fk, owner, "webhook_hmac_and_replay_verified",
                        f"Webhook/IPN công khai '{fk}' đã kiểm tra chữ ký HMAC theo thời gian hằng số, timestamp chống Replay và IP allowlist đối tác chưa?",
                        "High",
                    )
                elif state == "VERIFIED_FALSE":
                    add_finding(
                        "R5c", fk, "High",
                        "Webhook/IPN công khai thiếu xác thực chữ ký HMAC hoặc chống Replay Attack",
                        f"auth_mode=WEBHOOK_SIGNATURE, webhook_hmac_and_replay_verified=VERIFIED_FALSE trên luồng {fk}",
                        owner,
                        "Bắt buộc xác thực chữ ký HMAC (constant-time compare), kiểm tra cửa sổ timestamp/nonce chống replay và giới hạn IP đối tác.",
                        affected_asset_keys=flow_assets,
                    )
                elif state == "VERIFIED_TRUE":
                    add_passed("R5c", fk, "webhook_hmac_and_replay_verified", fk)

    # ------------------------------------------------------------ K8s rules R6, R7, R8, R6-SNIPPET
    infra_owner = "Platform-Infra"
    for wl in k8s_result.get("workloads", []):
        ak = wl.get("asset_key") or f"k8s-wl-{wl['name']}"
        flags = wl["exposure_flags"]
        app_owner = (assets_by_key.get(ak) or {}).get("owner_team") or "Unassigned-Dev"
        wl_assets = [ak] if ak in assets_by_key else []

        if (
            not flags.get("has_network_policy_ingress")
            or not flags.get("has_network_policy_egress")
            or flags.get("has_overly_permissive_netpol")
        ):
            severity = "High" if flags.get("is_public_ingress") else "Medium"
            add_finding(
                "R6", ak, severity,
                "Thiếu hoặc mở toang K8s NetworkPolicy kiểm soát kết nối ngang (Lateral Movement)",
                f"Workload '{wl['name']}': has_network_policy_ingress={flags.get('has_network_policy_ingress')}, "
                f"egress={flags.get('has_network_policy_egress')}, "
                f"has_overly_permissive_netpol={flags.get('has_overly_permissive_netpol')}",
                infra_owner,
                "Áp dụng Default-Deny NetworkPolicy và chỉ mở đúng cổng/Pod cần thiết theo sơ đồ DFD; thay rule rỗng {} bằng from/to cụ thể.",
                owner_type="INFRA_SIDECAR",
                affected_asset_keys=wl_assets,
            )

        if flags.get("has_sensitive_plaintext_env") or flags.get("has_sensitive_cli_arg"):
            add_finding(
                "R8", ak, "High",
                "Lộ thông tin nhạy cảm dạng plaintext trong biến môi trường hoặc tham số khởi chạy K8s",
                f"Workload '{wl['name']}': has_sensitive_plaintext_env={flags.get('has_sensitive_plaintext_env')}, "
                f"has_sensitive_cli_arg={flags.get('has_sensitive_cli_arg')}",
                app_owner,
                "Chuyển toàn bộ secret sang Secret Manager/Vault CSI hoặc secretKeyRef; không truyền mật khẩu/token qua args/env plaintext.",
                owner_type="APP",
                affected_asset_keys=wl_assets,
            )

    # R6-SNIPPET: exactly ONE deduplicated finding per Ingress object
    for ing in k8s_result.get("ingresses", []):
        if ing.get("has_custom_nginx_snippet"):
            ing_ak = ing["asset_key"]
            svcs_str = ", ".join(ing.get("backend_services") or []) or "none"
            affected_wls = sorted(
                {
                    wl.get("asset_key") or wl["name"]
                    for wl in k8s_result.get("workloads", [])
                    if set(wl.get("services") or []).intersection(ing.get("backend_services") or [])
                }
            )
            wls_str = ", ".join(affected_wls) or "none"
            affected = [ing_ak] + [ak for ak in affected_wls if ak in assets_by_key]
            add_finding(
                "R6-SNIPPET", ing_ak, "High",
                f"Ingress '{ing['ingress_name']}' sử dụng custom NGINX snippet (nguy cơ tiêm cấu hình / bypass bảo mật)",
                f"Ingress='{ing['ingress_name']}' (hosts={ing.get('hosts')}), has_custom_nginx_snippet=true; "
                f"backend_services=[{svcs_str}], affected_assets=[{wls_str}]",
                infra_owner,
                "Rà soát thay thế configuration-snippet bằng annotation chuẩn hoặc chính sách Gateway API an toàn trên Ingress.",
                sub_id=ing["ingress_name"],
                owner_type="INFRA_SIDECAR",
                affected_asset_keys=affected,
            )

    for rf in k8s_result.get("rbac_findings", []):
        rf_assets = [rf["asset_key"]] if rf["asset_key"] in assets_by_key else []
        subject_label = rf.get("service_account") or rf.get("role_ref") or rf.get("binding") or rf["asset_key"]
        add_finding(
            "R7", rf["asset_key"], rf["severity"],
            f"Cấp quyền RBAC quá mức cho ServiceAccount '{subject_label}'",
            f"{rf['binding']} -> {rf['role_ref']}: {rf['reasons']}",
            infra_owner,
            "Thu hồi quyền wildcard (*)/cluster-admin/secrets không cần thiết; tách ServiceAccount riêng theo nguyên tắc đặc quyền tối thiểu.",
            sub_id=rf["binding"],
            owner_type="INFRA_SIDECAR",
            affected_asset_keys=rf_assets,
        )

    for cmf in k8s_result.get("configmap_findings", []):
        cm_assets = [cmf["asset_key"]] if cmf["asset_key"] in assets_by_key else []
        add_finding(
            "R8-CM", cmf["asset_key"], cmf.get("severity", "High"),
            f"ConfigMap '{cmf['configmap']}' chứa khóa/giá trị nhạy cảm dạng plaintext",
            f"ConfigMap '{cmf['configmap']}' (namespace={cmf.get('namespace') or 'default'}): "
            f"sensitive_keys={cmf.get('sensitive_keys')}; {cmf.get('reasons', '')}",
            infra_owner,
            "Chuyển dữ liệu nhạy cảm khỏi ConfigMap sang Secret/Secret Manager hoặc mã hóa KMS; rà soát quyền đọc ConfigMap.",
            sub_id=cmf["configmap"],
            owner_type="INFRA_SIDECAR",
            affected_asset_keys=cm_assets,
        )

    # ------------------------------------------------------------ Configurable rule packs (TCVN 11930 / CIS)
    packs = rule_packs if rule_packs is not None else load_rule_packs()
    for pack in packs:
        for rule in pack.get("rules") or []:
            rule_id = rule["id"]
            scope = rule.get("scope", "flow")
            severity = rule.get("severity", "Medium")
            owner_type = rule.get("owner_type", "APP" if scope == "flow" else "INFRA_SIDECAR")
            verification_field = rule.get("verification_field")
            if scope == "flow":
                for fl in flows_list:
                    fk = fl["flow_key"]
                    src = fl.get("source_asset_key") or fl.get("source", "")
                    tgt = fl.get("target_asset_key") or fl.get("target", "")
                    tgt_asset = assets_by_key.get(tgt) or {}
                    src_asset = assets_by_key.get(src) or {}
                    owner = tgt_asset.get("owner_team") or src_asset.get("owner_team") or "Unassigned-Dev"
                    tgt_flags = asset_flags.get(tgt, {})
                    src_flags = asset_flags.get(src, {})
                    context = {
                        **fl,
                        "is_public": bool(
                            fl.get("is_public_ingress")
                            or tgt_flags.get("is_public_ingress")
                            or src_flags.get("is_public_ingress")
                            or src_asset.get("zone") == "INTERNET"
                        ),
                        "target_flags": tgt_flags,
                        "source_flags": src_flags,
                    }
                    if not eval_condition(context, rule.get("when")):
                        continue
                    flow_assets = [tgt] if tgt in assets_by_key else ([src] if src in assets_by_key else [])
                    if verification_field:
                        state = str(fl.get(verification_field, "UNKNOWN")).upper()
                        if state == "UNKNOWN":
                            question_text = str(rule.get("question") or f"Luồng '{fk}': {rule['title']}?").format(flow_key=fk)
                            add_question(rule_id, fk, owner, verification_field, question_text, severity)
                        elif state == "VERIFIED_FALSE":
                            add_finding(
                                rule_id, fk, severity, rule["title"],
                                f"{rule_id}: {verification_field}=VERIFIED_FALSE trên luồng {fk}",
                                owner, rule.get("recommendation", ""),
                                owner_type=owner_type, affected_asset_keys=flow_assets,
                            )
                        elif state == "VERIFIED_TRUE":
                            add_passed(rule_id, fk, verification_field, fk)
                    else:
                        add_finding(
                            rule_id, fk, severity, rule["title"],
                            f"{rule_id}: điều kiện vi phạm trên luồng {fk}",
                            owner, rule.get("recommendation", ""),
                            owner_type=owner_type, affected_asset_keys=flow_assets,
                        )
            elif scope == "workload":
                for wl in k8s_result.get("workloads", []):
                    ak = wl.get("asset_key") or f"k8s-wl-{wl['name']}"
                    app_owner = (assets_by_key.get(ak) or {}).get("owner_team") or "Unassigned-Dev"
                    context = {**wl, "asset_key": ak, "owner_team": app_owner}
                    if not eval_condition(context, rule.get("when")):
                        continue
                    team = app_owner if owner_type == "APP" else infra_owner
                    wl_assets = [ak] if ak in assets_by_key else []
                    add_finding(
                        rule_id, ak, severity, rule["title"],
                        f"{rule_id}: workload '{wl['name']}' vi phạm điều kiện kiểm soát",
                        team, rule.get("recommendation", ""),
                        owner_type=owner_type, affected_asset_keys=wl_assets,
                    )

    return evaluation
