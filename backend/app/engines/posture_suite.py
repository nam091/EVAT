"""Universal automated posture suite (pure engine, no DB/HTTP).

Runs on any diagram using attribute-based selectors (no hard-coded node names):
1. Model Confidence Score (0-100) + Drift Warnings (Shadow Assets in unmapped VA queue)
2. Toxic Combinations TC-01..TC-04
3. Dynamic Playbooks PB-01..PB-03 (replayable via attack_simulator)
4. Assume Breach & Blast Radius (DMZ/APP nodes)
5. Choke Points aggregated from failing playbook paths
"""
from __future__ import annotations

from collections import deque
from typing import Any, Mapping, Sequence

from app.engines.attack_simulator import asset_view, finding_view, flow_view, simulate_attack
from app.knowledge.catalog import PEOPLE_COMPONENT_TYPE, IDENTITY_CONTROL_FLAGS, asset_privilege_tier

VERIFY_FIELDS = (
    "idempotency_implemented",
    "object_level_authz_verified",
    "sensitive_logging_masked",
    "rate_limit_and_lockout_verified",
    "webhook_hmac_and_replay_verified",
)
CLEARTEXT_PROTOCOLS = {"http", "ldap", "ftp", "telnet", "smb"}
CROWN_ZONES = {"DATA"}
CROWN_TYPES = {"database", "storage_nas", "vault_kms"}
WAF_TYPES = {"waf_proxy", "firewall", "bastion_vpn"}
ACTIVE_VA_STATUSES = {"OPEN"}


def _get(obj: Any, key: str, default: Any = None) -> Any:
    if isinstance(obj, Mapping):
        return obj.get(key, default)
    return getattr(obj, key, default)


def _protocol(flow_key: str) -> str:
    return flow_key.rsplit(":", 1)[-1].lower() if ":" in flow_key else flow_key.lower()


def _flag_sources(asset: Mapping[str, Any]) -> dict[str, str]:
    raw = (asset.get("selectors") or {}).get("_flag_sources")
    return {str(k): str(v) for k, v in raw.items()} if isinstance(raw, Mapping) else {}


def _is_crown(asset: Mapping[str, Any]) -> bool:
    return asset["zone"] in CROWN_ZONES or asset["component_type"] in CROWN_TYPES


def _check(
    check_id: str,
    group: str,
    title: str,
    status: str,
    detail: str,
    *,
    evidence: Mapping[str, Any] | None = None,
    replay_params: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    return {
        "id": check_id,
        "group": group,
        "title": title,
        "status": status,
        "detail": detail,
        "evidence": dict(evidence or {}),
        "replay_params": dict(replay_params) if replay_params else None,
    }


def _adjacency(flow_views: Sequence[Mapping[str, Any]]) -> dict[str, list[str]]:
    adjacency: dict[str, list[str]] = {}
    for flow in sorted(flow_views, key=lambda item: item["flow_key"]):
        adjacency.setdefault(flow["source_asset_key"], []).append(flow["target_asset_key"])
    return adjacency


def _reach(adjacency: Mapping[str, Sequence[str]], entry_key: str) -> tuple[set[str], dict[str, str | None]]:
    reached = {entry_key}
    parent: dict[str, str | None] = {entry_key: None}
    queue: deque[str] = deque([entry_key])
    while queue:
        current = queue.popleft()
        for target in adjacency.get(current, ()):
            if target not in reached:
                reached.add(target)
                parent[target] = current
                queue.append(target)
    return reached, parent


def _reachability_bitsets(
    asset_keys: Sequence[str],
    adjacency: Mapping[str, Sequence[str]],
) -> tuple[list[str], dict[str, int], list[int], list[int]]:
    keys = sorted(
        set(asset_keys)
        | set(adjacency.keys())
        | {target for targets in adjacency.values() for target in targets}
    )
    index = {key: position for position, key in enumerate(keys)}
    node_count = len(keys)
    adj: list[list[int]] = [[] for _ in range(node_count)]
    radj: list[list[int]] = [[] for _ in range(node_count)]
    for source, targets in adjacency.items():
        source_index = index[source]
        for target in targets:
            target_index = index[target]
            adj[source_index].append(target_index)
            radj[target_index].append(source_index)

    visited = bytearray(node_count)
    order: list[int] = []
    for start in range(node_count):
        if visited[start]:
            continue
        visited[start] = 1
        stack: list[tuple[int, int]] = [(start, 0)]
        while stack:
            node, position = stack[-1]
            if position < len(adj[node]):
                nxt = adj[node][position]
                stack[-1] = (node, position + 1)
                if not visited[nxt]:
                    visited[nxt] = 1
                    stack.append((nxt, 0))
            else:
                order.append(node)
                stack.pop()

    component = [-1] * node_count
    component_count = 0
    for start in reversed(order):
        if component[start] != -1:
            continue
        component[start] = component_count
        stack = [start]
        while stack:
            node = stack.pop()
            for nxt in radj[node]:
                if component[nxt] == -1:
                    component[nxt] = component_count
                    stack.append(nxt)
        component_count += 1

    component_bits = [0] * component_count
    for node, comp in enumerate(component):
        component_bits[comp] |= 1 << node

    dag: list[set[int]] = [set() for _ in range(component_count)]
    indegree = [0] * component_count
    for node in range(node_count):
        comp = component[node]
        for nxt in adj[node]:
            next_comp = component[nxt]
            if comp != next_comp and next_comp not in dag[comp]:
                dag[comp].add(next_comp)
                indegree[next_comp] += 1

    queue: deque[int] = deque(comp for comp in range(component_count) if indegree[comp] == 0)
    topo: list[int] = []
    while queue:
        comp = queue.popleft()
        topo.append(comp)
        for nxt in dag[comp]:
            indegree[nxt] -= 1
            if indegree[nxt] == 0:
                queue.append(nxt)
    for comp in reversed(topo):
        bits = component_bits[comp]
        for nxt in dag[comp]:
            bits |= component_bits[nxt]
        component_bits[comp] = bits
    return keys, index, component, component_bits


def _path_to(parent: Mapping[str, str | None], entry_key: str, target_key: str) -> list[str]:
    path: list[str] = []
    current: str | None = target_key
    while current is not None and current != entry_key:
        path.append(current)
        current = parent.get(current)
    path.append(entry_key)
    path.reverse()
    return path


def _path_keys(result: Mapping[str, Any]) -> list[str]:
    keys: list[str] = []
    for step in result.get("steps") or []:
        key = step.get("asset_key")
        if key and step.get("status") == "EXPLOITED" and key not in keys:
            keys.append(key)
    return keys


def _reached_crown_keys(result: Mapping[str, Any], crown_keys: set[str]) -> list[str]:
    reached: list[str] = []
    for step in result.get("steps") or []:
        key = step.get("asset_key")
        if key in crown_keys and step.get("status") == "EXPLOITED" and key not in reached:
            reached.append(key)
    for key in result.get("summary", {}).get("affected_crown_jewels") or []:
        if key in crown_keys and key not in reached:
            reached.append(key)
    return reached


def _confidence(
    asset_views: Mapping[str, Mapping[str, Any]],
    flow_views: Sequence[Mapping[str, Any]],
    unmapped: Sequence[Any],
) -> dict[str, Any]:
    reasons: list[str] = []
    drift_warnings: list[str] = []
    penalties: dict[str, int] = {}

    cross_tb = [flow for flow in flow_views if flow.get("crosses_trust_boundary")]
    verified_flows = sum(1 for flow in cross_tb if all(flow.get(field) != "UNKNOWN" for field in VERIFY_FIELDS))
    if cross_tb:
        penalty = round((1 - verified_flows / len(cross_tb)) * 25)
        penalties["cross_tb_verification"] = penalty
        if penalty:
            reasons.append(f"{len(cross_tb) - verified_flows}/{len(cross_tb)} luồng cắt Zone chưa xác minh")

    total_flags = 0
    verified_flags = 0
    for asset in asset_views.values():
        sources = _flag_sources(asset)
        for key in asset.get("exposure_flags") or {}:
            total_flags += 1
            if sources.get(key) == "VERIFIED_INGEST":
                verified_flags += 1
    if total_flags:
        penalty = round((1 - verified_flags / total_flags) * 20)
        penalties["flag_evidence"] = penalty
        if penalty:
            reasons.append(f"{total_flags - verified_flags}/{total_flags} cờ phơi nhiễm chỉ khai báo tay")

    people = [asset for asset in asset_views.values() if asset["component_type"] == PEOPLE_COMPONENT_TYPE]
    confirmed_people = 0
    for asset in people:
        sources = _flag_sources(asset)
        if all(sources.get(flag) == "VERIFIED_INGEST" for flag in IDENTITY_CONTROL_FLAGS):
            confirmed_people += 1
    if people:
        penalty = round((1 - confirmed_people / len(people)) * 15)
        penalties["people_identity"] = penalty
        if penalty:
            reasons.append(f"{len(people) - confirmed_people}/{len(people)} tài khoản People chưa xác nhận kiểm soát định danh")

    connected: set[str] = set()
    for flow in flow_views:
        connected.add(flow["source_asset_key"])
        connected.add(flow["target_asset_key"])
    isolated = sorted(asset["asset_key"] for asset in asset_views.values() if asset["asset_key"] not in connected)
    if isolated:
        penalty = min(10, len(isolated) * 2)
        penalties["isolated_assets"] = penalty
        reasons.append(f"{len(isolated)} tài sản cô lập không có luồng")

    open_unmapped = [item for item in unmapped if str(_get(item, "status", "OPEN")) == "OPEN" and int(_get(item, "total_findings", 0) or 0) > 0]
    if open_unmapped:
        penalty = min(20, len(open_unmapped) * 5)
        penalties["shadow_assets"] = penalty
        reasons.append(f"{len(open_unmapped)} tài sản VA chưa ánh xạ vào sơ đồ (Shadow Assets)")
        for item in open_unmapped:
            target = str(_get(item, "unmapped_target", "—"))
            count = int(_get(item, "total_findings", 0) or 0)
            drift_warnings.append(f"{target} · {count} findings chưa ánh xạ")

    raw_score = max(0, min(100, 100 - sum(penalties.values())))
    flow_count = len(flow_views)
    isolated_ratio = (len(isolated) / len(asset_views)) if asset_views else 0.0
    flow_checks_unverifiable = flow_count == 0 or (bool(asset_views) and isolated_ratio >= 0.5)
    cap_penalty = 0
    score = raw_score
    if flow_checks_unverifiable and raw_score > 65:
        cap_penalty = raw_score - 65
        penalties["flow_verification_cap"] = cap_penalty
        if flow_count == 0:
            reasons.append(
                "Sơ đồ chưa có luồng nên các kiểm tra luồng chỉ ở mức NEEDS_CHECK; "
                "điểm tin cậy bị giới hạn tối đa 65%"
            )
        else:
            reasons.append(
                f"{len(isolated)}/{len(asset_views)} tài sản cô lập (tỷ lệ cao) nên các kiểm tra luồng "
                "chỉ ở mức NEEDS_CHECK; điểm tin cậy bị giới hạn tối đa 65%"
            )
        score = 65
    return {
        "score": score,
        "reasons": reasons,
        "drift_warnings": drift_warnings,
        "components": {
            "cross_tb_verified": {"verified": verified_flows, "total": len(cross_tb), "penalty": penalties.get("cross_tb_verification", 0)},
            "flag_evidence": {"verified": verified_flags, "total": total_flags, "penalty": penalties.get("flag_evidence", 0)},
            "people_identity": {"confirmed": confirmed_people, "total": len(people), "penalty": penalties.get("people_identity", 0)},
            "isolated_assets": {"count": len(isolated), "penalty": penalties.get("isolated_assets", 0)},
            "shadow_assets": {"count": len(open_unmapped), "penalty": penalties.get("shadow_assets", 0)},
            "flow_verification_cap": {
                "flows": flow_count,
                "isolated": len(isolated),
                "total_assets": len(asset_views),
                "penalty": cap_penalty,
            },
        },
    }


def _toxic_checks(
    asset_views: Mapping[str, Mapping[str, Any]],
    flow_views: Sequence[Mapping[str, Any]],
    findings: Sequence[Mapping[str, Any]],
) -> list[dict[str, Any]]:
    checks: list[dict[str, Any]] = []
    by_key = {asset["asset_key"]: asset for asset in asset_views.values()}

    direct = sorted(
        flow["flow_key"]
        for flow in flow_views
        if (by_key.get(flow["source_asset_key"]) or {}).get("zone") == "EXTERNAL"
        and (by_key.get(flow["target_asset_key"]) or {}).get("zone") == "DATA"
    )
    if not flow_views:
        checks.append(_check("TC-01", "TOXIC_COMBINATIONS", "Không có luồng trực tiếp EXTERNAL → DATA", "NEEDS_CHECK", "Sơ đồ chưa có luồng để đánh giá."))
    elif direct:
        checks.append(_check("TC-01", "TOXIC_COMBINATIONS", "Không có luồng trực tiếp EXTERNAL → DATA", "FAIL", f"Phát hiện {len(direct)} luồng đi thẳng từ EXTERNAL tới DATA.", evidence={"flows": direct}))
    else:
        checks.append(_check("TC-01", "TOXIC_COMBINATIONS", "Không có luồng trực tiếp EXTERNAL → DATA", "PASS", "Không có luồng trực tiếp EXTERNAL → DATA."))

    weak = sorted(
        flow["flow_key"]
        for flow in flow_views
        if flow.get("crosses_trust_boundary")
        and (flow.get("auth_mode") == "NONE" or _protocol(flow["flow_key"]) in CLEARTEXT_PROTOCOLS)
    )
    if not flow_views:
        checks.append(_check("TC-02", "TOXIC_COMBINATIONS", "Luồng cắt Trust Boundary phải xác thực/mã hóa", "NEEDS_CHECK", "Sơ đồ chưa có luồng để đánh giá."))
    elif weak:
        checks.append(_check("TC-02", "TOXIC_COMBINATIONS", "Luồng cắt Trust Boundary phải xác thực/mã hóa", "FAIL", f"Phát hiện {len(weak)} luồng cắt ranh giới dùng xác thực NONE hoặc giao thức cleartext.", evidence={"flows": weak}))
    else:
        checks.append(_check("TC-02", "TOXIC_COMBINATIONS", "Luồng cắt Trust Boundary phải xác thực/mã hóa", "PASS", "Mọi luồng cắt Trust Boundary đều có xác thực và không dùng giao thức cleartext."))

    admin_violations: list[str] = []
    for asset in asset_views.values():
        if asset["component_type"] != PEOPLE_COMPONENT_TYPE or asset["privilege_tier"] != "PRIVILEGED_ADMIN":
            continue
        key = asset["asset_key"]
        touches_app_data = asset["zone"] in ("APP", "DATA")
        for flow in flow_views:
            if flow["source_asset_key"] == key or flow["target_asset_key"] == key:
                other = flow["target_asset_key"] if flow["source_asset_key"] == key else flow["source_asset_key"]
                if (by_key.get(other) or {}).get("zone") in ("APP", "DATA"):
                    touches_app_data = True
                    break
        if touches_app_data and not (asset["exposure_flags"].get("has_mfa") is True or asset["exposure_flags"].get("has_pam_jit") is True):
            admin_violations.append(key)
    admin_violations.sort()
    if admin_violations:
        checks.append(_check("TC-03", "TOXIC_COMBINATIONS", "Quản trị đặc quyền truy cập APP/DATA phải có MFA hoặc PAM/JIT", "FAIL", f"{len(admin_violations)} tài khoản quản trị đặc quyền thiếu MFA/PAM/JIT: {', '.join(admin_violations)}.", evidence={"assets": admin_violations}))
    else:
        checks.append(_check("TC-03", "TOXIC_COMBINATIONS", "Quản trị đặc quyền truy cập APP/DATA phải có MFA hoặc PAM/JIT", "PASS", "Không có tài khoản quản trị đặc quyền nào truy cập APP/DATA mà thiếu MFA/PAM/JIT."))

    va_findings = [
        finding
        for finding in findings
        if finding.get("jira_tag") == "VA-CVE"
        and finding.get("severity") in ("Critical", "High")
        and str(finding.get("status") or "").upper() in ACTIVE_VA_STATUSES
    ]
    toxic_assets: list[str] = []
    unknown_assets: list[str] = []
    for asset in asset_views.values():
        flags = asset["exposure_flags"]
        if flags.get("is_public_ingress") is not True:
            continue
        key = asset["asset_key"]
        has_cve = any(key in (finding.get("affected_asset_keys") or []) or finding.get("target_key") == key for finding in va_findings)
        if not has_cve:
            continue
        no_netpol = flags.get("has_network_policy_ingress") is False
        root = flags.get("runs_as_root_or_privileged") is True
        if no_netpol or root:
            toxic_assets.append(key)
        elif "has_network_policy_ingress" not in flags and "runs_as_root_or_privileged" not in flags:
            unknown_assets.append(key)
    toxic_assets.sort()
    unknown_assets.sort()
    if toxic_assets:
        checks.append(_check("TC-04", "TOXIC_COMBINATIONS", "Public Ingress + CVE Critical/High + thiếu NetPol/Root", "FAIL", f"Tổ hợp độc hại tại: {', '.join(toxic_assets)}.", evidence={"assets": toxic_assets}))
    elif unknown_assets:
        checks.append(_check("TC-04", "TOXIC_COMBINATIONS", "Public Ingress + CVE Critical/High + thiếu NetPol/Root", "NEEDS_CHECK", f"Thiếu dữ liệu NetPol/Root để kết luận tại: {', '.join(unknown_assets)}.", evidence={"assets": unknown_assets}))
    else:
        checks.append(_check("TC-04", "TOXIC_COMBINATIONS", "Public Ingress + CVE Critical/High + thiếu NetPol/Root", "PASS", "Không có tổ hợp Public Ingress + CVE Critical/High + thiếu NetPol/Root."))
    return checks


def _playbook_result(
    check_id: str,
    title: str,
    *,
    evaluated: int,
    failures: list[dict[str, Any]],
    conditional: bool,
    empty_detail: str,
    pass_detail: str,
    empty_status: str = "NEEDS_CHECK",
) -> dict[str, Any]:
    if failures:
        first = failures[0]
        return _check(
            check_id,
            "DYNAMIC_PLAYBOOKS",
            title,
            "FAIL",
            f"{len(failures)} đường tấn công thành công; ví dụ {first['entry_key']} → {first.get('target_key') or 'đích trọng yếu'}.",
            evidence={"paths": [item["path"] for item in failures], "entry_keys": [item["entry_key"] for item in failures]},
            replay_params=first["replay_params"],
        )
    if evaluated == 0:
        return _check(check_id, "DYNAMIC_PLAYBOOKS", title, empty_status, empty_detail)
    if conditional:
        return _check(check_id, "DYNAMIC_PLAYBOOKS", title, "NEEDS_CHECK", "Có đường đi cần xác minh thêm trước khi kết luận.")
    return _check(check_id, "DYNAMIC_PLAYBOOKS", title, "PASS", pass_detail)


def _playbooks(
    assets: Sequence[Any],
    flows: Sequence[Any],
    risks: Sequence[Any],
    findings: Sequence[Any],
    asset_views: Mapping[str, Mapping[str, Any]],
    flow_views: Sequence[Mapping[str, Any]],
    finding_views: Sequence[Mapping[str, Any]],
    adjacency: Mapping[str, Sequence[str]],
    has_risks: bool,
) -> list[dict[str, Any]]:
    by_key = {asset["asset_key"]: asset for asset in asset_views.values()}
    crown_keys = {asset["asset_key"] for asset in asset_views.values() if _is_crown(asset)}

    def run(entry_id: str, actor_mode: str = "COMPROMISED") -> dict[str, Any]:
        return simulate_attack(assets, flows, risks, findings, entry_asset_id=entry_id, actor_mode=actor_mode)

    def failure(entry: Mapping[str, Any], target_key: str | None, path: Sequence[str]) -> dict[str, Any]:
        target_id = (by_key.get(target_key) or {}).get("asset_id") if target_key else None
        return {
            "entry_key": entry["asset_key"],
            "target_key": target_key,
            "path": list(path),
            "replay_params": {
                "entry_asset_id": entry["asset_id"],
                "target_asset_id": target_id,
                "actor_mode": "COMPROMISED",
            },
        }

    def failure_from_result(entry: Mapping[str, Any], result: Mapping[str, Any], reached: Sequence[str]) -> dict[str, Any]:
        return failure(entry, reached[0] if reached else None, _path_keys(result))

    def fast_failure(entry: Mapping[str, Any], reached: set[str], parent: Mapping[str, str | None]) -> dict[str, Any] | None:
        reached_crown = sorted(key for key in crown_keys if key in reached)
        if not reached_crown:
            return None
        target_key = reached_crown[0]
        return failure(entry, target_key, _path_to(parent, entry["asset_key"], target_key))

    checks: list[dict[str, Any]] = []

    entries = sorted(
        [asset for asset in asset_views.values() if asset["zone"] == "EXTERNAL" or asset["exposure_flags"].get("is_public_ingress") is True],
        key=lambda item: item["asset_key"],
    )
    targets = sorted([asset for asset in asset_views.values() if _is_crown(asset)], key=lambda item: item["asset_key"])
    failures: list[dict[str, Any]] = []
    conditional = False
    for entry in entries:
        if not has_risks:
            reached, parent = _reach(adjacency, entry["asset_key"])
            item = fast_failure(entry, reached, parent)
            if item:
                failures.append(item)
            continue
        result = run(entry["asset_id"])
        reached = _reached_crown_keys(result, crown_keys)
        if reached:
            failures.append(failure_from_result(entry, result, reached))
        elif result["summary"]["conditional_nodes"] > 0 or any(step["status"] == "CONDITIONAL" for step in result["steps"]):
            conditional = True
    checks.append(
        _playbook_result(
            "PB-01",
            "External → Crown Jewel",
            evaluated=len(entries) if targets else 0,
            failures=failures,
            conditional=conditional,
            empty_detail="Thiếu node EXTERNAL/Public Ingress hoặc DATA/Crown Jewel để chạy kịch bản.",
            pass_detail="Không có đường từ EXTERNAL/Public Ingress tới DATA/Crown Jewel.",
        )
    )

    people_entries = sorted(
        [asset for asset in asset_views.values() if asset["component_type"] == PEOPLE_COMPONENT_TYPE and asset["privilege_tier"] in ("STANDARD_USER", "OPERATOR")],
        key=lambda item: item["asset_key"],
    )
    failures = []
    conditional = False
    for entry in people_entries:
        if not has_risks:
            reached, parent = _reach(adjacency, entry["asset_key"])
            item = fast_failure(entry, reached, parent)
            if item:
                failures.append(item)
            continue
        result = run(entry["asset_id"])
        reached = _reached_crown_keys(result, crown_keys)
        escalated = result["summary"]["peak_privilege"] == "PRIVILEGED_ADMIN"
        if reached or escalated:
            failures.append(failure_from_result(entry, result, reached))
        elif result["summary"]["conditional_nodes"] > 0 or any(step["status"] == "CONDITIONAL" for step in result["steps"]):
            conditional = True
    checks.append(
        _playbook_result(
            "PB-02",
            "Phishing → Privilege Escalation",
            evaluated=len(people_entries),
            failures=failures,
            conditional=conditional,
            empty_detail="Không có tài khoản People bậc STANDARD_USER/OPERATOR.",
            pass_detail="Không có tài khoản người dùng thường/vận hành nào leo thang tới PRIVILEGED_ADMIN hoặc chạm DATA.",
            empty_status="PASS",
        )
    )

    candidates = sorted(
        [
            asset
            for asset in asset_views.values()
            if asset["component_type"] == PEOPLE_COMPONENT_TYPE
            and (
                (asset["privilege_tier"] == "PRIVILEGED_ADMIN" and not (asset["exposure_flags"].get("has_mfa") is True or asset["exposure_flags"].get("has_pam_jit") is True))
                or (asset["zone"] == "EXTERNAL" and asset["privilege_tier"] == "OPERATOR")
            )
        ],
        key=lambda item: item["asset_key"],
    )
    failures = []
    conditional = False
    for entry in candidates:
        if not has_risks:
            reached, parent = _reach(adjacency, entry["asset_key"])
            reached_crown = sorted(key for key in crown_keys if key in reached)
            if reached_crown:
                target_key = reached_crown[0]
                path = _path_to(parent, entry["asset_key"], target_key)
                bypass = not any(
                    (by_key.get(key) or {}).get("zone") == "DMZ" or (by_key.get(key) or {}).get("component_type") in WAF_TYPES
                    for key in path
                )
                if bypass:
                    failures.append(failure(entry, target_key, path))
            continue
        result = run(entry["asset_id"])
        reached = _reached_crown_keys(result, crown_keys)
        if reached:
            path = _path_keys(result)
            bypass = not any(
                (by_key.get(key) or {}).get("zone") == "DMZ" or (by_key.get(key) or {}).get("component_type") in WAF_TYPES
                for key in path
            )
            if bypass:
                failures.append(failure_from_result(entry, result, reached))
        elif result["summary"]["conditional_nodes"] > 0 or any(step["status"] == "CONDITIONAL" for step in result["steps"]):
            conditional = True
    checks.append(
        _playbook_result(
            "PB-03",
            "Admin / Vendor Bypass",
            evaluated=len(candidates),
            failures=failures,
            conditional=conditional,
            empty_detail="Không có tài khoản quản trị thiếu MFA/PAM hoặc Vendor EXTERNAL bậc OPERATOR.",
            pass_detail="Không có đường tắt bỏ qua DMZ/WAF tới DATA/Crown Jewel.",
            empty_status="PASS",
        )
    )
    return checks


def _blast_radius(
    assets: Sequence[Any],
    flows: Sequence[Any],
    risks: Sequence[Any],
    findings: Sequence[Any],
    asset_views: Mapping[str, Mapping[str, Any]],
    adjacency: Mapping[str, Sequence[str]],
    has_risks: bool,
) -> tuple[list[dict[str, Any]], int]:
    total_assets = len(asset_views)
    crown_keys = {asset["asset_key"] for asset in asset_views.values() if _is_crown(asset)}
    candidates = sorted(
        [asset for asset in asset_views.values() if asset["zone"] in ("DMZ", "APP")],
        key=lambda item: item["asset_key"],
    )
    rows: list[dict[str, Any]] = []
    reach_keys: list[str] = []
    reach_index: dict[str, int] = {}
    reach_component: list[int] = []
    reach_bits: list[int] = []
    crown_mask = 0
    if not has_risks:
        reach_keys, reach_index, reach_component, reach_bits = _reachability_bitsets(
            [asset["asset_key"] for asset in asset_views.values()], adjacency
        )
        for key in crown_keys:
            position = reach_index.get(key)
            if position is not None:
                crown_mask |= 1 << position
    for asset in candidates:
        if not has_risks:
            key = asset["asset_key"]
            bits = reach_bits[reach_component[reach_index[key]]]
            reached = bits.bit_count()
            crown_bits = bits & crown_mask
            crown: list[str] = []
            while crown_bits:
                lowest = crown_bits & -crown_bits
                crown.append(reach_keys[lowest.bit_length() - 1])
                crown_bits ^= lowest
        else:
            result = simulate_attack(assets, flows, risks, findings, entry_asset_id=asset["asset_id"], actor_mode="COMPROMISED", collect_steps=False)
            reached = int(result["summary"]["exploited_nodes"])
            crown = [key for key in result["summary"]["affected_crown_jewels"] if key in crown_keys]
        rows.append(
            {
                "asset_id": asset["asset_id"],
                "asset_key": asset["asset_key"],
                "zone": asset["zone"],
                "reached_assets": reached,
                "total_assets": total_assets,
                "percent": round((reached / total_assets) * 100, 1) if total_assets else 0.0,
                "crown_jewels_reached": len(crown),
                "crown_jewel_keys": crown,
            }
        )
    rows.sort(key=lambda row: (-row["crown_jewels_reached"], -row["reached_assets"], row["asset_key"]))
    return rows[:10], len(candidates)


def _choke_points(playbooks: Sequence[Mapping[str, Any]], asset_views: Mapping[str, Mapping[str, Any]]) -> list[dict[str, Any]]:
    by_key = {asset["asset_key"]: asset for asset in asset_views.values()}
    counts: dict[str, int] = {}
    for playbook in playbooks:
        if playbook.get("status") != "FAIL":
            continue
        paths = playbook.get("evidence", {}).get("paths") or []
        for path in paths:
            for key in dict.fromkeys(path):
                counts[key] = counts.get(key, 0) + 1
    rows: list[dict[str, Any]] = []
    for key, count in counts.items():
        asset = by_key.get(key) or {}
        if asset.get("component_type") == PEOPLE_COMPONENT_TYPE:
            recommendation = "Bật MFA/PAM/JIT cho tài khoản"
        elif asset.get("exposure_flags", {}).get("is_public_ingress") is True:
            recommendation = "Bật WAF và NetworkPolicy ingress"
        elif _is_crown(asset):
            recommendation = "Phân đoạn và kiểm soát truy cập dữ liệu"
        else:
            recommendation = "Bổ sung kiểm soát tại node"
        rows.append(
            {
                "asset_id": asset.get("asset_id"),
                "asset_key": key,
                "path_count": count,
                "cut_count": count,
                "recommendation": recommendation,
            }
        )
    rows.sort(key=lambda row: (-row["path_count"], row["asset_key"]))
    return rows[:3]


def run_posture_suite(
    assets: Sequence[Any],
    flows: Sequence[Any],
    risks: Sequence[Any],
    findings: Sequence[Any],
    unmapped: Sequence[Any] = (),
) -> dict[str, Any]:
    asset_views: dict[str, dict[str, Any]] = {}
    for asset in assets:
        view = asset_view(asset)
        asset_views[str(view["asset_id"])] = view
    flow_views = [flow_view(flow) for flow in flows]
    finding_views = [finding_view(finding) for finding in findings]
    adjacency = _adjacency(flow_views)
    has_risks = any(str(_get(risk, "review_status", "PENDING")) != "DISMISSED" for risk in risks)
    confidence = _confidence(asset_views, flow_views, unmapped)
    toxic = _toxic_checks(asset_views, flow_views, finding_views)
    playbooks = _playbooks(assets, flows, risks, findings, asset_views, flow_views, finding_views, adjacency, has_risks)
    blast, blast_total = _blast_radius(assets, flows, risks, findings, asset_views, adjacency, has_risks)
    choke_points = _choke_points(playbooks, asset_views)
    all_checks = [*toxic, *playbooks]
    summary = {
        "total_checks": len(all_checks),
        "passed": sum(1 for check in all_checks if check["status"] == "PASS"),
        "failed": sum(1 for check in all_checks if check["status"] == "FAIL"),
        "needs_check": sum(1 for check in all_checks if check["status"] == "NEEDS_CHECK"),
    }
    return {
        "confidence": confidence,
        "toxic_combinations": toxic,
        "dynamic_playbooks": playbooks,
        "blast_radius": blast,
        "blast_radius_total": blast_total,
        "choke_points": choke_points,
        "summary": summary,
    }
