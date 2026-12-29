from __future__ import annotations

import json
from functools import lru_cache
from pathlib import Path

_DIR = Path(__file__).resolve().parent


@lru_cache
def _load(name: str):
    return json.loads((_DIR / name).read_text(encoding="utf-8"))


def cwe_stride_map() -> dict[str, list[str]]:
    return _load("cwe_stride.json")


def cve_cwe_map(override: dict | None = None) -> dict[str, list[str]]:
    base = dict(_load("cve_cwe.json"))
    if isinstance(override, dict):
        for key, value in override.items():
            if isinstance(key, str) and isinstance(value, list):
                base[key.strip().upper()] = value
    return base


def rule_stride_map() -> dict[str, list[str]]:
    return _load("rule_stride.json")


def nessus_family_stride_map() -> dict[str, list[str]]:
    return _load("nessus_family_stride.json")


def guided_prompts() -> dict[str, dict[str, list[str]]]:
    return _load("guided_prompts.json")


EVIDENCE_HINTS: dict[str, str] = {
    "VA": "Thu thập phiên bản dịch vụ bị ảnh hưởng, kết quả kiểm chứng PoC/scan lại và cấu hình liên quan (bản vá, cổng, xác thực).",
    "K8S_PRIV": "Xuất `kubectl get pod -o yaml` của workload và xác nhận securityContext (privileged/hostNetwork/hostPath) cùng chính sách admission.",
    "K8S_NETPOL": "Xuất danh sách NetworkPolicy trong namespace và kiểm chứng luồng traffic thực tế giữa các pod.",
    "K8S_RBAC": "Xuất RoleBinding/ClusterRoleBinding và đối chiếu quyền tối thiểu cần thiết của ServiceAccount.",
    "K8S_SECRET": "Kiểm tra loại Secret, cách workload tham chiếu và xác nhận giá trị đã được che khi thu thập.",
    "K8S_EXPOSE": "Xuất Ingress/Service liên quan, xác nhận TLS và cơ chế xác thực tại điểm vào.",
    "K8S_DEFAULT": "Xuất cấu hình tài nguyên (limits, image tag, ServiceAccount) và đối chiếu tiêu chuẩn vận hành.",
    "NET_ACL": "Xuất đoạn cấu hình rule liên quan (theo thứ tự) và kết quả kiểm chứng kết nối thực tế từ vùng nguồn tới vùng đích.",
    "NET_MGMT": "Xuất cấu hình quản trị thiết bị (telnet/http/snmp) và xác nhận giao thức quản lý an toàn đã được bật.",
    "AD_CRED": "Xuất thuộc tính tài khoản từ BloodHound/AD (SPN, preauth, pwdLastSet, description) và xác nhận trạng thái hiện tại.",
    "AD_PRIV": "Xuất thành viên nhóm đặc quyền và quyền ACL liên quan, đối chiếu với yêu cầu nghiệp vụ.",
    "AD_DELEG": "Xuất thuộc tính delegation (AllowedToDelegate/TrustedForDelegation) và xác nhận phạm vi tin cậy.",
    "AD_DCSYNC": "Xuất ACL trên domain (GetChanges/GetChangesAll) và xác nhận chủ thể không phải Domain Controller hợp lệ.",
}
