from __future__ import annotations

import json
from functools import lru_cache
from pathlib import Path
from typing import Any

_KNOWLEDGE_DIR = Path(__file__).resolve().parents[1] / "knowledge"
TCVN_DISCLAIMER = "Ánh xạ tham chiếu kỹ thuật (sơ bộ)"
TCVN_STATUS_LABELS = {
    "COMPLIANT": "Chưa có phát hiện",
    "PARTIAL": "Cần rà soát",
    "AT_RISK": "Cần ưu tiên",
}


@lru_cache
def tcvn_config() -> dict[str, Any]:
    return json.loads((_KNOWLEDGE_DIR / "tcvn_11930.json").read_text(encoding="utf-8"))


def finding_tcvn_group_ids(finding: dict[str, Any], config: dict[str, Any] | None = None) -> list[str]:
    config = config or tcvn_config()
    domain = str(finding.get("source_domain") or "").upper()
    stride = {str(x).upper() for x in (finding.get("stride_labels") or [])}
    haystack = " ".join(
        str(finding.get(k) or "") for k in ("title", "description", "vuln_id", "cve", "recommendation")
    ).lower()
    groups = [g["id"] for g in config["groups"]]
    by_domain: dict[str, list[str]] = {}
    for group in config["groups"]:
        for d in group.get("source_domains") or []:
            by_domain.setdefault(str(d).upper(), []).append(group["id"])
    primary: list[str] = []
    if domain == "NETWORK":
        primary = ["NETWORK"]
    elif domain == "AD":
        primary = ["IAM"]
    elif domain == "K8S":
        primary = ["HOST_APP"]
    elif domain == "VA":
        primary = ["HOST_APP"]
    elif domain == "HOST_AUDIT":
        if "R" in stride or any(token in haystack for token in ("audit", "auditd", "sysmon", "event log", "eventlog", "logging", "central log", "log retention", "siem")):
            primary = ["MONITORING"]
        elif "S" in stride or any(token in haystack for token in ("account", "mfa", "multi-factor", "authentication", "password", "logon", "login", "xác thực", "tài khoản")):
            primary = ["IAM"]
        else:
            primary = ["HOST_APP"]
    else:
        primary = by_domain.get(domain, ["HOST_APP"])
    if "R" in stride and "MONITORING" not in primary and any(token in haystack for token in ("audit", "log", "sysmon", "auditd", "repudiation")):
        primary.append("MONITORING")
    if "S" in stride and "IAM" not in primary and domain == "HOST_AUDIT":
        primary.append("IAM")
    return [g for g in primary if g in groups]


def finding_tcvn_groups(finding: dict[str, Any]) -> list[dict[str, str]]:
    config = tcvn_config()
    ids = finding_tcvn_group_ids(finding, config)
    by_id = {g["id"]: g for g in config["groups"]}
    return [{"id": gid, "name": by_id[gid]["name"]} for gid in ids if gid in by_id]


def severity_to_tcvn_level(severity: str) -> int:
    config = tcvn_config()
    return max(0, min(4, int(config["severity_to_level"].get(str(severity or "").upper(), 1))))
