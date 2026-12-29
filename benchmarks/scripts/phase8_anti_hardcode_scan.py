#!/usr/bin/env python3
"""Static anti-hardcode scan for Milestone 7 Network LAN/WAN code.

Scans production source trees (backend/app and frontend/src) for benchmark
dataset identifiers, hostnames, IP/CIDR literals, VLAN IDs/names, rule names,
file names and blind-rename markers. The workspace is not a git checkout, so
the scan covers the full source trees instead of a diff.
"""
from __future__ import annotations

import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SCOPES = [ROOT / "backend" / "app", ROOT / "frontend" / "src"]
REPORT_PATH = ROOT / "benchmarks" / "reports" / "phase8_anti_hardcode_scan.json"

PATTERNS = [
    ("dataset_name", r"batfish|fortigate-copilot|realistic-sanitized|enterprise_lan_wan|enterprise_firewall_rules|network_lan_wan"),
    ("dataset_hostname", r"\b(?:as1border1|as1border2|as1core1|as2border1|as2border2|as2core1|as2core2|as2dept1|as2dist1|as2dist2|as3border1|as3border2|as3core1|fgt-example|FGT-EXAMPLE|edge-fw|dmz-crown|mgmt-crown|legacy-crown|access-sw-[1-6]|vlan-users|vlan-servers|vlan-mgmt|mgmt-oob|vpn-gw|branch-gw|db-server|app-server|core-sw|wan-edge|dmz-web)\b"),
    ("dataset_ip_cidr", r"\b(?:10\.10\.(?:10|20|30|99)\.\d{1,3}(?:/\d{1,2})?|203\.0\.113\.\d{1,3}(?:/\d{1,2})?|198\.51\.100\.\d{1,3}(?:/\d{1,2})?|192\.0\.2\.\d{1,3}(?:/\d{1,2})?)\b"),
    ("dataset_vlan", r"\bvlan(?:_id)?\s*[:=]\s*(?:10|20|99)\b"),
    ("dataset_rule_name", r"\b(?:FW-ANY-ANY|DMZ-ANY-SERVER|FW-MGMT-EXPOSED|FW-TELNET-USERS|FW-MGMT-VLAN|FW-OOB-MGMT|OOB-CORE|USERS-ANY-SERVER|SERVER-DB|SERVER-APP|VPN-BRANCH|DMZ-CROWN|OOB-CROWN|USERS-LEGACY-CROWN|FW-CSV-[1-5])\b"),
    ("blind_rename_marker", r"\b(?:host|rule|file)-[0-9a-f]{10}\b"),
    ("blind_seed", r"20261229"),
    ("dataset_source_file", r"(?:cisco_batfish|firewall_csv|network_yaml)/[a-z0-9_.-]+\.(?:cfg|conf|csv|yaml|yml)"),
]

COMPILED = [(name, re.compile(pattern, re.IGNORECASE)) for name, pattern in PATTERNS]


def scan() -> dict:
    violations: list[dict] = []
    files_scanned = 0
    for scope in SCOPES:
        if not scope.exists():
            continue
        for path in sorted(scope.rglob("*")):
            if not path.is_file():
                continue
            if path.suffix.lower() not in {".py", ".ts", ".tsx", ".js", ".jsx", ".css", ".json"}:
                continue
            files_scanned += 1
            try:
                text = path.read_text(encoding="utf-8")
            except UnicodeDecodeError:
                continue
            for line_no, line in enumerate(text.splitlines(), start=1):
                for name, regex in COMPILED:
                    match = regex.search(line)
                    if match:
                        violations.append(
                            {
                                "file": str(path.relative_to(ROOT)),
                                "line": line_no,
                                "pattern": name,
                                "match": match.group(0),
                                "excerpt": line.strip()[:200],
                            }
                        )
    return {
        "scope": ["backend/app", "frontend/src"],
        "mode": "full-tree (workspace has no git metadata)",
        "files_scanned": files_scanned,
        "patterns": [name for name, _ in PATTERNS],
        "violations": violations,
        "violation_count": len(violations),
        "passed": len(violations) == 0,
    }


def main() -> int:
    result = scan()
    REPORT_PATH.parent.mkdir(parents=True, exist_ok=True)
    REPORT_PATH.write_text(json.dumps(result, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    print(json.dumps(result, indent=2, ensure_ascii=False))
    return 0 if result["passed"] else 1


if __name__ == "__main__":
    sys.exit(main())
