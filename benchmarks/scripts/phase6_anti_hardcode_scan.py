#!/usr/bin/env python3
"""Static anti-hardcode scan for Milestone 5 AD/Identity Graph code.

Scans production source trees (backend/app and frontend/src) for benchmark
dataset identifiers, sample account names, hostnames, domains and blind-rename
markers. The workspace is not a git checkout, so the scan covers the full
source trees instead of a diff.
"""
from __future__ import annotations

import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SCOPES = [ROOT / "backend" / "app", ROOT / "frontend" / "src"]
REPORT_PATH = ROOT / "benchmarks" / "reports" / "phase6_anti_hardcode_scan.json"

PATTERNS = [
    ("dataset_name", r"cyber[_-]?sim(?:ulator|ulation)?"),
    ("dataset_sample", r"two_day_sample"),
    ("sample_entry_account", r"daniel\.davis004"),
    ("sample_it_account", r"daniel\.thomas070(?:_admin)?"),
    ("sample_group_it", r"\bIT\b"),
    ("sample_host_prefix", r"WS-(?:SAL|IT)-\d+"),
    ("sample_app_host", r"APP-SRV-\d+"),
    ("sample_dc_host", r"DC-0[123]\b"),
    ("sample_domain", r"cyber-sim\.local"),
    ("blind_rename_marker", r"renamed-(?:user|group|host|domain|ou|gpo)-"),
    ("blind_seed", r"20261228"),
    ("attack_row_marker", r"ATK_\d+"),
    ("sample_attack_accounts", r"greg(?:diy|alr)"),
]

CASE_SENSITIVE = {"sample_group_it"}
COMPILED = [
    (name, re.compile(pattern, 0 if name in CASE_SENSITIVE else re.IGNORECASE))
    for name, pattern in PATTERNS
]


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
