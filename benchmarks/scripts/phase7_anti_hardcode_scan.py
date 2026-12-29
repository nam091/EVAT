#!/usr/bin/env python3
"""Static anti-hardcode scan for Milestone 6 Cloud & IaC code.

Scans production source trees (backend/app and frontend/src) for benchmark
dataset identifiers, Terraform resource addresses/names, account/tag markers
and blind-rename markers. The workspace is not a git checkout, so the scan
covers the full source trees instead of a diff.
"""
from __future__ import annotations

import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SCOPES = [ROOT / "backend" / "app", ROOT / "frontend" / "src"]
REPORT_PATH = ROOT / "benchmarks" / "reports" / "phase7_anti_hardcode_scan.json"

PATTERNS = [
    ("dataset_name", r"terragoat|bridgecrewio|terragot"),
    ("dataset_account", r"123456789012|acme-dev"),
    ("dataset_tag", r"d68d2897|nimrodkor|tsmithv11"),
    ("dataset_resource_address", r"aws_s3_bucket\.(?:data|financials|logs|operations|flowbucket)|aws_instance\.(?:web_host|db_app)|aws_db_instance\.default|aws_security_group\.web-node|aws_kms_key\.logs_key|aws_vpc\.web_vpc|aws_subnet\.web_subnet|azurerm_resource_group\.example|azurerm_mssql_server\.mssql|azurerm_storage_account\.security_storage_account|google_storage_bucket\.terragoat_website|google_sql_database_instance\.master_instance|google_compute_disk\.unencrypted_disk|azurerm_mysql_server\.example|google_bigquery_dataset\.dataset|aws_iam_role\.ec2role|aws_iam_instance_profile\.ec2profile|aws_ebs_volume\.web_host_storage"),
    ("dataset_resource_name", r"security_storage_account|terragoat_website|web_host_storage|app1-rds-cluster|monitoring-framework|unencrypted_disk|master_instance|terragoat-dev|terragot-dev|securitystorageaccount"),
    ("blind_rename_marker", r"renamed-[0-9a-f]{10}-"),
    ("blind_seed", r"20261229"),
    ("dataset_source_file", r"terraform/(?:aws|azure|gcp)/[a-z0-9_-]+\.tf"),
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
