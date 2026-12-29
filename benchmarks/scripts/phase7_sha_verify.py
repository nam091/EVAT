#!/usr/bin/env python3
"""Verify the Terragoat dataset, adapter, manifests and Phase 7 script SHA-256 lock."""
from __future__ import annotations

import hashlib
import json
import sys
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
LOCK_PATH = ROOT / "benchmarks" / "integrity" / "terragoat_sha256.json"
REPORT_PATH = ROOT / "benchmarks" / "reports" / "phase7_sha_verify.json"


def sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def main() -> int:
    lock = json.loads(LOCK_PATH.read_text(encoding="utf-8"))
    checks: list[dict] = []

    def verify(label: str, rel_path: str, expected: str) -> None:
        path = ROOT / rel_path
        exists = path.is_file()
        actual = sha256(path) if exists else None
        checks.append({"label": label, "path": rel_path, "expected": expected, "actual": actual, "ok": exists and actual == expected})

    verify("adapter", lock["adapter"]["path"], lock["adapter"]["sha256"])
    verify("phase7_script", lock["phase7_script"]["path"], lock["phase7_script"]["sha256"])
    verify("phase7_anti_hardcode_script", lock["phase7_anti_hardcode_script"]["path"], lock["phase7_anti_hardcode_script"]["sha256"])
    for key, item in lock["manifests"].items():
        verify(f"manifest_{key}", item["path"], item["sha256"])
    for group, items in lock["tfjson"].items():
        for name, item in items.items():
            verify(f"tfjson_{group}_{name}", item["path"], item["sha256"])
    normal_manifest = json.loads((ROOT / lock["manifests"]["normal"]["path"]).read_text(encoding="utf-8"))
    blind_manifest = json.loads((ROOT / lock["manifests"]["blind"]["path"]).read_text(encoding="utf-8"))
    manifest_checks = []
    for group, manifest, base in (
        ("normal", normal_manifest, "benchmarks/reports/terragoat_tfjson"),
        ("blind", blind_manifest, "benchmarks/reports/terragoat_tfjson_blind"),
    ):
        for name, expected in manifest.get("files_sha256", {}).items():
            actual = sha256(ROOT / base / name)
            manifest_checks.append({"group": group, "file": name, "expected": expected, "actual": actual, "ok": actual == expected})
    dataset_ok = normal_manifest.get("dataset_sha256") == blind_manifest.get("dataset_sha256") == lock["dataset"]["dataset_sha256"]
    adapter_manifest_ok = normal_manifest.get("adapter_sha256") == blind_manifest.get("adapter_sha256") == lock["adapter"]["sha256"]
    result = {
        "generated_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "lock": str(LOCK_PATH.relative_to(ROOT)),
        "checks": checks,
        "manifest_files_sha256": manifest_checks,
        "dataset_sha256_match": dataset_ok,
        "adapter_sha256_match": adapter_manifest_ok,
        "all_ok": all(item["ok"] for item in checks) and all(item["ok"] for item in manifest_checks) and dataset_ok and adapter_manifest_ok,
    }
    REPORT_PATH.parent.mkdir(parents=True, exist_ok=True)
    REPORT_PATH.write_text(json.dumps(result, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    print(json.dumps(result, indent=2, ensure_ascii=False))
    return 0 if result["all_ok"] else 1


if __name__ == "__main__":
    sys.exit(main())
