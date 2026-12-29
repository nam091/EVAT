#!/usr/bin/env python3
"""Verify the network dataset, adapter, bundles, manifests and Phase 8 script SHA-256 lock."""
from __future__ import annotations

import hashlib
import json
import sys
import zipfile
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
LOCK_PATH = ROOT / "benchmarks" / "integrity" / "network_sha256.json"
REPORT_PATH = ROOT / "benchmarks" / "reports" / "phase8_sha_verify.json"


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
    verify("phase8_script", lock["phase8_script"]["path"], lock["phase8_script"]["sha256"])
    verify("phase8_anti_hardcode_script", lock["phase8_anti_hardcode_script"]["path"], lock["phase8_anti_hardcode_script"]["sha256"])
    for key, item in lock["manifests"].items():
        verify(f"manifest_{key}", item["path"], item["sha256"])
    for group, items in lock["bundles"].items():
        for name, item in items.items():
            verify(f"bundle_{group}_{name}", item["path"], item["sha256"])

    normal_manifest = json.loads((ROOT / lock["manifests"]["normal"]["path"]).read_text(encoding="utf-8"))
    blind_manifest = json.loads((ROOT / lock["manifests"]["blind"]["path"]).read_text(encoding="utf-8"))
    dataset_ok = (
        normal_manifest.get("dataset_sha256")
        == blind_manifest.get("dataset_sha256")
        == lock["dataset"]["dataset_sha256"]
    )
    adapter_manifest_ok = (
        normal_manifest.get("adapter_sha256")
        == blind_manifest.get("adapter_sha256")
        == lock["adapter"]["sha256"]
    )
    blind_seed_ok = (
        blind_manifest.get("blind_rename") is True
        and blind_manifest.get("blind_rename_seed") == lock["blind_rename"]["seed"]
        and normal_manifest.get("blind_rename") is False
    )

    source_checks: list[dict] = []
    for group, manifest in (("normal", normal_manifest), ("blind", blind_manifest)):
        for rel in manifest.get("source_files", []):
            path = ROOT / lock["dataset"]["source_dir"] / rel
            actual = sha256(path) if path.is_file() else None
            source_checks.append({"group": group, "file": rel, "actual": actual, "ok": actual is not None})
    source_files_ok = all(item["ok"] for item in source_checks) and len(source_checks) == lock["dataset"]["source_files_count"] * 2

    entry_checks: list[dict] = []
    for group, manifest, base in (
        ("normal", normal_manifest, ROOT / "benchmarks/reports/network_lan_wan"),
        ("blind", blind_manifest, ROOT / "benchmarks/reports/network_lan_wan_blind"),
    ):
        zip_entries: dict[str, str] = {}
        for zip_name in ("enterprise_bundle.zip", "cisco_batfish.zip"):
            with zipfile.ZipFile(base / zip_name) as archive:
                for name in archive.namelist():
                    zip_entries[name] = hashlib.sha256(archive.read(name)).hexdigest()
        for source_group, items in manifest.get("groups", {}).items():
            for item in items:
                entry = item["entry"]
                actual = zip_entries.get(entry)
                entry_checks.append(
                    {
                        "group": group,
                        "source_group": source_group,
                        "source": item["source"],
                        "entry": entry,
                        "expected": item["output_sha256"],
                        "actual": actual,
                        "ok": actual == item["output_sha256"],
                    }
                )
        for source, entry in manifest.get("file_map", {}).items():
            entry_checks.append(
                {
                    "group": group,
                    "source": source,
                    "entry": entry,
                    "ok": entry in zip_entries,
                }
            )
    entries_ok = all(item["ok"] for item in entry_checks)

    result = {
        "generated_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "lock": str(LOCK_PATH.relative_to(ROOT)),
        "checks": checks,
        "source_files_ok": source_files_ok,
        "entry_checks": entry_checks,
        "entries_ok": entries_ok,
        "dataset_sha256_match": dataset_ok,
        "adapter_sha256_match": adapter_manifest_ok,
        "blind_seed_match": blind_seed_ok,
        "all_ok": all(item["ok"] for item in checks) and source_files_ok and entries_ok and dataset_ok and adapter_manifest_ok and blind_seed_ok,
    }
    REPORT_PATH.parent.mkdir(parents=True, exist_ok=True)
    REPORT_PATH.write_text(json.dumps(result, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    print(json.dumps(result, indent=2, ensure_ascii=False))
    return 0 if result["all_ok"] else 1


if __name__ == "__main__":
    sys.exit(main())
