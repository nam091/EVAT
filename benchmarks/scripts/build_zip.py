from __future__ import annotations
import json, os, zipfile
from pathlib import Path
ROOT = Path(__file__).resolve().parents[2]
REPORTS = ROOT / "benchmarks/reports"
ZIP_PATH = REPORTS / "sac_mega_benchmark_audit.zip"

def main():
    files = [
        (REPORTS / "SUMMARY.md", "SUMMARY.md"),
        (REPORTS / "summary.json", "summary.json"),
        (REPORTS / "suite_1_tenable_fuzz_stress.json", "suite_1_tenable_fuzz_stress.json"),
        (REPORTS / "suite_2_kalm_k8s.json", "suite_2_kalm_k8s.json"),
        (REPORTS / "suite_3_microsecend_dfd.json", "suite_3_microsecend_dfd.json"),
        (REPORTS / "suite_4_aqagc_scale.json", "suite_4_aqagc_scale.json"),
        (REPORTS / "suite_5_synthetic_200_metamorphic.json", "suite_5_synthetic_200_metamorphic.json"),
        (ROOT / "benchmarks/integrity/git_diff_app.txt", "integrity/git_diff_app.txt"),
        (ROOT / "benchmarks/integrity/manifest_sha256.json", "integrity/manifest_sha256.json"),
        (ROOT / "benchmarks/integrity/integrity_note.txt", "integrity/integrity_note.txt"),
        (ROOT / "benchmarks/integrity/baseline_compare.json", "integrity/baseline_compare.json"),
    ]
    shots = sorted((ROOT / "benchmarks/screenshots").glob("*.png"))
    for s in shots:
        files.append((s, f"screenshots/{s.name}"))
    missing = [str(p) for p, _ in files if not p.exists()]
    if missing:
        raise SystemExit("missing files: " + ", ".join(missing))
    if ZIP_PATH.exists():
        ZIP_PATH.unlink()
    with zipfile.ZipFile(ZIP_PATH, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=9) as z:
        for src, arc in files:
            z.write(src, arc)
    size = ZIP_PATH.stat().st_size
    print(f"ZIP {ZIP_PATH} {size} bytes ({size/1024/1024:.2f} MB) files={len(files)}")
    if size >= 20 * 1024 * 1024:
        raise SystemExit("zip exceeds 20MB")

if __name__ == "__main__":
    main()
