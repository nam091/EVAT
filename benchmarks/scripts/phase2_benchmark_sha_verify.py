from __future__ import annotations
import hashlib, importlib.util, json, random, time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
MANIFEST = Path("/tmp/sac_phase1_manifest.json")
OUT = ROOT / "benchmarks/integrity/benchmark_sha256_verify.json"


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def main() -> None:
    manifest = json.loads(MANIFEST.read_text(encoding="utf-8"))
    report = {
        "generated_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "manifest": str(MANIFEST),
        "scripts": {"total": len(manifest["scripts"]), "matched": 0, "mismatched": [], "missing": [], "new_scripts": []},
        "datasets": {"total": len(manifest["datasets"]), "matched": 0, "mismatched": [], "missing": []},
        "aqagc_graphs": {"total": len(manifest["aqagc_graphs"]), "matched": 0, "mismatched": [], "missing": []},
        "synthetic": {"generator_sha256_match": False, "yaml_hashes_total": 0, "yaml_hashes_matched": 0, "mismatched": []},
    }
    for rel, expected in manifest["scripts"].items():
        path = ROOT / rel
        if not path.exists():
            report["scripts"]["missing"].append(rel)
        elif sha256_file(path) == expected:
            report["scripts"]["matched"] += 1
        else:
            report["scripts"]["mismatched"].append({"path": rel, "expected": expected, "actual": sha256_file(path)})
    manifest_scripts = set(manifest["scripts"])
    for path in sorted((ROOT / "benchmarks/scripts").glob("*")):
        if path.is_file() and path.name != "__pycache__":
            rel = str(path.relative_to(ROOT))
            if rel not in manifest_scripts:
                report["scripts"]["new_scripts"].append(rel)

    for rel, expected in manifest["datasets"].items():
        path = ROOT / rel
        if not path.exists():
            report["datasets"]["missing"].append(rel)
        elif sha256_file(path) == expected:
            report["datasets"]["matched"] += 1
        else:
            report["datasets"]["mismatched"].append({"path": rel, "expected": expected, "actual": sha256_file(path)})

    suite4 = json.loads((ROOT / "benchmarks/reports/suite_4_aqagc_scale.json").read_text(encoding="utf-8"))
    by_path = {row.get("path"): row.get("sha256") for row in suite4.get("graphs", []) if row.get("ok")}
    for rel, expected in manifest["aqagc_graphs"].items():
        actual = by_path.get(rel)
        if actual is None:
            report["aqagc_graphs"]["missing"].append(rel)
        elif actual == expected:
            report["aqagc_graphs"]["matched"] += 1
        else:
            report["aqagc_graphs"]["mismatched"].append({"path": rel, "expected": expected, "actual": actual})

    synthetic = manifest["synthetic"]
    generator = ROOT / synthetic["generator_script"]
    report["synthetic"]["generator_sha256_match"] = generator.exists() and sha256_file(generator) == synthetic["generator_sha256"]
    spec = importlib.util.spec_from_file_location("suite5_generator", generator)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    rng = random.Random(synthetic["seed"])
    hashes = []
    for i in range(int(synthetic["diagrams"])):
        diagram = module.make_diagram(i, rng)
        hashes.append(hashlib.sha256(diagram["yaml"].encode("utf-8")).hexdigest())
    expected_hashes = synthetic["yaml_sha256"]
    report["synthetic"]["yaml_hashes_total"] = len(expected_hashes)
    for index, (expected, actual) in enumerate(zip(expected_hashes, hashes)):
        if expected == actual:
            report["synthetic"]["yaml_hashes_matched"] += 1
        else:
            report["synthetic"]["mismatched"].append({"index": index, "expected": expected, "actual": actual})
    if len(hashes) != len(expected_hashes):
        report["synthetic"]["mismatched"].append({"index": "length", "expected": len(expected_hashes), "actual": len(hashes)})

    all_ok = (
        not report["scripts"]["mismatched"] and not report["scripts"]["missing"]
        and not report["datasets"]["mismatched"] and not report["datasets"]["missing"]
        and not report["aqagc_graphs"]["mismatched"] and not report["aqagc_graphs"]["missing"]
        and report["synthetic"]["generator_sha256_match"]
        and report["synthetic"]["yaml_hashes_matched"] == report["synthetic"]["yaml_hashes_total"]
    )
    report["all_ok"] = all_ok
    OUT.write_text(json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8")
    print("WROTE", OUT)
    print(json.dumps({k: report[k] for k in ("scripts", "datasets", "aqagc_graphs", "synthetic", "all_ok")}, ensure_ascii=False, indent=2)[:2500])


if __name__ == "__main__":
    main()
