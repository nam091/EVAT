from __future__ import annotations
import hashlib, json, os, random, shutil, subprocess, sys, time
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent))
from sac_api import ROOT

INTEG = ROOT / "benchmarks/integrity"
INTEG.mkdir(parents=True, exist_ok=True)

def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()

def build_git_diff():
    mirror = Path("/tmp/sac_integrity_repo")
    if not mirror.exists():
        raise RuntimeError("baseline mirror missing")
    for rel in ["backend/app", "frontend/src", "deploy"]:
        dst = mirror / rel
        if dst.exists():
            shutil.rmtree(dst)
        shutil.copytree(ROOT / rel, dst, ignore=shutil.ignore_patterns("__pycache__", ".pytest_cache"))
    res = subprocess.run(["git", "-C", str(mirror), "diff", "--stat", "backend/app", "frontend/src", "deploy"], capture_output=True, text=True)
    (INTEG / "git_diff_app.txt").write_text(res.stdout)
    note = (
        "Workspace is not a git repository (git rev-parse fatal: not a git repository).\n"
        "To provide the requested literal `git diff --stat backend/app frontend/src deploy` proof, a baseline mirror of\n"
        "backend/app, frontend/src, deploy was created before the audit at /tmp/sac_integrity_repo and committed.\n"
        "At the end of the audit the current trees were copied over the mirror and `git diff --stat backend/app frontend/src deploy`\n"
        "was executed; stdout is stored verbatim in git_diff_app.txt (0 bytes = empty).\n"
        "Independent SHA-256 baseline comparison is in baseline_compare.json.\n"
    )
    (INTEG / "integrity_note.txt").write_text(note)
    return res.returncode, res.stdout, res.stderr

def build_baseline_compare():
    baseline = json.loads((INTEG / "baseline_sha256.json").read_text())
    current = {}
    for rel in ["backend/app", "frontend/src", "deploy", "alembic"]:
        base = ROOT / rel
        for f in sorted(base.rglob("*")):
            if f.is_file() and "__pycache__" not in f.parts and ".pytest_cache" not in f.parts:
                current[str(f.relative_to(ROOT))] = sha256_file(f)
    changed = sorted(k for k in baseline if k in current and baseline[k] != current[k])
    missing = sorted(k for k in baseline if k not in current)
    added = sorted(k for k in current if k not in baseline)
    out = {"baseline_files": len(baseline), "current_files": len(current), "changed": changed, "missing": missing, "added": added, "unchanged": len(baseline) - len(changed) - len(missing)}
    (INTEG / "baseline_compare.json").write_text(json.dumps(out, indent=2))
    return out

def build_manifest():
    manifest = {"generated_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "workspace": str(ROOT), "git_repo": False, "scripts": {}, "datasets": {}, "aqagc_graphs": {}, "synthetic": {}}
    for folder in ["benchmarks/scripts", "benchmarks/adapters"]:
        for f in sorted((ROOT / folder).glob("*")):
            if f.is_file() and f.suffix in (".py", ".mjs", ".js", ".sh"):
                manifest["scripts"][str(f.relative_to(ROOT))] = sha256_file(f)
    # datasets
    dd = ROOT / "benchmarks/datasets/django-DefectDojo/unittests/scans/tenable"
    for f in sorted(dd.rglob("*")):
        if f.is_file():
            manifest["datasets"][str(f.relative_to(ROOT))] = sha256_file(f)
    kalm = ROOT / "benchmarks/datasets/Kalm-Benchmark/manifests"
    for f in sorted(kalm.glob("*.yaml")):
        manifest["datasets"][str(f.relative_to(ROOT))] = sha256_file(f)
    ms = ROOT / "benchmarks/datasets/microSecEnD/dataset"
    for f in sorted(ms.glob("*/*.json")):
        manifest["datasets"][str(f.relative_to(ROOT))] = sha256_file(f)
    # AQAGC hashes from suite4
    s4 = ROOT / "benchmarks/reports/suite_4_aqagc_scale.json"
    if s4.exists():
        data = json.loads(s4.read_text())
        for g in data.get("graphs", []):
            if g.get("sha256"):
                manifest["aqagc_graphs"][g["path"]] = g["sha256"]
    # synthetic generator + 200 YAML hashes
    try:
        sys.path.insert(0, str(ROOT / "benchmarks/scripts"))
        from suite5_synthetic_200 import make_diagram, SEED
        rng = random.Random(SEED)
        hashes = []
        for i in range(200):
            spec = make_diagram(i, rng)
            hashes.append(hashlib.sha256(spec["yaml"].encode()).hexdigest())
        manifest["synthetic"] = {"seed": SEED, "generator_script": "benchmarks/scripts/suite5_synthetic_200.py", "generator_sha256": sha256_file(ROOT / "benchmarks/scripts/suite5_synthetic_200.py"), "diagrams": 200, "yaml_sha256": hashes}
    except Exception as exc:
        manifest["synthetic"] = {"error": f"{type(exc).__name__}: {exc}"}
    (INTEG / "manifest_sha256.json").write_text(json.dumps(manifest, ensure_ascii=False, indent=2))
    return manifest

def main():
    rc, out, err = build_git_diff()
    print("git diff rc", rc, "stdout bytes", len(out), "stderr", err.strip())
    print("baseline", build_baseline_compare())
    m = build_manifest()
    print("manifest scripts", len(m["scripts"]), "datasets", len(m["datasets"]), "aqagc", len(m["aqagc_graphs"]), "synthetic", m["synthetic"].get("diagrams"))

if __name__ == "__main__":
    main()
