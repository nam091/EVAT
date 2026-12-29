from __future__ import annotations
import json, sys, time
from collections import defaultdict
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent))
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "adapters"))
from sac_api import SacApi, cleanup_projects, ROOT
from kalm_adapter import load_docs, split_payload, assets_yaml_for_workloads, expected_for_docs, check_id_for_docs, category_for, blind_rename_docs

BASE = ROOT / "benchmarks/datasets/Kalm-Benchmark/manifests"
OUT = ROOT / "benchmarks/reports/suite_2_kalm_k8s.json"
RISKY_TRUE = {
    "is_public_ingress", "has_custom_nginx_snippet", "has_cloud_iam_role", "runs_as_root_or_privileged",
    "mounts_host_path", "has_sensitive_plaintext_env", "has_sensitive_cli_arg", "has_overly_permissive_netpol",
    "has_weak_tls_or_cleartext",
}

def run_one(api, path, idx, rename=False):
    docs = load_docs(path)
    if rename:
        docs = blind_rename_docs(docs, 20261227 + idx)
    payload = split_payload(docs)
    yaml_text, mapping = assets_yaml_for_workloads(docs)
    pid = api.create_project(f"Bench S2 {'R' if rename else 'B'} {idx:03d} {int(time.time()*1000)}")
    try:
        if mapping:
            st_y, body_y, _ = api.import_yaml(pid, yaml_text, mode="replace")
            if st_y not in (200, 201):
                return {"error": f"yaml_import {st_y}: {str(body_y)[:200]}"}
        st, body, _ = api.ingest_k8s(pid, payload)
        if st != 200:
            return {"error": f"ingest_k8s {st}: {str(body)[:200]}"}
        st_a, assets, _ = api.request("GET", f"/projects/{pid}/assets")
        st_f, findings, _ = api.request("GET", f"/projects/{pid}/findings")
        assets = assets if st_a == 200 and isinstance(assets, list) else []
        findings = findings if st_f == 200 and isinstance(findings, list) else []
        flags = {}
        verified = 0; total_flags = 0
        for a in assets:
            ef = a.get("exposure_flags") or {}
            src = (a.get("selectors") or {}).get("_flag_sources") or {}
            for k, v in ef.items():
                total_flags += 1
                if src.get(k) == "VERIFIED_INGEST":
                    verified += 1
                if v is True and k in RISKY_TRUE:
                    flags[k] = True
        risky = sorted(flags)
        rbac_findings = int(body.get("rbac_findings") or 0)
        findings_created = int((body.get("findings") or {}).get("created") or 0)
        detected = bool(findings_created > 0 or rbac_findings > 0 or risky)
        return {
            "workloads": body.get("workloads"), "ingresses": body.get("ingresses"), "rbac_findings": rbac_findings,
            "findings_created": findings_created, "findings_total": len(findings),
            "finding_rule_ids": sorted({str(f.get("rule_id")) for f in findings if f.get("rule_id")}),
            "assets": len(assets), "flags_total": total_flags, "flags_verified_ingest": verified,
            "risky_flags": risky, "detected": detected,
            "unmatched_workloads": body.get("unmatched_workloads") or [],
        }
    finally:
        cleanup_projects([pid])

def main():
    api = SacApi()
    files = sorted(BASE.glob("*.yaml"))
    report = {"suite": 2, "started_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "files": [], "blind_rename": []}
    try:
        for idx, path in enumerate(files):
            try:
                docs = load_docs(path)
                expected = expected_for_docs(docs)
                check_id = check_id_for_docs(docs)
                category = category_for(check_id, path.stem)
                res = run_one(api, path, idx, rename=False)
                res.update({"file": path.name, "check_id": check_id, "category": category, "expected": expected, "docs": len(docs)})
                if expected and "error" not in res:
                    if expected == "alert":
                        res["outcome"] = "TP" if res["detected"] else "FN"
                    else:
                        res["outcome"] = "FP" if res["detected"] else "TN"
                else:
                    res["outcome"] = "SKIP" if not expected else "ERROR"
                report["files"].append(res)
            except Exception as exc:
                report["files"].append({"file": path.name, "error": f"{type(exc).__name__}: {exc}", "outcome": "ERROR"})
            if (idx + 1) % 20 == 0:
                print(f"suite2 base {idx+1}/{len(files)}", flush=True)
        for idx, path in enumerate(files):
            try:
                docs = load_docs(path)
                expected = expected_for_docs(docs)
                check_id = check_id_for_docs(docs)
                res = run_one(api, path, idx, rename=True)
                base = report["files"][idx]
                invariant = False
                if "error" not in res and "error" not in base:
                    invariant = (
                        res.get("detected") == base.get("detected")
                        and res.get("findings_created") == base.get("findings_created")
                        and res.get("rbac_findings") == base.get("rbac_findings")
                        and res.get("risky_flags") == base.get("risky_flags")
                        and res.get("flags_verified_ingest") == base.get("flags_verified_ingest")
                    )
                report["blind_rename"].append({"file": path.name, "check_id": check_id, "expected": expected, "base_detected": base.get("detected"),
                                               "mutated_detected": res.get("detected"), "base_findings": base.get("findings_created"),
                                               "mutated_findings": res.get("findings_created"), "base_rbac": base.get("rbac_findings"),
                                               "mutated_rbac": res.get("rbac_findings"), "base_risky_flags": base.get("risky_flags"),
                                               "mutated_risky_flags": res.get("risky_flags"), "invariant": invariant, "error": res.get("error")})
            except Exception as exc:
                report["blind_rename"].append({"file": path.name, "invariant": False, "error": f"{type(exc).__name__}: {exc}"})
            if (idx + 1) % 20 == 0:
                print(f"suite2 rename {idx+1}/{len(files)}", flush=True)
    finally:
        api.close()
    # aggregate
    cats = defaultdict(lambda: {"total": 0, "TP": 0, "FP": 0, "FN": 0, "TN": 0, "SKIP": 0, "ERROR": 0, "files": []})
    for row in report["files"]:
        cat = row.get("category", "Uncategorized")
        c = cats[cat]
        c["total"] += 1
        c[row.get("outcome", "ERROR")] = c.get(row.get("outcome", "ERROR"), 0) + 1
        c["files"].append(row["file"])
    for c in cats.values():
        tp, fp, fn = c["TP"], c["FP"], c["FN"]
        c["precision"] = round(tp / (tp + fp), 4) if (tp + fp) else None
        c["recall"] = round(tp / (tp + fn), 4) if (tp + fn) else None
    report["summary"] = {
        "files_total": len(files),
        "evaluated": sum(1 for r in report["files"] if r.get("expected") in ("alert", "pass")),
        "TP": sum(1 for r in report["files"] if r.get("outcome") == "TP"),
        "FP": sum(1 for r in report["files"] if r.get("outcome") == "FP"),
        "FN": sum(1 for r in report["files"] if r.get("outcome") == "FN"),
        "TN": sum(1 for r in report["files"] if r.get("outcome") == "TN"),
        "SKIP": sum(1 for r in report["files"] if r.get("outcome") == "SKIP"),
        "ERROR": sum(1 for r in report["files"] if r.get("outcome") == "ERROR"),
        "categories": {k: {kk: vv for kk, vv in v.items() if kk != "files"} for k, v in sorted(cats.items())},
        "blind_rename_total": len(report["blind_rename"]),
        "blind_rename_invariant": sum(1 for r in report["blind_rename"] if r.get("invariant")),
        "blind_rename_errors": sum(1 for r in report["blind_rename"] if r.get("error")),
    }
    report["finished_at"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    OUT.write_text(json.dumps(report, ensure_ascii=False, indent=2))
    print("WROTE", OUT, flush=True)

if __name__ == "__main__":
    main()
