from __future__ import annotations
import json, os, sys, time
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent))
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "adapters"))
from sac_api import SacApi, cleanup_projects, ROOT
from microsecend_adapter import load_dfd, load_rules, to_sac_yaml, cleartext_flows

BASE = ROOT / "benchmarks/datasets/microSecEnD/dataset"
OUT = ROOT / "benchmarks/reports/suite_3_microsecend_dfd.json"
REPRESENTATIVES = [
    "georgwittberger_apache-spring-boot-microservice-example",
    "anilallewar_microservices-basics-spring-boot",
    "callistaenterprise_blog-microservices",
]
MAPPED = {
    "R04": "FLOW-001", "R05": "FLOW-001", "R06": "FLOW-001", "R07": "FLOW-001",
    "R13": "TC-02", "R14": "TC-02",
}

def main():
    api = SacApi()
    report = {"suite": 3, "started_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "diagrams": [], "screenshots_projects": []}
    kept = []
    try:
        for idx, d in enumerate(sorted(os.listdir(BASE))):
            f = BASE / d / f"{d}.json"
            if not f.exists():
                continue
            dfd = load_dfd(f)
            if "services" not in dfd:
                continue
            rules_path = BASE / d / f"{d}_rules_model_items.json"
            rules = load_rules(rules_path) if rules_path.exists() else {}
            yaml_text, meta = to_sac_yaml(dfd)
            pid = api.create_project(f"Bench S3 {idx:02d} {int(time.time()*1000)}")
            row = {"name": d, "assets": len(meta["assets"]), "flows": len(meta["flows"]), "rules_total": len(rules),
                   "violations": sorted(k for k, v in rules.items() if v.get("verdict") is False),
                   "satisfied": sorted(k for k, v in rules.items() if v.get("verdict") is True),
                   "cleartext_flows": cleartext_flows(meta["flows"])}
            try:
                st_y, body_y, _ = api.import_yaml(pid, yaml_text, mode="replace")
                row["yaml_import_status"] = st_y
                if st_y not in (200, 201):
                    row["error"] = f"yaml import {st_y}: {str(body_y)[:300]}"
                    report["diagrams"].append(row); cleanup_projects([pid]); continue
                st_a, assets, _ = api.request("GET", f"/projects/{pid}/assets")
                assets = assets if st_a == 200 and isinstance(assets, list) else []
                by_key = {a["asset_key"]: a for a in assets}
                entry = next((a for a in assets if a.get("zone") == "EXTERNAL"), assets[0] if assets else None)
                target = next((a for a in assets if a.get("zone") == "DATA"), assets[-1] if assets else None)
                st_r, risk_res, _ = api.request("POST", f"/projects/{pid}/risks/auto-generate")
                row["auto_risk_status"] = st_r
                row["risks_created"] = risk_res.get("created") if isinstance(risk_res, dict) else None
                row["risks_total"] = risk_res.get("total") if isinstance(risk_res, dict) else None
                st_p, posture, _ = api.request("POST", f"/projects/{pid}/simulations/posture-check")
                row["posture_status"] = st_p
                if st_p == 200 and isinstance(posture, dict):
                    row["posture_confidence"] = (posture.get("confidence") or {}).get("score")
                    row["posture_summary"] = posture.get("summary")
                    row["posture_checks"] = [{k: c.get(k) for k in ("id", "status", "title")} for c in (posture.get("toxic_combinations") or []) + (posture.get("dynamic_playbooks") or [])]
                st_f, findings, _ = api.request("GET", f"/projects/{pid}/findings")
                findings = findings if st_f == 200 and isinstance(findings, list) else []
                row["findings_count"] = len(findings)
                row["finding_rule_ids"] = sorted({str(x.get("rule_id")) for x in findings if x.get("rule_id")})
                st_rl, risks, _ = api.request("GET", f"/projects/{pid}/risks")
                risks = risks if st_rl == 200 and isinstance(risks, list) else []
                row["risks_count"] = len(risks)
                row["risk_rule_ids"] = sorted({str(x.get("rule_id")) for x in risks if x.get("rule_id")})
                flow001 = "FLOW-001" in row["risk_rule_ids"]
                tc02_fail = any(c.get("id") == "TC-02" and c.get("status") == "FAIL" for c in (row.get("posture_checks") or []))
                mapped_results = []
                for rid, proxy in MAPPED.items():
                    if rid not in rules:
                        continue
                    expected_violation = rules[rid].get("verdict") is False
                    detected = flow001 if proxy == "FLOW-001" else tc02_fail
                    if expected_violation and detected: outcome = "TP"
                    elif expected_violation and not detected: outcome = "FN"
                    elif not expected_violation and detected: outcome = "FP"
                    else: outcome = "TN"
                    mapped_results.append({"rule": rid, "proxy": proxy, "expected_violation": expected_violation, "detected": detected, "outcome": outcome})
                row["mapped_rule_results"] = mapped_results
                row["unmapped_rules"] = sorted(k for k in rules if k not in MAPPED)
                if entry and target:
                    st_s, sim, _ = api.request("POST", f"/projects/{pid}/simulations/run", json_body={
                        "entry_asset_id": entry["asset_id"], "target_asset_id": target["asset_id"], "actor_mode": "COMPROMISED"
                    })
                    row["simulation_status"] = st_s
                    if st_s == 200 and isinstance(sim, dict):
                        row["simulation_summary"] = sim.get("summary")
                        row["simulation_steps"] = len(sim.get("steps") or [])
                        row["entry_asset"] = entry.get("asset_key"); row["target_asset"] = target.get("asset_key")
                if d in REPRESENTATIVES:
                    kept.append(pid)
                    report["screenshots_projects"].append({"name": d, "project_id": pid, "assets": len(assets), "flows": len(meta["flows"])})
                    row["kept_project_id"] = pid
                else:
                    cleanup_projects([pid])
            except Exception as exc:
                row["error"] = f"{type(exc).__name__}: {exc}"
                if pid not in kept:
                    cleanup_projects([pid])
            report["diagrams"].append(row)
            print(f"suite3 {idx+1} {d} assets={row.get('assets')} flows={row.get('flows')} findings={row.get('findings_count')} conf={row.get('posture_confidence')}", flush=True)
    finally:
        api.close()
    # aggregate mapped rules
    agg = {}
    for rid in MAPPED:
        outs = [m["outcome"] for d in report["diagrams"] for m in d.get("mapped_rule_results", []) if m["rule"] == rid]
        agg[rid] = {k: outs.count(k) for k in ("TP", "FP", "FN", "TN")}
    report["summary"] = {
        "diagrams": len(report["diagrams"]),
        "assets_total": sum(d.get("assets", 0) for d in report["diagrams"]),
        "flows_total": sum(d.get("flows", 0) for d in report["diagrams"]),
        "findings_total": sum(d.get("findings_count", 0) for d in report["diagrams"]),
        "mapped_rule_outcomes": agg,
        "unmapped_rules": sorted({r for d in report["diagrams"] for r in d.get("unmapped_rules", [])}),
        "errors": [d["name"] for d in report["diagrams"] if d.get("error")],
    }
    report["finished_at"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    OUT.write_text(json.dumps(report, ensure_ascii=False, indent=2))
    print("WROTE", OUT, "kept", len(kept), flush=True)

if __name__ == "__main__":
    main()
