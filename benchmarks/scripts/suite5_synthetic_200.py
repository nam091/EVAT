from __future__ import annotations
import argparse, hashlib, json, random, sys, time
from pathlib import Path
import yaml
sys.path.insert(0, str(Path(__file__).resolve().parent))
from sac_api import SacApi, cleanup_projects, project_db_hash, ROOT

OUT = ROOT / "benchmarks/reports/suite_5_synthetic_200_metamorphic.json"
SEED = 20261227
TIERS = ["ANONYMOUS", "STANDARD_USER", "OPERATOR", "PRIVILEGED_ADMIN"]
ACTORS = ["COMPROMISED", "NEGLIGENT", "MALICIOUS_INSIDER"]
SIZES = [6, 8, 10, 12, 15, 20, 25, 30, 40, 50, 60, 80, 100, 120, 150]

def data_node_count(obj) -> int:
    if isinstance(obj, dict):
        return 1 + sum(data_node_count(k) + data_node_count(v) for k, v in obj.items())
    if isinstance(obj, (list, tuple)):
        return 1 + sum(data_node_count(x) for x in obj)
    return 1

def yaml_node_count(text: str) -> int:
    node = yaml.compose(text)
    def walk(n):
        if isinstance(n, yaml.MappingNode):
            return 1 + sum(walk(k) + walk(v) for k, v in n.value)
        if isinstance(n, yaml.SequenceNode):
            return 1 + sum(walk(c) for c in n.value)
        return 1
    return walk(node)

def make_diagram(i: int, rng: random.Random):
    if i < 4:
        n = [10, 30, 60, 100][i]
    else:
        n = rng.choice(SIZES)
    hardened = (i % 5 == 0)
    dmz_bypass = (not hardened) and (i % 3 == 0)
    cycles = (i % 2 == 0)
    shadow = (i % 4 == 0)
    mixed = (i % 2 == 0)
    tier = TIERS[i % 4]
    actor = ACTORS[i % 3]
    assets = []
    # People / external
    people_key = f"p-user-{i}"
    people_zone = "EXTERNAL" if tier in ("ANONYMOUS", "STANDARD_USER") else "APP"
    assets.append({
        "asset_key": people_key, "name": f"User {tier}", "zone": people_zone, "component_type": "people_actor",
        "owner_team": "Bench-S5", "privilege_tier": tier, "actor_label": f"User {tier}",
        "exposure_flags": {
            "has_mfa": True if hardened else (tier == "ANONYMOUS" or rng.random() < 0.4),
            "has_pam_jit": True if hardened else (tier != "OPERATOR" or rng.random() < 0.3),
            "endpoint_edr": True if hardened else rng.random() < 0.5,
        },
            })
    ext_key = f"e-ext-{i}"
    assets.append({
        "asset_key": ext_key, "name": f"External {i}", "zone": "EXTERNAL", "component_type": "external_user",
        "owner_team": "Bench-S5", "exposure_flags": {},     })
    # DMZ
    dmz_keys = []
    for j in range(1 + (i % 2)):
        key = f"w-dmz-{i}-{j}"
        dmz_keys.append(key)
        assets.append({
            "asset_key": key, "name": f"WAF {i}-{j}", "zone": "DMZ", "component_type": "waf_proxy" if j == 0 else "ingress_gateway",
            "owner_team": "Bench-S5",
            "exposure_flags": {
                "is_public_ingress": True,
                "has_network_policy_ingress": True if hardened else rng.random() < 0.5,
                "has_network_policy_egress": True if hardened else rng.random() < 0.5,
                "has_overly_permissive_netpol": False if hardened else (i % 7 == 0),
                "has_custom_nginx_snippet": False if hardened else (i % 11 == 0),
                "runs_as_root_or_privileged": False if hardened else (i % 13 == 0),
            },
                    })
    # DATA
    data_keys = []
    for j in range(1 + (i % 2)):
        key = f"d-data-{i}-{j}"
        data_keys.append(key)
        ctype = "database" if j == 0 else ("storage_nas" if i % 2 == 0 else "cache")
        flags = {
            "has_network_policy_ingress": True if hardened else rng.random() < 0.5,
            "has_network_policy_egress": True if hardened else rng.random() < 0.5,
            "runs_as_root_or_privileged": False if hardened else rng.random() < 0.5,
            "is_public_ingress": False if hardened else (i % 17 == 0),
            "has_sensitive_plaintext_env": False if hardened else (ctype == "cache" and i % 19 == 0),
        }
        assets.append({
            "asset_key": key, "name": f"Data {i}-{j}", "zone": "DATA", "component_type": ctype,
            "owner_team": "Bench-S5", "exposure_flags": flags,         })
    # APP fill
    app_keys = []
    app_types = ["service_api", "k8s_workload", "identity_sso", "siem_logging", "vault_kms", "message_queue"]
    remaining = max(0, n - len(assets))
    for j in range(remaining):
        key = f"a-app-{i}-{j}"
        app_keys.append(key)
        ctype = app_types[j % len(app_types)]
        flags = {
            "runs_as_root_or_privileged": False if hardened else rng.random() < 0.4,
            "has_network_policy_ingress": True if hardened else rng.random() < 0.5,
            "has_network_policy_egress": True if hardened else rng.random() < 0.5,
            "has_weak_tls_or_cleartext": False if hardened else rng.random() < 0.3,
            "has_sensitive_plaintext_env": False if hardened else rng.random() < 0.25,
            "has_mfa": True if hardened else rng.random() < 0.4,
            "has_pam_jit": True if hardened else rng.random() < 0.4,
            "endpoint_edr": True if hardened else rng.random() < 0.5,
        }
        assets.append({
            "asset_key": key, "name": f"App {i}-{j}", "zone": "APP", "component_type": ctype,
            "owner_team": "Bench-S5", "exposure_flags": flags,         })
    # Flows
    flows = {}
    def add_flow(src, dst, protocol="https", auth="JWT", data_class=None, op="WRITE"):
        key = f"{src}->{dst}:{protocol}"
        if key in flows or src == dst:
            return
        flows[key] = {
            "source": src, "target": dst, "protocol": protocol, "port": 443 if protocol in ("https", "grpc") else (5432 if protocol == "postgres-tls" else 80),
            "auth_mode": auth, "data_classification": data_class or ["INTERNAL"], "verified": False, "op_type": op,
        }
    # people/external -> DMZ
    for dk in dmz_keys:
        add_flow(people_key, dk, "https", "JWT" if hardened else "NONE", ["PII"])
        add_flow(ext_key, dk, "https", "JWT" if hardened else "NONE", ["INTERNAL"])
    # DMZ -> APP
    for j, ak in enumerate(app_keys):
        dk = dmz_keys[j % len(dmz_keys)]
        add_flow(dk, ak, "https", "MTLS" if hardened else ("NONE" if j == 0 else ("JWT" if j % 2 == 0 else "NONE")), ["PII", "FINANCIAL_TX"] if j % 3 == 0 else ["INTERNAL"])
    # APP chain + cycles
    for j in range(len(app_keys) - 1):
        add_flow(app_keys[j], app_keys[j + 1], "https", "MTLS" if hardened else ("JWT" if j % 2 == 0 else "NONE"), ["INTERNAL"])
    if cycles and len(app_keys) >= 2:
        add_flow(app_keys[-1], app_keys[0], "https", "MTLS" if hardened else "NONE", ["INTERNAL"])
        add_flow(app_keys[0], dmz_keys[0], "https", "MTLS" if hardened else "NONE", ["INTERNAL"])
    # APP -> DATA
    for j, dk in enumerate(data_keys):
        src = app_keys[j % len(app_keys)] if app_keys else dmz_keys[0]
        add_flow(src, dk, "postgres-tls" if j == 0 else "https", "MTLS" if hardened else ("NONE" if j == 0 else ("JWT" if j % 2 == 0 else "NONE")), ["PII", "FINANCIAL_TX"])
    # DMZ bypass
    if dmz_bypass:
        add_flow(ext_key, data_keys[0], "http", "NONE", ["PII", "FINANCIAL_TX"])
    if not hardened and i % 4 == 1:
        add_flow(dmz_keys[0], data_keys[0], "http", "NONE", ["PII"])
    protected = set()
    def protect(src, dst, protocol="https"):
        protected.add(f"{src}->{dst}:{protocol}")
    protect(people_key, dmz_keys[0], "https")
    protect(ext_key, dmz_keys[0], "https")
    if app_keys:
        protect(dmz_keys[0], app_keys[0], "https")
        protect(app_keys[0], data_keys[0], "postgres-tls")
    else:
        protect(dmz_keys[0], data_keys[0], "postgres-tls")
    if dmz_bypass:
        protect(ext_key, data_keys[0], "http")
    if not hardened and i % 4 == 1:
        protect(dmz_keys[0], data_keys[0], "http")
    if cycles and len(app_keys) >= 2:
        protect(app_keys[-1], app_keys[0], "https")
        protect(app_keys[0], dmz_keys[0], "https")
    removable = [k for k in flows if k not in protected]
    yaml_data = {"version": "1", "assets": assets, "flows": list(flows.values())}
    while data_node_count(yaml_data) > 4800 and removable:
        excess = data_node_count(yaml_data) - 4800
        drop = max(1, min(len(removable), excess // 34))
        for key in removable[-drop:]:
            flows.pop(key, None)
        removable = removable[:-drop]
        yaml_data = {"version": "1", "assets": assets, "flows": list(flows.values())}
    text = yaml.safe_dump(yaml_data, sort_keys=False, allow_unicode=True)
    return {
        "yaml": text,
        "n": len(assets), "flows": len(flows), "hardened": hardened, "dmz_bypass": dmz_bypass, "cycles": cycles,
        "shadow": shadow, "mixed": mixed, "tier": tier, "actor": actor, "people_key": people_key, "ext_key": ext_key,
        "dmz_keys": dmz_keys, "data_keys": data_keys, "app_keys": app_keys,
    }

def finding_payload(pid, i, kind, asset_key, severity):
    fp = hashlib.sha256(f"{pid}-{i}-{kind}".encode()).hexdigest()
    if kind == "VA-CVE":
        md = {"source": "nessus", "attack_vector": "N", "privileges_required": "N", "cvss3_base_score": 9.8, "exploit_available": True, "cvss3_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}
        return {"fingerprint": fp, "jira_tag": "VA-CVE", "owner_type": "APP", "owner_team": "Bench-S5", "severity": severity,
                "title": f"Bench VA-CVE {i}", "rule_id": f"CVE-2025-{i:05d}", "target_key": asset_key, "evidence_summary": "benchmark VA-CVE",
                "recommendation": "patch", "va_metadata": md, "vex_status": "AFFECTED", "status": "OPEN", "disposition": "MITIGATE", "affected_asset_keys": [asset_key]}
    md = {"source": "nessus", "compliance_result": "FAILED", "compliance_check_id": f"BENCH-C-{i:05d}", "compliance_check_name": f"Bench compliance {i}"}
    return {"fingerprint": fp, "jira_tag": "COMPLIANCE", "owner_type": "APP", "owner_team": "Bench-S5", "severity": severity,
            "title": f"Bench Compliance {i}", "rule_id": f"NESSUS-COMP-{i:05d}", "target_key": asset_key, "evidence_summary": "benchmark compliance",
            "recommendation": "fix config", "va_metadata": md, "vex_status": "AFFECTED", "status": "OPEN", "disposition": "MITIGATE", "affected_asset_keys": [asset_key]}

def collect_leaves(tree):
    if not isinstance(tree, dict):
        return []
    if "children" not in tree:
        return [tree]
    out = []
    for c in tree.get("children") or []:
        out.extend(collect_leaves(c))
    return out

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--limit", type=int, default=200)
    args = ap.parse_args()
    rng = random.Random(SEED)
    api = SacApi()
    report = {"suite": 5, "seed": SEED, "started_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "diagrams": [], "ui_projects": []}
    kept = []
    try:
        for i in range(args.limit):
            spec = make_diagram(i, rng)
            pid = api.create_project(f"Bench S5 {i:03d} {int(time.time()*1000)}")
            row = {"index": i, "nodes": spec["n"], "flows": spec["flows"], "hardened": spec["hardened"], "dmz_bypass": spec["dmz_bypass"],
                   "cycles": spec["cycles"], "shadow": spec["shadow"], "mixed_findings": spec["mixed"], "people_tier": spec["tier"], "actor_mode": spec["actor"]}
            try:
                st_y, body_y, _ = api.import_yaml(pid, spec["yaml"], mode="replace")
                row["yaml_status"] = st_y
                if st_y not in (200, 201):
                    row["error"] = f"yaml {st_y}: {str(body_y)[:300]}"
                    report["diagrams"].append(row); cleanup_projects([pid]); continue
                st_a, assets, _ = api.request("GET", f"/projects/{pid}/assets")
                assets = assets if st_a == 200 and isinstance(assets, list) else []
                by_key = {a["asset_key"]: a for a in assets}
                target_key = spec["data_keys"][0]
                target = by_key.get(target_key)
                entry = by_key.get(spec["people_key"]) or next((a for a in assets if a.get("zone") == "EXTERNAL"), assets[0])
                # mixed findings
                if spec["mixed"]:
                    st1, f1, _ = api.request("POST", f"/projects/{pid}/findings", json_body=finding_payload(pid, i, "VA-CVE", target_key, "Critical"))
                    st2, f2, _ = api.request("POST", f"/projects/{pid}/findings", json_body=finding_payload(pid, i, "COMPLIANCE", spec["dmz_keys"][0], "High"))
                    row["findings_created"] = int(st1 == 201) + int(st2 == 201)
                else:
                    row["findings_created"] = 0
                # shadow asset via VA CSV
                if spec["shadow"]:
                    csv_text = f"cve_id,severity,host\nCVE-2025-9{i:04d},High,shadow-{i}.example.test\n"
                    st_v, body_v, _ = api.ingest_va_text(pid, csv_text, filename=f"shadow_{i}.csv")
                    row["shadow_ingest_status"] = st_v
                    row["shadow_unmapped_groups"] = body_v.get("unmapped_groups") if isinstance(body_v, dict) else None
                # auto risks
                st_r, risk_res, _ = api.request("POST", f"/projects/{pid}/risks/auto-generate")
                row["auto_risk_status"] = st_r
                row["risks_created"] = risk_res.get("created") if isinstance(risk_res, dict) else None
                row["risks_total"] = risk_res.get("total") if isinstance(risk_res, dict) else None
                # manual control risk on target
                manual = {
                    "target_type": "NODE", "asset_id": target["asset_id"], "rule_id": "BENCH-CTRL", "source_origin": "MANUAL",
                    "title": "Benchmark target control", "severity": "Critical", "confidence": "INFERRED", "review_status": "PENDING",
                    "required_privilege": "ANONYMOUS", "granted_privilege": "PRIVILEGED_ADMIN",
                    "condition_tree": {"op": "AND", "children": [{"type": "control", "control": "benchmark_block", "value": False}]},
                    "exploit_action_template": "benchmark control flip",
                }
                st_m, manual_res, _ = api.request("POST", f"/projects/{pid}/risks", json_body=manual)
                row["manual_risk_status"] = st_m
                row["manual_risk_id"] = manual_res.get("risk_id") if isinstance(manual_res, dict) else None
                # posture
                st_p, posture, _ = api.request("POST", f"/projects/{pid}/simulations/posture-check")
                row["posture_status"] = st_p
                if st_p == 200 and isinstance(posture, dict):
                    row["posture_confidence"] = (posture.get("confidence") or {}).get("score")
                    row["posture_summary"] = posture.get("summary")
                    row["drift_warnings"] = len((posture.get("confidence") or {}).get("drift_warnings") or [])
                # simulation
                sim_payload = {"entry_asset_id": entry["asset_id"], "target_asset_id": target["asset_id"], "actor_mode": spec["actor"]}
                st_s, sim, _ = api.request("POST", f"/projects/{pid}/simulations/run", json_body=sim_payload)
                row["simulation_status"] = st_s
                if st_s == 200 and isinstance(sim, dict):
                    row["simulation_summary"] = sim.get("summary")
                    row["simulation_steps"] = len(sim.get("steps") or [])
                    row["target_reached"] = sim.get("summary", {}).get("target_reached")
                    row["exploited_target"] = any(s.get("asset_id") == target["asset_id"] and s.get("status") == "EXPLOITED" for s in (sim.get("steps") or []))
                # control flip
                st_rl, risks, _ = api.request("GET", f"/projects/{pid}/risks")
                risks = risks if st_rl == 200 and isinstance(risks, list) else []
                target_risks = [r for r in risks if r.get("target_type") == "NODE" and r.get("asset_id") == target["asset_id"]]
                overrides = {"controls": {"benchmark_block": True}, "exposure_flags": {}, "patched_finding_ids": [], "mitigated_risk_ids": []}
                for r in target_risks:
                    for leaf in collect_leaves(r.get("condition_tree") or {}):
                        typ = leaf.get("type")
                        if typ == "exposure_flag" and leaf.get("flag"):
                            overrides["exposure_flags"].setdefault(target_key, {})[leaf["flag"]] = not (leaf.get("value") is True)
                        elif typ == "control" and leaf.get("control"):
                            overrides["controls"][leaf["control"]] = not (leaf.get("value") is True)
                        elif typ == "finding_match":
                            if r.get("risk_id") and r["risk_id"] not in overrides["mitigated_risk_ids"]:
                                overrides["mitigated_risk_ids"].append(r["risk_id"])
                h_before, _ = project_db_hash(pid)
                st_w, sim_w, _ = api.request("POST", f"/projects/{pid}/simulations/run", json_body={**sim_payload, "what_if_overrides": overrides})
                h_after, _ = project_db_hash(pid)
                row["what_if_status"] = st_w
                row["what_if_db_unchanged"] = h_before == h_after
                if st_w == 200 and isinstance(sim_w, dict):
                    steps = sim_w.get("steps") or []
                    target_steps = [s for s in steps if s.get("asset_id") == target["asset_id"]]
                    row["what_if_target_statuses"] = [s.get("status") for s in target_steps]
                    row["what_if_blocked_at_target"] = any(s.get("status") == "BLOCKED" for s in target_steps)
                    row["what_if_target_reached"] = sim_w.get("summary", {}).get("target_reached")
                    row["what_if_summary"] = sim_w.get("summary")
                if i < 4:
                    kept.append(pid)
                    report["ui_projects"].append({"index": i, "nodes": spec["n"], "project_id": pid, "flows": spec["flows"]})
                    row["kept_project_id"] = pid
                else:
                    cleanup_projects([pid])
            except Exception as exc:
                row["error"] = f"{type(exc).__name__}: {exc}"
                if pid not in kept:
                    cleanup_projects([pid])
            report["diagrams"].append(row)
            if (i + 1) % 10 == 0:
                print(f"suite5 {i+1}/{args.limit} nodes={row.get('nodes')} risks={row.get('risks_total')} conf={row.get('posture_confidence')} flip={row.get('what_if_blocked_at_target')}", flush=True)
                OUT.write_text(json.dumps(report, ensure_ascii=False, indent=2))
    finally:
        api.close()
    rows = report["diagrams"]
    report["summary"] = {
        "diagrams": len(rows),
        "nodes_min": min((r["nodes"] for r in rows), default=None), "nodes_max": max((r["nodes"] for r in rows), default=None),
        "hardened": sum(1 for r in rows if r["hardened"]), "dmz_bypass": sum(1 for r in rows if r["dmz_bypass"]),
        "cycles": sum(1 for r in rows if r["cycles"]), "shadow": sum(1 for r in rows if r["shadow"]),
        "mixed_findings": sum(1 for r in rows if r["mixed_findings"]),
        "people_tiers": {t: sum(1 for r in rows if r["people_tier"] == t) for t in TIERS},
        "actor_modes": {a: sum(1 for r in rows if r["actor_mode"] == a) for a in ACTORS},
        "tier_actor_matrix": {f"{t}|{a}": sum(1 for r in rows if r["people_tier"] == t and r["actor_mode"] == a) for t in TIERS for a in ACTORS},
        "errors": [r["index"] for r in rows if r.get("error")],
        "risks_total": sum(r.get("risks_total") or 0 for r in rows),
        "posture_confidence_avg": round(sum(r.get("posture_confidence") or 0 for r in rows) / max(1, len(rows)), 2),
        "exploited_target": sum(1 for r in rows if r.get("exploited_target")),
        "what_if_blocked_at_target": sum(1 for r in rows if r.get("what_if_blocked_at_target")),
        "what_if_db_unchanged": sum(1 for r in rows if r.get("what_if_db_unchanged")),
    }
    report["finished_at"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    OUT.write_text(json.dumps(report, ensure_ascii=False, indent=2))
    print("WROTE", OUT, "kept", len(kept), flush=True)

if __name__ == "__main__":
    main()
