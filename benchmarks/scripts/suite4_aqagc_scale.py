from __future__ import annotations
import hashlib, json, multiprocessing as mp, os, resource, subprocess, sys, time, xml.etree.ElementTree as ET
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent))
from sac_api import ROOT
sys.path.insert(0, str(ROOT / "backend"))

OUT = ROOT / "benchmarks/reports/suite_4_aqagc_scale.json"
WORK = Path("/tmp/sac_bench_s4")
WORK.mkdir(parents=True, exist_ok=True)
LIST_FILE = Path("/tmp/aqagc_list.json")
NS = {"g": "http://graphml.graphdrawing.org/xmlns"}

def graph_entries():
    lst = json.loads(LIST_FILE.read_text())
    out = []
    for e in lst:
        p = e["path"]
        if "/CSE_CIC_IDS2018/benchmark_graphs/" in p and p.endswith(".graphml"):
            parts = p.split("/")
            size = parts[-2]
            out.append({"size": size, "name": parts[-1], "url": e["url"], "path": p})
    order = {"50_nodes": 50, "200_nodes": 200, "500_nodes": 500, "1000_nodes": 1000, "2000_nodes": 2000, "5000_nodes": 5000}
    out.sort(key=lambda x: (order.get(x["size"], 99999), x["name"]))
    return out

def build_graph(path: Path):
    root = ET.parse(path).getroot()
    g = root.find("g:graph", NS)
    nodes = g.findall("g:node", NS)
    edges = g.findall("g:edge", NS)
    assets = []
    for i, n in enumerate(nodes):
        nid = n.get("id")
        zone = "EXTERNAL" if i == 0 else ("DATA" if i == len(nodes) - 1 else "APP")
        assets.append({
            "asset_id": f"a-{nid}", "asset_key": f"n-{nid}", "zone": zone,
            "component_type": "database" if zone == "DATA" else ("external_user" if zone == "EXTERNAL" else "service_api"),
            "exposure_flags": {"is_public_ingress": i < 5}, "selectors": {},
        })
    flows = []
    for j, e in enumerate(edges):
        s = e.get("source"); t = e.get("target")
        flows.append({
            "flow_id": f"f-{j}", "flow_key": f"n-{s}->n-{t}:https", "source_asset_key": f"n-{s}", "target_asset_key": f"n-{t}",
            "crosses_trust_boundary": False, "data_class": [], "auth_mode": "JWT", "op_type": "WRITE",
            "has_object_id_param": False, "idempotency_implemented": "UNKNOWN", "object_level_authz_verified": "UNKNOWN",
            "sensitive_logging_masked": "UNKNOWN", "rate_limit_and_lockout_verified": "UNKNOWN", "webhook_hmac_and_replay_verified": "UNKNOWN",
        })
    risks = []
    for i in range(min(5, len(assets))):
        risks.append({
            "risk_id": f"r-{i}", "target_type": "NODE", "asset_id": f"a-{i}", "flow_id": None, "rule_id": "BENCH-1",
            "title": "Benchmark exposure risk", "severity": "High", "review_status": "PENDING", "required_privilege": "ANONYMOUS",
            "granted_privilege": "STANDARD_USER", "condition_tree": {"type": "exposure_flag", "flag": "is_public_ingress", "value": True},
            "compensating_control": None, "exploit_action_template": "benchmark", "mitre_technique": None,
        })
    return assets, flows, risks

def canonical_hash(obj):
    return hashlib.sha256(json.dumps(obj, sort_keys=True, ensure_ascii=False, separators=(",", ":")).encode()).hexdigest()

def worker(entry, q):
    try:
        from app.engines.attack_simulator import simulate_attack
        from app.engines.posture_suite import run_posture_suite
        tmp = WORK / f"{entry['size']}_{entry['name']}"
        t0 = time.perf_counter()
        subprocess.run(["curl", "-sSL", entry["url"], "-o", str(tmp)], check=True, timeout=180)
        download_s = time.perf_counter() - t0
        raw = tmp.read_bytes()
        sha = hashlib.sha256(raw).hexdigest()
        t0 = time.perf_counter()
        assets, flows, risks = build_graph(tmp)
        parse_build_s = time.perf_counter() - t0
        entry_id = assets[0]["asset_id"]; target_id = assets[-1]["asset_id"]
        t0 = time.perf_counter()
        sim1 = simulate_attack(assets, flows, risks, [], entry_asset_id=entry_id, target_asset_id=target_id, collect_steps=False)
        sim_s = time.perf_counter() - t0
        t0 = time.perf_counter()
        sim2 = simulate_attack(assets, flows, risks, [], entry_asset_id=entry_id, target_asset_id=target_id, collect_steps=False)
        sim2_s = time.perf_counter() - t0
        t0 = time.perf_counter()
        post1 = run_posture_suite(assets, flows, [], [])
        post_s = time.perf_counter() - t0
        t0 = time.perf_counter()
        post2 = run_posture_suite(assets, flows, [], [])
        post2_s = time.perf_counter() - t0
        peak_mb = round(resource.getrusage(resource.RUSAGE_SELF).ru_maxrss / 1024, 1)
        tmp.unlink(missing_ok=True)
        q.put({
            "ok": True, "size": entry["size"], "name": entry["name"], "path": entry["path"], "sha256": sha,
            "nodes": len(assets), "edges": len(flows), "download_s": round(download_s, 2),
            "parse_build_s": round(parse_build_s, 3), "attack_sim_ms": round(sim_s * 1000, 2),
            "attack_sim_repeat_ms": round(sim2_s * 1000, 2), "posture_ms": round(post_s * 1000, 2),
            "posture_repeat_ms": round(post2_s * 1000, 2), "peak_rss_mb": peak_mb,
            "attack_deterministic": canonical_hash(sim1) == canonical_hash(sim2),
            "posture_deterministic": canonical_hash(post1) == canonical_hash(post2),
            "attack_summary": sim1.get("summary"), "posture_summary": post1.get("summary"),
            "posture_confidence": (post1.get("confidence") or {}).get("score"),
            "posture_blast_total": post1.get("blast_radius_total"),
        })
    except Exception as exc:
        q.put({"ok": False, "size": entry["size"], "name": entry["name"], "path": entry["path"], "error": f"{type(exc).__name__}: {exc}"})

def main():
    entries = graph_entries()
    report = {"suite": 4, "started_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "dataset": "CSE_CIC_IDS2018", "graphs": []}
    ctx = mp.get_context("fork")
    for idx, entry in enumerate(entries):
        q = ctx.Queue()
        p = ctx.Process(target=worker, args=(entry, q))
        t0 = time.time(); p.start(); p.join(timeout=300)
        if p.is_alive():
            p.terminate(); p.join()
            res = {"ok": False, "size": entry["size"], "name": entry["name"], "path": entry["path"], "error": "timeout>300s"}
        else:
            try:
                res = q.get(timeout=5)
            except Exception:
                res = {"ok": False, "size": entry["size"], "name": entry["name"], "path": entry["path"], "error": f"worker exit {p.exitcode}"}
        res["wall_s"] = round(time.time() - t0, 2)
        report["graphs"].append(res)
        print(f"suite4 {idx+1}/{len(entries)} {entry['size']} {entry['name']} ok={res.get('ok')} sim={res.get('attack_sim_ms')}ms post={res.get('posture_ms')}ms rss={res.get('peak_rss_mb')}MB", flush=True)
        if (idx + 1) % 10 == 0:
            OUT.write_text(json.dumps(report, ensure_ascii=False, indent=2))
    # aggregate
    ok = [g for g in report["graphs"] if g.get("ok")]
    def pct(vals, p):
        if not vals: return None
        vals = sorted(vals); k = max(0, min(len(vals) - 1, int(round((p / 100) * (len(vals) - 1)))))
        return round(vals[k], 2)
    sizes = {}
    for size in ["50_nodes", "200_nodes", "500_nodes", "1000_nodes", "2000_nodes", "5000_nodes"]:
        rows = [g for g in ok if g["size"] == size]
        if not rows: continue
        sizes[size] = {
            "graphs": len(rows), "nodes": rows[0]["nodes"], "edges": rows[0]["edges"],
            "attack_ms": {"p50": pct([r["attack_sim_ms"] for r in rows], 50), "p95": pct([r["attack_sim_ms"] for r in rows], 95), "max": max(r["attack_sim_ms"] for r in rows)},
            "posture_ms": {"p50": pct([r["posture_ms"] for r in rows], 50), "p95": pct([r["posture_ms"] for r in rows], 95), "max": max(r["posture_ms"] for r in rows)},
            "peak_rss_mb_max": max(r["peak_rss_mb"] for r in rows),
            "attack_deterministic": sum(1 for r in rows if r["attack_deterministic"]),
            "posture_deterministic": sum(1 for r in rows if r["posture_deterministic"]),
        }
    report["summary"] = {
        "graphs_total": len(entries), "graphs_ok": len(ok), "errors": [g for g in report["graphs"] if not g.get("ok")],
        "attack_ms": {"p50": pct([r["attack_sim_ms"] for r in ok], 50), "p95": pct([r["attack_sim_ms"] for r in ok], 95), "max": max((r["attack_sim_ms"] for r in ok), default=None)},
        "posture_ms": {"p50": pct([r["posture_ms"] for r in ok], 50), "p95": pct([r["posture_ms"] for r in ok], 95), "max": max((r["posture_ms"] for r in ok), default=None)},
        "peak_rss_mb_max": max((r["peak_rss_mb"] for r in ok), default=None),
        "attack_deterministic": sum(1 for r in ok if r["attack_deterministic"]),
        "posture_deterministic": sum(1 for r in ok if r["posture_deterministic"]),
        "by_size": sizes,
    }
    report["finished_at"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    OUT.write_text(json.dumps(report, ensure_ascii=False, indent=2))
    print("WROTE", OUT, flush=True)

if __name__ == "__main__":
    main()
