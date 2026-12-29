from __future__ import annotations
import json, random, sys, time
from pathlib import Path
import yaml

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(Path(__file__).resolve().parent))
sys.path.insert(0, str(ROOT / "benchmarks/adapters"))
from sac_api import SacApi
from microsecend_adapter import load_dfd, to_sac_yaml
from suite5_synthetic_200 import make_diagram, SEED

OUT = ROOT / "benchmarks/reports/phase4_projects.json"

def create_from_spec(api: SacApi, name: str, assets: list[dict], flows: list[dict]) -> str:
    pid = api.create_project(name)
    zone_by_key = {}
    for a in assets:
        selectors = dict(a.get("selectors") or {})
        selectors["component_type"] = a.get("component_type", "service_api")
        if a.get("privilege_tier"):
            selectors["privilege_tier"] = a["privilege_tier"]
        if a.get("actor_label"):
            selectors["actor_label"] = a["actor_label"]
        payload = {
            "asset_key": a["asset_key"],
            "owner_team": a.get("owner_team") or "Bench-Phase4",
            "zone": a.get("zone") or "APP",
            "selectors": selectors,
            "exposure_flags": a.get("exposure_flags") or {},
            "lifecycle_status": a.get("lifecycle") or "ACTIVE",
        }
        st, body, _ = api.request("POST", f"/projects/{pid}/assets", json_body=payload)
        if st not in (200, 201):
            raise RuntimeError(f"asset {a['asset_key']} failed {st}: {body}")
        zone_by_key[a["asset_key"]] = payload["zone"].upper()
    for f in flows:
        flow_key = f"{f['source']}->{f['target']}:{f['protocol']}"
        payload = {
            "flow_key": flow_key,
            "crosses_trust_boundary": zone_by_key.get(f["source"]) != zone_by_key.get(f["target"]),
            "data_class": f.get("data_classification") or ["INTERNAL"],
            "auth_mode": f.get("auth_mode") or "NONE",
            "op_type": f.get("op_type") or "WRITE",
            "has_object_id_param": bool(f.get("has_object_id_param", False)),
        }
        st, body, _ = api.request("POST", f"/projects/{pid}/flows", json_body=payload)
        if st not in (200, 201):
            raise RuntimeError(f"flow {flow_key} failed {st}: {body}")
    return pid

def main():
    api = SacApi()
    try:
        # anilallewar (12 assets / 29 flows)
        dfd_path = ROOT / "benchmarks/datasets/microSecEnD/dataset/anilallewar_microservices-basics-spring-boot/anilallewar_microservices-basics-spring-boot.json"
        _, meta = to_sac_yaml(load_dfd(dfd_path))
        anil_pid = create_from_spec(api, f"Phase4 Anilallewar {int(time.time()*1000)}", meta["assets"], meta["flows"])
        # synthetic 100 nodes (i=3 in suite5 seed sequence)
        rng = random.Random(SEED)
        spec100 = None
        for i in range(4):
            spec = make_diagram(i, rng)
            if i == 3:
                spec100 = spec
        parsed = yaml.safe_load(spec100["yaml"])
        syn100_pid = create_from_spec(api, f"Phase4 Synthetic100 {int(time.time()*1000)}", parsed["assets"], parsed["flows"])
        phase3 = json.loads((ROOT / "benchmarks/reports/phase3_projects.json").read_text())
        report = {
            "anilallewar": {"project_id": anil_pid, "assets": len(meta["assets"]), "flows": len(meta["flows"])},
            "callista": phase3["callista"],
            "nodes60": phase3["nodes60"],
            "nodes100": {"project_id": syn100_pid, "assets": len(parsed["assets"]), "flows": len(parsed["flows"])},
        }
        OUT.write_text(json.dumps(report, ensure_ascii=False, indent=2))
        print(json.dumps(report, ensure_ascii=False, indent=2))
    finally:
        api.close()

if __name__ == "__main__":
    main()
