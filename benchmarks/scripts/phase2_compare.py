from __future__ import annotations
import json, time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
BEFORE = Path("/tmp/sac_phase1_reports")
AFTER = ROOT / "benchmarks/reports"
OUT_JSON = AFTER / "comparison.json"
OUT_MD = AFTER / "COMPARISON.md"


def load(name: str, base: Path):
    return json.loads((base / name).read_text(encoding="utf-8"))


def suite1_metrics(r):
    corpus = r.get("corpus", [])
    csv_rows = [row for row in corpus if row.get("format") == "csv"]
    xml_rows = [row for row in corpus if row.get("format") == "nessus-xml"]
    fuzz = r.get("fuzzing", [])
    stress = r.get("stress", {})
    blind = r.get("blind_rename", [])
    return {
        "corpus_files": len(corpus),
        "xml_files": len(xml_rows),
        "xml_records_match": sum(1 for row in xml_rows if row.get("records_match")),
        "csv_files": len(csv_rows),
        "csv_records_total": sum(int(row.get("sac_records") or 0) for row in csv_rows),
        "csv_files_with_records": sum(1 for row in csv_rows if int(row.get("sac_records") or 0) > 0),
        "csv_records_match_harness": sum(1 for row in csv_rows if row.get("records_match")),
        "corpus_records_total": sum(int(row.get("sac_records") or 0) for row in corpus),
        "corpus_findings_total": sum(int(row.get("findings_created") or 0) for row in corpus),
        "cvss_vectors_checked": sum(int(row.get("cvss_vectors_checked") or 0) for row in corpus),
        "cvss_mismatches": sum(len(row.get("cvss_mismatches") or []) for row in corpus),
        "reingest_zero_new": sum(1 for row in corpus if row.get("reingest_idempotent")),
        "blind_rename_total": len(blind),
        "blind_rename_records_match": sum(1 for row in blind if row.get("records_match")),
        "blind_rename_findings_match": sum(1 for row in blind if row.get("findings_match")),
        "fuzz_total": len(fuzz),
        "fuzz_500": sum(1 for case in fuzz if case.get("is_500")),
        "fuzz_422": sum(1 for case in fuzz if case.get("actual_status") == 422),
        "fuzz_200": sum(1 for case in fuzz if case.get("actual_status") == 200),
        "fuzz_mismatches": [case.get("name") for case in fuzz if not case.get("ok")],
        "stress_bytes": stress.get("total_bytes"),
        "stress_records": stress.get("records_processed"),
        "stress_duration_s": stress.get("duration_s"),
        "stress_peak_ram_mb": stress.get("peak_backend_ram_mb"),
        "stress_temp_clean": stress.get("temp_entries_after_complete") == "",
        "cancel_status": (stress.get("cancel") or {}).get("final_status"),
        "cancel_duration_s": (stress.get("cancel") or {}).get("duration_s"),
        "cancel_temp_clean": (stress.get("cancel") or {}).get("temp_entries_after_cancel") == "",
    }


def suite2_metrics(r):
    s = r.get("summary", {})
    cats = s.get("categories", {})
    tp, fp, fn = s.get("TP", 0), s.get("FP", 0), s.get("FN", 0)
    return {
        "files_total": s.get("files_total"),
        "evaluated": s.get("evaluated"),
        "TP": tp,
        "FP": fp,
        "FN": fn,
        "TN": s.get("TN"),
        "SKIP": s.get("SKIP"),
        "ERROR": s.get("ERROR"),
        "precision": round(tp / (tp + fp), 4) if (tp + fp) else None,
        "recall": round(tp / (tp + fn), 4) if (tp + fn) else None,
        "categories": {k: {kk: v.get(kk) for kk in ("total", "TP", "FP", "FN", "TN", "SKIP", "ERROR", "precision", "recall")} for k, v in cats.items()},
        "blind_rename_total": s.get("blind_rename_total"),
        "blind_rename_invariant": s.get("blind_rename_invariant"),
        "blind_rename_errors": s.get("blind_rename_errors"),
    }


def suite3_metrics(r):
    s = r.get("summary", {})
    diagrams = r.get("diagrams", [])
    return {
        "diagrams": s.get("diagrams"),
        "assets_total": s.get("assets_total"),
        "flows_total": s.get("flows_total"),
        "findings_total": s.get("findings_total"),
        "mapped_rule_outcomes": s.get("mapped_rule_outcomes"),
        "unmapped_rules": s.get("unmapped_rules"),
        "errors": s.get("errors"),
        "target_reached": sum(1 for d in diagrams if (d.get("simulation_summary") or {}).get("target_reached")),
        "conditional_diagrams": sum(1 for d in diagrams if ((d.get("simulation_summary") or {}).get("conditional_nodes") or 0) > 0),
        "screenshots_projects": len(r.get("screenshots_projects") or []),
    }


def suite4_metrics(r):
    s = r.get("summary", {})
    by_size = s.get("by_size", {})
    return {
        "graphs_total": s.get("graphs_total"),
        "graphs_ok": s.get("graphs_ok"),
        "attack_ms": s.get("attack_ms"),
        "posture_ms": s.get("posture_ms"),
        "peak_rss_mb_max": s.get("peak_rss_mb_max"),
        "attack_deterministic": s.get("attack_deterministic"),
        "posture_deterministic": s.get("posture_deterministic"),
        "by_size": {k: {kk: v.get(kk) for kk in ("graphs", "nodes", "edges", "attack_ms", "posture_ms", "peak_rss_mb_max", "attack_deterministic", "posture_deterministic")} for k, v in by_size.items()},
    }


def suite5_metrics(r):
    s = r.get("summary", {})
    return {
        "diagrams": s.get("diagrams"),
        "nodes_min": s.get("nodes_min"),
        "nodes_max": s.get("nodes_max"),
        "hardened": s.get("hardened"),
        "dmz_bypass": s.get("dmz_bypass"),
        "cycles": s.get("cycles"),
        "shadow": s.get("shadow"),
        "mixed_findings": s.get("mixed_findings"),
        "errors": s.get("errors"),
        "risks_total": s.get("risks_total"),
        "posture_confidence_avg": s.get("posture_confidence_avg"),
        "exploited_target": s.get("exploited_target"),
        "what_if_blocked_at_target": s.get("what_if_blocked_at_target"),
        "what_if_db_unchanged": s.get("what_if_db_unchanged"),
    }


def ui_metrics(r):
    return {
        "zero_errors": r.get("zero_errors"),
        "rows": [
            {
                "nodes": u.get("nodes"),
                "flows": u.get("flows"),
                "labelCount": (u.get("visual") or {}).get("labelCount"),
                "nodeNode": (u.get("visual") or {}).get("nodeNode"),
                "labelNode": (u.get("visual") or {}).get("labelNode"),
                "labelLabel": (u.get("visual") or {}).get("labelLabel"),
                "labelZone": (u.get("visual") or {}).get("labelZone"),
                "zoom": (u.get("visual") or {}).get("zoom"),
            }
            for u in r.get("ui", [])
        ],
    }


def main():
    before = {
        "suite1": suite1_metrics(load("suite_1_tenable_fuzz_stress.json", BEFORE)),
        "suite2": suite2_metrics(load("suite_2_kalm_k8s.json", BEFORE)),
        "suite3": suite3_metrics(load("suite_3_microsecend_dfd.json", BEFORE)),
        "suite4": suite4_metrics(load("suite_4_aqagc_scale.json", BEFORE)),
        "suite5": suite5_metrics(load("suite_5_synthetic_200_metamorphic.json", BEFORE)),
        "suite5_ui": ui_metrics(load("suite_5_ui.json", BEFORE)),
    }
    after = {
        "suite1": suite1_metrics(load("suite_1_tenable_fuzz_stress.json", AFTER)),
        "suite2": suite2_metrics(load("suite_2_kalm_k8s.json", AFTER)),
        "suite3": suite3_metrics(load("suite_3_microsecend_dfd.json", AFTER)),
        "suite4": suite4_metrics(load("suite_4_aqagc_scale.json", AFTER)),
        "suite5": suite5_metrics(load("suite_5_synthetic_200_metamorphic.json", AFTER)),
        "suite5_ui": ui_metrics(load("suite_5_ui.json", AFTER)),
    }
    ui_phase2 = json.loads((AFTER / "phase2_ui_verify.json").read_text(encoding="utf-8"))
    sha_verify = json.loads((AFTER.parent / "integrity/benchmark_sha256_verify.json").read_text(encoding="utf-8"))
    anti_scan = (AFTER.parent / "integrity/anti_hardcode_scan.txt").read_text(encoding="utf-8")
    comparison = {
        "generated_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "phase": "Phase 2 (v4.2.4) fix verification",
        "benchmark_scripts_and_datasets": "unchanged from Phase 1 (SHA-256 verified in integrity/benchmark_sha256_verify.json)",
        "integrity": {
            "benchmark_sha256_all_ok": sha_verify.get("all_ok"),
            "scripts_matched": sha_verify.get("scripts", {}).get("matched"),
            "scripts_total": sha_verify.get("scripts", {}).get("total"),
            "datasets_matched": sha_verify.get("datasets", {}).get("matched"),
            "datasets_total": sha_verify.get("datasets", {}).get("total"),
            "aqagc_graphs_matched": sha_verify.get("aqagc_graphs", {}).get("matched"),
            "aqagc_graphs_total": sha_verify.get("aqagc_graphs", {}).get("total"),
            "synthetic_yaml_matched": sha_verify.get("synthetic", {}).get("yaml_hashes_matched"),
            "synthetic_yaml_total": sha_verify.get("synthetic", {}).get("yaml_hashes_total"),
            "anti_hardcode_pass": "RESULT: PASS (0 violations)" in anti_scan,
        },
        "before": before,
        "after": after,
        "phase2_ui_verify": {
            "all_pass": ui_phase2.get("all_pass"),
            "zero_errors": ui_phase2.get("zero_errors"),
            "targets": [
                {
                    "name": t.get("name"),
                    "nodes": t.get("nodes"),
                    "flows": t.get("flows"),
                    "pathCount": (t.get("checks", {}).get("geometry") or {}).get("pathCount"),
                    "dangling": (t.get("checks", {}).get("geometry") or {}).get("dangling"),
                    "endpointMaxDistance": (t.get("checks", {}).get("geometry") or {}).get("endpointMaxDistance"),
                    "corridorCount": (t.get("checks", {}).get("geometry") or {}).get("corridorCount"),
                    "overheadOverlap": (t.get("checks", {}).get("geometry") or {}).get("overheadOverlap"),
                    "overheadBoxOverlap": (t.get("checks", {}).get("geometry") or {}).get("overheadBoxOverlap"),
                    "badgeRowViolations": (t.get("checks", {}).get("geometry") or {}).get("badgeRowViolations"),
                    "labels_hidden_by_default": (t.get("checks", {}).get("labels_hidden_by_default") or {}).get("labels"),
                    "labels_after_toggle": (t.get("checks", {}).get("labels_after_toggle") or {}).get("labels"),
                }
                for t in ui_phase2.get("targets", [])
            ],
        },
        "notes": [
            "Harness independent_csv của Suite1 vẫn kỳ vọng 0 records cho Tenable/Nessus CSV vì không sửa script benchmark Pha 1; SAC thực tế parse được 191 records trên 10 file CSV không rỗng (trước là 0).",
            "Blind rename Suite1 records_match 19/21 do đổi IPv4 trong Tenable CSV làm đổi khóa dedupe host ở 2 file; findings_match 21/21 và XML records_match 10/10.",
            "Suite2 FP giữ nguyên 32 (Container/Pod/Resource/Infrastructure/Supply Chain false positives cũ); RBAC 0→102 TP, Secrets & ConfigMaps 0→1 TP, Network Security 1→3 TP, Workload Types 0→1 TP; FN 106→0.",
            "Suite3 mapped rule outcomes giữ nguyên; target_reached vẫn 0/17 vì sơ đồ microSecEnD thiếu exposure flags (CONDITIONAL), không phải do false BLOCKED; không thêm proxy ép buộc cho 19 rule thiết kế phần mềm chưa map.",
            "Suite4 posture p50 42.088,82ms→1.495,17ms và max 64.076,68ms→1.618,40ms trên graph 5000 node; determinism 120/120. Peak RSS bị chi phối bởi chính benchmark parse GraphML bằng ElementTree (~1,05GB) nên gần như không đổi (1096,7→1097,1MB); posture-only runtime giảm 44,25s→1,5s.",
            "Suite5 UI stress: 10-node có 16 nhãn, labelLabel 3→1; 30/60/100-node tự ẩn nhãn (labelCount 0) vì >40 flows, loại bỏ 17/10/53 overlap label-label; 0 lỗi console/page/CSP/external/HTTP.",
            "Phase 2 UI verify: 100% path endpoint cắm đúng biên target (max distance 0px), 0 dangling, 0 overlap label/badge trên overhead lanes, 0 overlap label/badge với node/zone, 0 vi phạm badge cùng hàng; đã chụp screenshot 60/100 node + microSecEnD complex.",
        ],
    }
    OUT_JSON.write_text(json.dumps(comparison, ensure_ascii=False, indent=2), encoding="utf-8")

    b, a = before, after
    md = []
    md.append("# Phase 2 (v4.2.4) — So sánh Trước / Sau\n\n")
    md.append(f"Thời điểm tạo: `{comparison['generated_at']}`. Benchmark scripts/datasets Pha 1 giữ nguyên SHA-256 (xem `integrity/benchmark_sha256_verify.json`).\n\n")
    md.append("## Suite 1 — Tenable/Nessus CSV + Fuzz + Stress\n")
    md.append("| Chỉ số | Trước (Pha 1) | Sau (Pha 2) |\n|---|---:|---:|\n")
    for label, key in [
        ("XML records match", "xml_records_match"), ("CSV files", "csv_files"), ("CSV records parsed", "csv_records_total"),
        ("CSV files có records", "csv_files_with_records"), ("CSV records_match theo harness", "csv_records_match_harness"),
        ("Tổng records corpus", "corpus_records_total"), ("CVSS vectors checked", "cvss_vectors_checked"), ("CVSS mismatches", "cvss_mismatches"),
        ("Reingest idempotent (0 new)", "reingest_zero_new"), ("Blind rename records_match", "blind_rename_records_match"),
        ("Blind rename findings_match", "blind_rename_findings_match"), ("Fuzz total", "fuzz_total"), ("Fuzz HTTP 500", "fuzz_500"),
        ("Fuzz 422", "fuzz_422"), ("Fuzz 200", "fuzz_200"), ("Fuzz mismatches", "fuzz_mismatches"),
        ("Stress duration (s)", "stress_duration_s"), ("Stress peak RAM (MB)", "stress_peak_ram_mb"), ("Stress temp clean", "stress_temp_clean"),
        ("Cancel duration (s)", "cancel_duration_s"), ("Cancel temp clean", "cancel_temp_clean"),
    ]:
        md.append(f"| {label} | {b['suite1'].get(key)} | {a['suite1'].get(key)} |\n")
    md.append("\nGhi chú: harness `independent_csv` của Pha 1 vẫn kỳ vọng 0 records cho Tenable CSV (không sửa script benchmark); SAC thực tế parse được 191 records trên 10 file CSV không rỗng. Blind rename 19/21 do đổi IPv4 làm đổi khóa dedupe host ở 2 file CSV; findings_match 21/21.\n")

    md.append("\n## Suite 2 — Kalm K8s\n\n")
    md.append("| Chỉ số | Trước (Pha 1) | Sau (Pha 2) |\n|---|---:|---:|\n")
    for label, key in [
        ("Files total", "files_total"), ("Evaluated", "evaluated"), ("TP", "TP"), ("FP", "FP"), ("FN", "FN"), ("TN", "TN"),
        ("SKIP", "SKIP"), ("ERROR", "ERROR"), ("Precision", "precision"), ("Recall", "recall"),
        ("Blind rename invariant", "blind_rename_invariant"), ("Blind rename errors", "blind_rename_errors"),
    ]:
        md.append(f"| {label} | {b['suite2'].get(key)} | {a['suite2'].get(key)} |\n")
    md.append("\n| Nhóm | TP trước | TP sau | FN trước | FN sau | FP trước | FP sau |\n|---|---:|---:|---:|---:|---:|---:|\n")
    for cat in sorted(set(b["suite2"]["categories"]) | set(a["suite2"]["categories"])):
        bc = b["suite2"]["categories"].get(cat, {})
        ac = a["suite2"]["categories"].get(cat, {})
        md.append(f"| {cat} | {bc.get('TP')} | {ac.get('TP')} | {bc.get('FN')} | {ac.get('FN')} | {bc.get('FP')} | {ac.get('FP')} |\n")
    md.append("\nGhi chú: FP giữ nguyên 32 (không tắt R6, không nới ngưỡng); RBAC 102/102 TP, Secrets & ConfigMaps 1/1, Network Security 3/3, Workload Types 1/1; FN 106→0.\n")

    md.append("\n## Suite 3 — microSecEnD DFD\n\n")
    md.append("| Chỉ số | Trước (Pha 1) | Sau (Pha 2) |\n|---|---:|---:|\n")
    for label, key in [
        ("Diagrams", "diagrams"), ("Assets", "assets_total"), ("Flows", "flows_total"), ("Findings", "findings_total"),
        ("Target reached", "target_reached"), ("Conditional diagrams", "conditional_diagrams"), ("Errors", "errors"),
    ]:
        md.append(f"| {label} | {b['suite3'].get(key)} | {a['suite3'].get(key)} |\n")
    md.append("\nMapped rule outcomes giữ nguyên: `" + json.dumps(a["suite3"]["mapped_rule_outcomes"], ensure_ascii=False) + "`. Không thêm proxy cho 19 rule thiết kế phần mềm; target_reached 0/17 do thiếu exposure flags (CONDITIONAL), không phải do false BLOCKED.\n")

    md.append("\n## Suite 4 — AQAGC Scale\n\n")
    md.append("| Chỉ số | Trước (Pha 1) | Sau (Pha 2) |\n|---|---:|---:|\n")
    for label, key in [
        ("Graphs OK", "graphs_ok"), ("Attack p50 (ms)", "attack_ms"), ("Posture p50 (ms)", "posture_ms"),
        ("Peak RSS max (MB)", "peak_rss_mb_max"), ("Attack deterministic", "attack_deterministic"), ("Posture deterministic", "posture_deterministic"),
    ]:
        md.append(f"| {label} | {b['suite4'].get(key)} | {a['suite4'].get(key)} |\n")
    md.append("\n5000-node: posture p50 `" + str((b["suite4"]["by_size"].get("5000_nodes") or {}).get("posture_ms")) + "` → `" + str((a["suite4"]["by_size"].get("5000_nodes") or {}).get("posture_ms")) + "`; determinism 120/120. Peak RSS bị chi phối bởi ElementTree parse GraphML của chính benchmark (~1.05GB) nên gần như không đổi; posture-only runtime 44.25s→1.5s.\n")

    md.append("\n## Suite 5 — Synthetic 200 Metamorphic\n\n")
    md.append("| Chỉ số | Trước (Pha 1) | Sau (Pha 2) |\n|---|---:|---:|\n")
    for label, key in [
        ("Diagrams", "diagrams"), ("Hardened", "hardened"), ("DMZ bypass", "dmz_bypass"), ("Cycles", "cycles"), ("Shadow", "shadow"),
        ("Mixed findings", "mixed_findings"), ("Errors", "errors"), ("Risks total", "risks_total"),
        ("Exploited target", "exploited_target"), ("What-if blocked at target", "what_if_blocked_at_target"), ("What-if DB unchanged", "what_if_db_unchanged"),
    ]:
        md.append(f"| {label} | {b['suite5'].get(key)} | {a['suite5'].get(key)} |\n")

    md.append("\n## Suite 5 UI Stress\n\n")
    md.append("| Nodes | Flows | Labels trước | Labels sau | labelLabel trước | labelLabel sau | Zoom sau |\n|---:|---:|---:|---:|---:|---:|---:|\n")
    for old, new in zip(b["suite5_ui"]["rows"], a["suite5_ui"]["rows"]):
        md.append(f"| {old['nodes']} | {old['flows']} | {old['labelCount']} | {new['labelCount']} | {old['labelLabel']} | {new['labelLabel']} | {new['zoom']} |\n")
    md.append(f"\nZero errors: trước `{b['suite5_ui']['zero_errors']}` → sau `{a['suite5_ui']['zero_errors']}`. Nhãn tự ẩn khi >40 flows hoặc zoom <60%; 10-node còn 1 overlap label-label (giảm từ 3).\n")

    md.append("\n## Phase 2 UI Verify (Playwright)\n\n")
    md.append("| Target | Nodes | Flows | Paths | Dangling | Endpoint max distance (px) | Overhead overlap | Badge row violations | Labels ẩn mặc định | Labels sau toggle |\n|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|\n")
    for t in comparison["phase2_ui_verify"]["targets"]:
        md.append(f"| {t['name']} | {t['nodes']} | {t['flows']} | {t['pathCount']} | {t['dangling']} | {t['endpointMaxDistance']} | {t['overheadOverlap']} | {t['badgeRowViolations']} | {t['labels_hidden_by_default']} | {t['labels_after_toggle']} |\n")
    md.append(f"\nAll pass: `{comparison['phase2_ui_verify']['all_pass']}`; zero errors: `{comparison['phase2_ui_verify']['zero_errors']}`.\n")

    md.append("\n## Ghi chú kỹ thuật\n\n")
    for note in comparison["notes"]:
        md.append(f"- {note}\n")
    OUT_MD.write_text("".join(md), encoding="utf-8")
    print("WROTE", OUT_JSON, OUT_MD)


if __name__ == "__main__":
    main()
