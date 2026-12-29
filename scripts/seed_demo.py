#!/usr/bin/env python3
"""Seed the EVAT demo project through the public API.

Usage:
    python scripts/seed_demo.py [--reset]

Requires a running EVAT API (EVAT_API_URL, default http://127.0.0.1:8090/api/v1).
The script logs in as the seeded VA_LEAD demo account, creates project EVAT-DEMO,
ingests the four sample files from samples/, captures a baseline snapshot, records
evidence-backed verifications and one STRIDE manual note, then captures a retest
snapshot and prints the retest diff summary.
"""
from __future__ import annotations

import argparse
import os
import sys
from pathlib import Path

import httpx

ROOT = Path(__file__).resolve().parent.parent
API_URL = os.environ.get("EVAT_API_URL", "http://127.0.0.1:8090/api/v1").rstrip("/")
USERNAME = os.environ.get("EVAT_SEED_USERNAME", "lead")
PASSWORD = os.environ.get("EVAT_SEED_PASSWORD", "Evat@2026")
PROJECT_NAME = "Demo EVAT"
PROJECT_CODE = "EVAT-DEMO"
PROJECT_DESCRIPTION = (
    "Kịch bản demo EVAT: hạ tầng doanh nghiệp mẫu gồm DMZ, ứng dụng, Kubernetes, "
    "Active Directory và dữ liệu trọng yếu. Dữ liệu minh họa lấy từ bộ mẫu trong samples/."
)

# Selector-based verification plan: finding_ref_id is stable when present, otherwise match by source/asset/vuln.
VERIFICATIONS = [
    {
        "ref_id": "b5721cd35e392687cf768018",
        "source": "AD",
        "asset": "WEBADMIN",
        "vuln_prefix": "EVAT-AD-009",
        "label": "WEBADMIN — quyền local admin nhiều máy",
        "status": "MITIGATED_BY_CONTROL",
        "control": "SEGMENTATION",
        "note": "Đã cô lập VLAN quản trị và bắt buộc truy cập qua jump host cho tài khoản WEBADMIN; "
                "xác nhận bằng phiên RDP thử nghiệm từ máy trạm người dùng thông thường (bị từ chối).",
    },
    {
        "ref_id": "6b0e253fa14387ae907cb6a3",
        "source": "AD",
        "asset": "HELPDESK1",
        "vuln_prefix": "EVAT-AD-006",
        "label": "HELPDESK1 — quyền DCSync",
        "status": "CONFIRMED",
        "control": None,
        "note": "Đã kiểm tra bằng công cụ nội bộ: tài khoản HELPDESK1 vẫn còn quyền GetChanges + "
                "GetChangesAll trên CORP.EVAT.LOCAL; cần thu hồi quyền trước khi chốt đánh giá.",
    },
    {
        "ref_id": "daa0a260a373898f46f8ff79",
        "source": "AD",
        "asset": "SVC-SQL",
        "vuln_prefix": "EVAT-AD-007",
        "label": "SVC-SQL — mật khẩu lưu dạng rõ",
        "status": "MITIGATED_BY_CONTROL",
        "control": "OTHER",
        "note": "Đã xoá mật khẩu khỏi trường mô tả tài khoản và luân chuyển qua vault nội bộ; tài khoản "
                "dịch vụ vẫn đăng nhập được nhiều hệ thống nên cảnh báo di chuyển ngang được giữ nguyên.",
    },
    {
        "ref_id": "97f147fe3453dbde0f055b53",
        "source": "VA",
        "asset": "api-01",
        "vuln_prefix": "NESSUS-104743",
        "label": "api-01 — TLS 1.0",
        "status": "MITIGATED_BY_CONTROL",
        "control": "SEGMENTATION",
        "note": "api-01 chỉ phục vụ nội bộ trong VLAN ứng dụng; firewall chặn mọi truy cập từ Internet. "
                "Xác nhận bằng rule ACL và quét nmap từ dải ngoài (cổng 443 không phản hồi).",
    },
    {
        "ref_id": "31c946c4b5f9f39c7e346a4b",
        "source": "VA",
        "asset": "web-03",
        "vuln_prefix": "NESSUS-104743",
        "label": "web-03 — TLS 1.0",
        "status": "FALSE_POSITIVE",
        "control": None,
        "note": "Kiểm tra lại bằng openssl s_client: web-03 chỉ bật TLS 1.2 và 1.3; cảnh báo đến từ bản "
                "scan trước khi vá. Đã đối chiếu cấu hình nginx hiện tại.",
    },
    {
        "ref_id": "1993aa0423746009c09f69ea",
        "source": "K8S",
        "asset": "legacy-admin",
        "vuln_prefix": "EVAT-K8S-008",
        "label": "legacy-admin — namespace chưa có NetworkPolicy",
        "status": "MITIGATED_BY_CONTROL",
        "control": "K8S_NETWORK_POLICY",
        "note": "Đã áp dụng NetworkPolicy default-deny cho namespace default và chỉ mở ingress từ "
                "ingress-controller; xác nhận bằng kubectl get networkpolicy -n default.",
    },
    {
        "ref_id": "2b805c24c51593c5b24096a1",
        "source": "NETWORK",
        "asset": "fw-edge",
        "vuln_prefix": "EVAT-NET-005",
        "label": "fw-edge — dịch vụ quản trị mở từ vùng không tin cậy",
        "status": "MITIGATED_BY_CONTROL",
        "control": "PERIMETER_FIREWALL",
        "note": "Đã thêm rule chỉ cho phép dải IP quản trị nội bộ truy cập cổng quản trị fw-edge; "
                "xác nhận bằng kiểm tra kết nối từ Internet (timeout).",
    },
]

STRIDE_NOTE = (
    "Cần đối chiếu rule NAT và giới hạn nguồn truy cập quản trị fw-edge; chưa có bằng chứng "
    "cấu hình hiện tại nên giữ trạng thái cần kiểm tra thêm."
)
STRIDE_RESULT = "NEEDS_REVIEW"


def fail(message: str) -> None:
    print(f"[seed] LỖI: {message}", file=sys.stderr)
    raise SystemExit(1)


def step(message: str) -> None:
    print(f"[seed] {message}")


def expect(response: httpx.Response, action: str) -> dict:
    if response.status_code >= 400:
        detail = response.text[:600]
        fail(f"{action} thất bại ({response.status_code}): {detail}")
    return response.json()


def upload(client: httpx.Client, project_id: str, endpoint: str, path: Path, mime: str, data: dict | None = None) -> dict:
    if not path.exists():
        fail(f"Thiếu tệp mẫu {path}")
    with path.open("rb") as handle:
        files = {"file": (path.name, handle, mime)}
        response = client.post(f"/projects/{project_id}/ingest/{endpoint}", files=files, data=data or {})
    payload = expect(response, f"nạp {path.name}")
    return payload


def main() -> int:
    parser = argparse.ArgumentParser(description="Seed the EVAT demo project via API")
    parser.add_argument("--reset", action="store_true", help="Xoá dự án EVAT-DEMO hiện có (chỉ DRAFT/TEST) rồi tạo lại")
    args = parser.parse_args()

    client = httpx.Client(base_url=API_URL, timeout=60.0)
    try:
        login = expect(client.post("/auth/login", json={"username": USERNAME, "password": PASSWORD}), "đăng nhập")
    except httpx.HTTPError as exc:
        fail(f"không kết nối được API tại {API_URL}: {exc}")
    token = login["access_token"]
    client.headers["Authorization"] = f"Bearer {token}"
    step(f"Đăng nhập {USERNAME} ({login['user']['role']}) tại {API_URL}")

    projects = expect(client.get("/projects"), "liệt kê dự án")["projects"]
    existing = next((p for p in projects if p["code"] == PROJECT_CODE), None)
    if existing is not None:
        if not args.reset:
            fail(f"Dự án {PROJECT_CODE} đã tồn tại (id {existing['id']}). Dùng --reset để tạo lại.")
        if existing["status"] == "FINALIZED":
            fail(f"Dự án {PROJECT_CODE} đã FINALIZED và không thể xoá theo quy tắc append-only.")
        removed = expect(client.delete(f"/projects/{existing['id']}"), "xoá dự án cũ")
        remaining = removed.get("remaining_rows", 0)
        if isinstance(remaining, dict):
            remaining = sum(int(v) for v in remaining.values())
        step(f"Đã xoá dự án cũ {PROJECT_CODE} (còn {remaining} bản ghi liên quan trong CSDL)")

    project = expect(
        client.post(
            "/projects",
            json={
                "name": PROJECT_NAME,
                "code": PROJECT_CODE,
                "description": PROJECT_DESCRIPTION,
                "status": "DRAFT",
            },
        ),
        "tạo dự án",
    )
    project_id = project["id"]
    step(f"Tạo dự án {PROJECT_NAME} ({PROJECT_CODE}) — trạng thái {project['status']}")

    ingest_plan = [
        ("nessus", ROOT / "samples/nessus/scan.nessus", "application/xml", None),
        ("k8s", ROOT / "samples/k8s/live_snapshot.json", "application/json", {"source_mode": "LIVE_SNAPSHOT"}),
        ("network", ROOT / "samples/network/enterprise-network.yaml", "application/x-yaml", None),
        ("ad", ROOT / "samples/ad/bloodhound.json", "application/json", None),
        ("host-audit", ROOT / "samples/host_audit/hardeningkitty.json", "application/json", None),
    ]
    for endpoint, path, mime, data in ingest_plan:
        result = upload(client, project_id, endpoint, path, mime, data)
        stats = result.get("stats") or {}
        step(
            f"Nạp {path.name} ({result.get('source_kind')}/{result.get('source_mode')}): "
            f"+{stats.get('nodes_created', 0)} thành phần, +{stats.get('edges_created', 0)} luồng, "
            f"+{stats.get('findings_created', 0)} phát hiện, {stats.get('redactions', 0)} che bí mật"
        )

    baseline = expect(
        client.post(f"/projects/{project_id}/snapshots", json={"label": "Baseline trước đánh giá", "kind": "BASELINE"}),
        "tạo snapshot baseline",
    )
    step(f"Chụp baseline '{baseline['label']}': {baseline['summary']}")

    findings = expect(client.get(f"/projects/{project_id}/findings"), "tải danh sách phát hiện")["findings"]
    by_ref = {f["finding_ref_id"]: f for f in findings}

    def match_finding(entry: dict) -> dict | None:
        if entry.get("ref_id") and entry["ref_id"] in by_ref:
            return by_ref[entry["ref_id"]]
        candidates = [
            f
            for f in findings
            if f["source_domain"] == entry["source"]
            and entry["asset"].lower() in f["asset_name"].lower()
            and f["vuln_id"].startswith(entry["vuln_prefix"])
        ]
        return candidates[0] if candidates else None

    verified = 0
    verified_refs: list[str] = []
    for entry in VERIFICATIONS:
        finding = match_finding(entry)
        if finding is None:
            fail(f"Không tìm thấy phát hiện cho {entry['label']} ({entry.get('ref_id')}) trong dự án vừa nạp")
        payload = {
            "finding_ref_id": finding["finding_ref_id"],
            "status": entry["status"],
            "evidence_note": entry["note"],
        }
        if entry["control"]:
            payload["compensating_control_type"] = entry["control"]
        result = expect(client.post(f"/projects/{project_id}/verifications", json=payload), f"xác minh {entry['label']}")
        verification = result.get("verification") or result
        step(
            f"Xác minh {entry['label']}: {finding['severity']} → {verification.get('residual_severity', '?')} "
            f"({entry['status']}{' / ' + entry['control'] if entry['control'] else ''}, {verification.get('effective_exposure', '?')})"
        )
        verified_refs.append(finding["finding_ref_id"])
        verified += 1

    evidence_path = ROOT / "samples/evidence/poc-sample.png"
    if evidence_path.exists() and verified_refs:
        with evidence_path.open("rb") as handle:
            ev_resp = expect(
                client.post(
                    f"/projects/{project_id}/evidences",
                    files={"file": (evidence_path.name, handle, "image/png")},
                    data={"finding_ref_id": verified_refs[0]},
                ),
                "tải bằng chứng mẫu cho phát hiện",
            )
        step(f"Đã gắn bằng chứng ảnh mẫu cho phát hiện {verified_refs[0]}: {ev_resp.get('filename')}")

    matrix = expect(client.get(f"/projects/{project_id}/stride"), "tải ma trận STRIDE")
    flow_row = next(
        (
            row
            for row in matrix["rows"]
            if row["target_type"] == "FLOW" and row["label"] == "Internet / WAN → fw-edge"
        ),
        None,
    )
    if flow_row is None:
        flow_row = next((row for row in matrix["rows"] if row["target_type"] == "FLOW"), None)
    if flow_row is None:
        fail("Không tìm thấy luồng nào để ghi chú STRIDE")
    note_result = expect(
        client.put(
            f"/projects/{project_id}/stride/notes",
            json={
                "target_type": "FLOW",
                "target_key": flow_row["target_key"],
                "stride_category": "S",
                "manual_note": STRIDE_NOTE,
                "manual_result": STRIDE_RESULT,
            },
        ),
        "lưu ghi chú STRIDE",
    )
    step(
        f"Ghi chú STRIDE thủ công cho luồng '{flow_row['label']}' (S): "
        f"{note_result['cell']['status']} / {note_result['cell']['manual_result']}"
    )
    assessment_id = note_result["cell"].get("assessment_id")
    if evidence_path.exists() and assessment_id:
        with evidence_path.open("rb") as handle:
            stride_ev = expect(
                client.post(
                    f"/projects/{project_id}/evidences",
                    files={"file": ("stride-proof.png", handle, "image/png")},
                    data={"stride_assessment_id": assessment_id},
                ),
                "tải bằng chứng cho ghi chú STRIDE",
            )
        step(f"Đã gắn bằng chứng cho ghi chú STRIDE: {stride_ev.get('filename')}")

    retest = expect(
        client.post(f"/projects/{project_id}/snapshots", json={"label": "Retest sau xác minh", "kind": "RETEST"}),
        "tạo snapshot retest",
    )
    step(f"Chụp retest '{retest['label']}': {retest['summary']}")

    diff = expect(
        client.get(f"/projects/{project_id}/retest-diff", params={"baseline_id": baseline["id"]}),
        "tính retest diff",
    )
    summary = expect(client.get(f"/projects/{project_id}/verifications/summary"), "tổng hợp xác minh")["summary"]
    kpi = expect(client.get(f"/projects/{project_id}/kpi"), "tải KPI")
    step("---- TỔNG KẾT DEMO ----")
    print(f"  Project ID        : {project_id}")
    print(f"  Mã dự án          : {PROJECT_CODE} — {PROJECT_NAME} ({project['status']})")
    print(f"  Phát hiện         : {summary['total_findings']} (đã xác minh {summary['verified_count']}, độ phủ {summary['coverage_pct']}%)")
    print(f"  Điểm rủi ro       : {summary['risk_score_original']} → {summary['risk_score_residual']} (giảm {summary['reduction_pct']}%)")
    print(f"  Cảnh báo di chuyển ngang: {summary['lateral_warning_count']}")
    print(f"  Retest diff       : fixed={diff['summary']['fixed']} still_open={diff['summary']['still_open']} new={diff['summary']['new']} "
          f"paths_blocked={diff['summary']['paths_blocked']} paths_still_open={diff['summary']['paths_still_open']}")
    print(f"  STRIDE            : {matrix['summary']['auto_cells']} tự động + {note_result['summary']['manual_cells']} thủ công / "
          f"{note_result['summary']['total_cells']} ô (độ phủ {note_result['summary']['coverage_pct']}%)")
    tcvn = kpi.get("tcvn") or {}
    print(f"  TCVN 11930        : {tcvn.get('overall', {}).get('status_label', '—')} · {tcvn.get('disclaimer', '—')}")
    print(f"  KPI keys          : {', '.join(sorted(kpi.keys()))}")
    print(f"  URL               : /#/projects (đăng nhập {USERNAME} / {PASSWORD} rồi mở {PROJECT_CODE})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
