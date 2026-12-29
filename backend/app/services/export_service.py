from __future__ import annotations

import io
from datetime import datetime, timedelta, timezone
from typing import Any
from xml.sax.saxutils import escape, quoteattr

from openpyxl import Workbook
from openpyxl.styles import Alignment, Border, Font, PatternFill, Side
from openpyxl.utils import get_column_letter
from sqlalchemy.orm import Session

from app.models import Project
from app.services.analysis_service import analyze_project
from app.services.stride_service import build_stride_matrix
from app.services.verification_service import list_findings_with_verification

UTC7 = timezone(timedelta(hours=7))

DOMAIN_LABELS = {"VA": "Lỗ hổng VA", "K8S": "Kubernetes", "NETWORK": "Mạng", "AD": "Active Directory", "FLOW": "Luồng dữ liệu"}
STATUS_LABELS = {
    "UNVERIFIED": "Chưa xác minh",
    "CONFIRMED": "Đã xác nhận",
    "MITIGATED_BY_CONTROL": "Giảm thiểu bằng kiểm soát",
    "FALSE_POSITIVE": "Dương tính giả",
    "NOT_APPLICABLE": "Không áp dụng",
}
CONTROL_LABELS = {
    "SEGMENTATION": "Phân vùng cách ly",
    "K8S_NETWORK_POLICY": "K8s NetworkPolicy",
    "PERIMETER_FIREWALL": "Firewall vành đai",
    "WAF": "WAF",
    "MTLS_AUTH": "mTLS / Xác thực dịch vụ",
    "INTERNAL_ONLY": "Chỉ nội bộ",
    "OTHER": "Khác",
}
EXPOSURE_LABELS = {
    "PUBLIC": "Công khai",
    "FILTERED_INTERNAL": "Nội bộ có lọc",
    "ISOLATED": "Cách ly",
    "NOT_APPLICABLE": "Không áp dụng",
}
SEVERITY_LABELS = {"CRITICAL": "Nghiêm trọng", "HIGH": "Cao", "MEDIUM": "Trung bình", "LOW": "Thấp", "INFO": "Thông tin", "NONE": "Không còn"}
TCVN_MAP = {
    "CRITICAL": "Mức 4 – Nghiêm trọng",
    "HIGH": "Mức 3 – Cao",
    "MEDIUM": "Mức 2 – Trung bình",
    "LOW": "Mức 1 – Thấp",
    "INFO": "Mức 1 – Thông tin",
    "NONE": "Đã xử lý / loại trừ",
}


def vn_time(dt: datetime | None = None) -> str:
    moment = dt or datetime.now(timezone.utc)
    if moment.tzinfo is None:
        moment = moment.replace(tzinfo=timezone.utc)
    return moment.astimezone(UTC7).strftime("%d/%m/%Y %H:%M:%S UTC+7")


def _finding_row(item: dict[str, Any], index: int) -> dict[str, Any]:
    verification = item.get("verification") or {}
    return {
        "stt": index,
        "reference": item.get("cve") or item.get("vuln_id"),
        "finding_ref_id": item["finding_ref_id"],
        "domain": item["source_domain"],
        "domain_label": DOMAIN_LABELS.get(item["source_domain"], item["source_domain"]),
        "asset_name": item["asset_name"],
        "vuln_id": item["vuln_id"],
        "cve": item.get("cve"),
        "cwe": item.get("cwe") or [],
        "title": item["title"],
        "description": item.get("description") or "",
        "recommendation": item.get("recommendation") or "",
        "original_severity": item["severity"],
        "residual_severity": item["residual_severity"],
        "cvss_score": item.get("cvss_score"),
        "cvss_vector": item.get("cvss_vector"),
        "stride": item.get("stride_labels") or [],
        "stride_unmapped": bool(item.get("stride_unmapped")),
        "verification_status": item["verification_status"],
        "verification_status_label": STATUS_LABELS.get(item["verification_status"], item["verification_status"]),
        "evidence_note": verification.get("evidence_note") or "",
        "compensating_control_type": verification.get("compensating_control_type"),
        "compensating_control_label": CONTROL_LABELS.get(verification.get("compensating_control_type") or "", ""),
        "effective_exposure": item["effective_exposure"],
        "effective_exposure_label": EXPOSURE_LABELS.get(item["effective_exposure"], item["effective_exposure"]),
        "lateral_movement_warning": bool(item.get("lateral_movement_warning")),
        "required_evidence_hint": item.get("required_evidence_hint") or "",
        "tcvn_11930": TCVN_MAP.get(item["residual_severity"], ""),
        "evidence": item.get("evidence") or {},
    }


def build_findings_json(session: Session, project: Project) -> dict[str, Any]:
    listing = list_findings_with_verification(session, project)
    analysis = analyze_project(session, project)
    stride = build_stride_matrix(session, project)
    raw_sim = analysis["raw_sim"]
    findings = [_finding_row(item, idx + 1) for idx, item in enumerate(listing["findings"])]
    paths = [
        {
            "canonical_path_hash": p["hash"],
            "cost": p["cost"],
            "cluster_keys": p["cluster_keys"],
            "cluster_labels": p["cluster_labels"],
            "narrative": p["display_narrative"],
            "crosses_domains": p["crosses_domains"],
            "layers": p["layers"],
            "findings": [
                {
                    "finding_ref_id": f["finding_ref_id"],
                    "vuln_id": f["vuln_id"],
                    "cve": f.get("cve"),
                    "title": f["title"],
                    "severity": f["severity"],
                    "residual_severity": f["residual_severity"],
                    "asset_name": f["asset_name"],
                }
                for f in p["findings"]
            ],
        }
        for p in analysis["paths"]
    ]
    return {
        "schema": "evat.export.v2",
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "generated_at_utc7": vn_time(),
        "project": {
            "id": str(project.id),
            "name": project.name,
            "code": project.code,
            "description": project.description,
            "status": project.status,
            "crown_jewel_roles": project.crown_jewel_roles or ["Database"],
        },
        "summary": {
            "three_layers": listing["summary"],
            "attack_paths": raw_sim["summary"],
            "stride": stride["summary"],
        },
        "findings": findings,
        "attack_paths": {
            "paths": paths,
            "choke_points": analysis["choke_points"],
        },
        "stride_matrix": [
            {
                "target_type": row["target_type"],
                "target_key": row["target_key"],
                "label": row["label"],
                "sublabel": row["sublabel"],
                "cells": {
                    cat: {
                        "status": cell["status"],
                        "auto_count": cell["auto_count"],
                        "auto_refs": [a["vuln_id"] for a in cell["auto"]],
                        "manual_note": cell["manual_note"],
                    }
                    for cat, cell in row["cells"].items()
                },
            }
            for row in stride["rows"]
        ],
        "mappings": {
            "domains": DOMAIN_LABELS,
            "verification_statuses": STATUS_LABELS,
            "compensating_controls": CONTROL_LABELS,
            "effective_exposures": EXPOSURE_LABELS,
            "tcvn_11930_2017": TCVN_MAP,
        },
    }


def build_findings_xlsx(session: Session, project: Project) -> bytes:
    data = build_findings_json(session, project)
    wb = Workbook()
    header_fill = PatternFill("solid", fgColor="1E3A8A")
    header_font = Font(bold=True, color="FFFFFF", size=10)
    title_font = Font(bold=True, size=14, color="0F172A")
    subtle_fill = PatternFill("solid", fgColor="F1F5F9")
    thin = Side(style="thin", color="CBD5E1")
    border = Border(left=thin, right=thin, top=thin, bottom=thin)
    wrap = Alignment(wrap_text=True, vertical="top")

    def style_header(ws, row: int, col_count: int) -> None:
        for col in range(1, col_count + 1):
            cell = ws.cell(row=row, column=col)
            cell.fill = header_fill
            cell.font = header_font
            cell.alignment = Alignment(wrap_text=True, vertical="center", horizontal="center")
            cell.border = border
        ws.row_dimensions[row].height = 28

    # Sheet 1: Tổng quan
    ws = wb.active
    ws.title = "Tổng quan"
    ws["A1"] = "EVAT — Báo cáo đánh giá 3 lớp (Rủi ro gốc → Xác minh → Rủi ro tồn dư)"
    ws["A1"].font = title_font
    ws["A2"] = f"Dự án: {project.name} ({project.code}) · Trạng thái: {project.status} · Xuất lúc: {data['generated_at_utc7']}"
    ws["A2"].font = Font(italic=True, color="475569")
    summary = data["summary"]["three_layers"]
    rows = [
        ("Chỉ số", "Giá trị"),
        ("Tổng số phát hiện đang hoạt động", summary["total_findings"]),
        ("Đã xác minh", summary["verified_count"]),
        ("Chưa xác minh", summary["unverified_count"]),
        ("Tỷ lệ bao phủ xác minh (%)", summary["coverage_pct"]),
        ("Điểm rủi ro gốc", summary["risk_score_original"]),
        ("Điểm rủi ro tồn dư", summary["risk_score_residual"]),
        ("Mức giảm rủi ro (%)", summary["reduction_pct"]),
        ("Số cảnh báo di chuyển ngang", summary["lateral_warning_count"]),
        ("Số đường tấn công sống sót", data["summary"]["attack_paths"]["total_paths"]),
        ("Số Crown Jewel", len(data["summary"]["attack_paths"]["crown_jewels"])),
        ("", ""),
        ("Phân bố mức gốc", ""),
    ]
    for sev, count in summary["original_counts"].items():
        rows.append((f"  {SEVERITY_LABELS.get(sev, sev)} ({sev})", count))
    rows.append(("Phân bố mức tồn dư", ""))
    for sev, count in summary["residual_counts"].items():
        rows.append((f"  {SEVERITY_LABELS.get(sev, sev)} ({sev})", count))
    rows.append(("Trạng thái xác minh", ""))
    for status, count in summary["status_counts"].items():
        rows.append((f"  {STATUS_LABELS.get(status, status)}", count))
    rows.append(("Phơi nhiễm hiệu lực", ""))
    for exposure, count in summary["exposure_counts"].items():
        rows.append((f"  {EXPOSURE_LABELS.get(exposure, exposure)}", count))
    start = 4
    for idx, (label, value) in enumerate(rows):
        ws.cell(row=start + idx, column=1, value=label).border = border
        ws.cell(row=start + idx, column=2, value=value).border = border
        if idx == 0:
            style_header(ws, start, 2)
        elif value == "":
            ws.cell(row=start + idx, column=1).font = Font(bold=True)
            ws.cell(row=start + idx, column=1).fill = subtle_fill
    ws.column_dimensions["A"].width = 52
    ws.column_dimensions["B"].width = 22

    # Sheet 2: Bảng 3 lớp
    ws2 = wb.create_sheet("Bảng 3 lớp")
    headers = [
        "STT", "Mã CVE / Rule", "Miền", "Tài sản", "CWE", "Tiêu đề", "Mức gốc", "CVSS",
        "STRIDE", "Trạng thái xác minh", "Bằng chứng xác minh", "Kiểm soát bù", "Mức tồn dư",
        "Phơi nhiễm hiệu lực", "Cảnh báo di chuyển ngang", "Ánh xạ TCVN 11930:2017", "Khuyến nghị", "Bằng chứng cần thu thập",
    ]
    ws2.append(headers)
    style_header(ws2, 1, len(headers))
    for f in data["findings"]:
        ws2.append(
            [
                f["stt"],
                f["reference"],
                f["domain_label"],
                f["asset_name"],
                ", ".join(f["cwe"]),
                f["title"],
                f["original_severity"],
                f["cvss_score"],
                ", ".join(f["stride"]) if f["stride"] else "UNMAPPED",
                f["verification_status_label"],
                f["evidence_note"],
                f["compensating_control_label"],
                f["residual_severity"],
                f["effective_exposure_label"],
                "Có" if f["lateral_movement_warning"] else "Không",
                f["tcvn_11930"],
                f["recommendation"],
                f["required_evidence_hint"],
            ]
        )
    widths = [6, 20, 18, 26, 16, 42, 12, 8, 14, 24, 40, 22, 12, 18, 16, 24, 44, 40]
    for idx, width in enumerate(widths, start=1):
        ws2.column_dimensions[get_column_letter(idx)].width = width
    for row in ws2.iter_rows(min_row=2, max_row=ws2.max_row, max_col=len(headers)):
        for cell in row:
            cell.alignment = wrap
            cell.border = border
    ws2.freeze_panes = "A2"
    ws2.auto_filter.ref = f"A1:{get_column_letter(len(headers))}{max(1, ws2.max_row)}"

    # Sheet 3: Đường tấn công
    ws3 = wb.create_sheet("Đường tấn công")
    ws3.append(["STT", "Mã đường (canonical hash)", "Chi phí", "Các lớp", "Diễn giải đường tấn công", "Crown Jewel"])
    style_header(ws3, 1, 6)
    for idx, path in enumerate(data["attack_paths"]["paths"], start=1):
        ws3.append([idx, path["canonical_path_hash"], path["cost"], " → ".join(path["layers"]), path["narrative"], path["cluster_labels"][-1] if path["cluster_labels"] else ""])
    ws3.append([])
    ws3.append(["Choke Point", "Loại", "Lớp", "Số đường đi qua", "Exposure Reduction (%)"])
    style_header(ws3, ws3.max_row, 5)
    for cp in data["attack_paths"]["choke_points"]:
        ws3.append([cp["label"], cp["type"], cp.get("layer", ""), cp["paths_through"], cp["exposure_reduction_pct"]])
    for idx, width in enumerate([24, 28, 12, 24, 80, 28], start=1):
        ws3.column_dimensions[get_column_letter(idx)].width = width
    for row in ws3.iter_rows(min_row=2, max_row=ws3.max_row):
        for cell in row:
            cell.alignment = wrap

    # Sheet 4: STRIDE
    ws4 = wb.create_sheet("STRIDE")
    ws4.append(["Đối tượng", "Loại", "S", "T", "R", "I", "D", "E"])
    style_header(ws4, 1, 8)
    for row in data["stride_matrix"]:
        values = [row["label"], "Luồng" if row["target_type"] == "FLOW" else "Thành phần"]
        for cat in ("S", "T", "R", "I", "D", "E"):
            cell = row["cells"][cat]
            if cell["status"] == "MANUAL":
                text = f"MANUAL: {cell['manual_note']}"
            elif cell["status"] == "AUTO":
                text = f"AUTO ×{cell['auto_count']}: {', '.join(cell['auto_refs'][:3])}"
            else:
                text = "—"
            values.append(text)
        ws4.append(values)
    ws4.column_dimensions["A"].width = 40
    ws4.column_dimensions["B"].width = 14
    for idx in range(3, 9):
        ws4.column_dimensions[get_column_letter(idx)].width = 30
    for row in ws4.iter_rows(min_row=2, max_row=ws4.max_row):
        for cell in row:
            cell.alignment = wrap
            cell.border = border

    buffer = io.BytesIO()
    wb.save(buffer)
    return buffer.getvalue()


def build_drawio_xml(session: Session, project: Project) -> str:
    analysis = analyze_project(session, project)
    clusters = analysis["clusters"]
    edges = analysis["edges"]
    boundaries = analysis["boundaries"]
    path_pairs: set[tuple[str, str]] = set()
    for path in analysis["paths"]:
        keys = path["cluster_keys"]
        for idx in range(len(keys) - 1):
            path_pairs.add((keys[idx], keys[idx + 1]))

    boundary_index = {b["name"]: idx for idx, b in enumerate(boundaries)}
    positions: dict[str, tuple[float, float, float, float, int]] = {}
    row_counter: dict[str, int] = {}
    zone_cells: list[str] = []
    for b_idx, boundary in enumerate(boundaries):
        members = [c for c in clusters if c["trust_boundary"] == boundary["name"]]
        if not members:
            continue
        x = 40 + b_idx * 300
        y0 = 60
        zone_cells.append(f'<mxCell id="zone-{b_idx}" value={quoteattr(boundary["name"])} style="swimlane;whiteSpace=wrap;html=1;startSize=32;rounded=1;arcSize=6;fillColor=#f8fafc;strokeColor=#94a3b8;fontStyle=1;fontColor=#475569;fontSize=11;" vertex="1" parent="1"><mxGeometry x="{x}" y="{y0}" width="250" height="{60 + len(members) * 86}" as="geometry"/></mxCell>')
        for m_idx, cluster in enumerate(sorted(members, key=lambda c: (str(c["label"])))):
            nx = x + 20
            ny = y0 + 42 + m_idx * 86
            positions[cluster["id"]] = (nx, ny, 210, 64, b_idx)
        row_counter[boundary["name"]] = len(members)

    severity_stroke = {"CRITICAL": "#be123c", "HIGH": "#e11d48", "MEDIUM": "#d97706", "LOW": "#64748b", "INFO": "#64748b", "NONE": "#94a3b8"}
    node_cells: list[str] = []
    per_boundary_index: dict[str, int] = {}
    for boundary in boundaries:
        members = sorted([c for c in clusters if c["trust_boundary"] == boundary["name"]], key=lambda c: str(c["label"]))
        for idx, cluster in enumerate(members):
            per_boundary_index[cluster["id"]] = idx
    for cluster in clusters:
        if cluster["id"] not in positions:
            continue
        _, _, _, _, b_idx = positions[cluster["id"]]
        stroke = "#b45309" if cluster.get("is_crown_jewel") else severity_stroke.get(cluster["severity"], "#2563eb")
        fill = "#fffbeb" if cluster.get("is_crown_jewel") else "#ffffff"
        subtitle = f"{cluster['severity']} · {cluster['member_count']} thành phần"
        if cluster.get("outlier"):
            subtitle += " · Outlier"
        value = f"<b>{escape(cluster['label'])}</b><br><span style='font-size:10px;color:#475569'>{escape(subtitle)}</span>"
        style = f"rounded=1;whiteSpace=wrap;html=1;fillColor={fill};strokeColor={stroke};strokeWidth=2;fontSize=12;fontColor=#0f172a;arcSize=12;"
        if cluster.get("outlier"):
            style += "dashed=1;"
        rel_y = 42 + per_boundary_index.get(cluster["id"], 0) * 86
        node_cells.append(
            f'<mxCell id={quoteattr("node-" + cluster["id"])} value={quoteattr(value)} style={quoteattr(style)} vertex="1" parent={quoteattr("zone-" + str(b_idx))}>'
            f'<mxGeometry x="20" y="{rel_y}" width="210" height="64" as="geometry"/></mxCell>'
        )

    edge_cells: list[str] = []
    for idx, edge in enumerate(edges):
        if edge["source"] not in positions or edge["target"] not in positions:
            continue
        on_path = (edge["source"], edge["target"]) in path_pairs
        style = "edgeStyle=orthogonalEdgeStyle;rounded=1;orthogonalLoop=1;jettySize=auto;html=1;endArrow=block;endFill=1;"
        style += f"strokeColor={'#e11d48' if on_path else '#475569'};strokeWidth={2.5 if on_path else 1.4};fontSize=9;labelBackgroundColor=#ffffff;"
        if edge["provenance"] == "INFERRED":
            style += "dashed=1;"
        edge_cells.append(
            f'<mxCell id={quoteattr("edge-" + edge["id"])} value={quoteattr(edge["label"])} style={quoteattr(style)} edge="1" parent="1" source={quoteattr("node-" + edge["source"])} target={quoteattr("node-" + edge["target"])}>'
            '<mxGeometry relative="1" as="geometry"/></mxCell>'
        )

    xml = (
        '<?xml version="1.0" encoding="UTF-8"?>\n'
        f'<mxfile host="evat" agent="EVAT" version="24.0.0" type="device">\n'
        f'  <diagram id="evat-{escape(project.code)}" name={quoteattr(project.name[:60])}>\n'
        '    <mxGraphModel dx="1400" dy="900" grid="1" gridSize="10" guides="1" tooltips="1" connect="1" arrows="1" fold="1" page="1" pageScale="1" pageWidth="1600" pageHeight="1000" math="0" shadow="0">\n'
        "      <root>\n"
        '        <mxCell id="0"/>\n'
        '        <mxCell id="1" parent="0"/>\n'
        + "".join(f"        {cell}\n" for cell in zone_cells)
        + "".join(f"        {cell}\n" for cell in node_cells)
        + "".join(f"        {cell}\n" for cell in edge_cells)
        + "      </root>\n"
        "    </mxGraphModel>\n"
        "  </diagram>\n"
        "</mxfile>\n"
    )
    return xml
