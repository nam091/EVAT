from __future__ import annotations

import io

from openpyxl import Workbook
from openpyxl.formatting.rule import CellIsRule
from openpyxl.styles import Alignment, Border, Font, PatternFill, Side
from openpyxl.utils import get_column_letter
from openpyxl.worksheet.datavalidation import DataValidation

from app.engines.tcvn_mapper import TCVN_DISCLAIMER, TCVN_STATUS_LABELS
from app.services.exporters.context import (
    CONTROL_LABELS,
    EXPOSURE_LABELS,
    SEVERITY_LABELS,
    STATUS_LABELS,
    TCVN_MAP,
    build_export_context,
)

def build_findings_xlsx(session: Session, project: Project) -> bytes:
    data = build_export_context(session, project)
    wb = Workbook()
    header_fill = PatternFill("solid", fgColor="1E3A8A")
    header_font = Font(bold=True, color="FFFFFF", size=10)
    title_font = Font(bold=True, size=14, color="0F172A")
    subtle_fill = PatternFill("solid", fgColor="F1F5F9")
    thin = Side(style="thin", color="CBD5E1")
    border = Border(left=thin, right=thin, top=thin, bottom=thin)
    wrap = Alignment(wrap_text=True, vertical="top")
    SEVERITY_STYLES = {
        "CRITICAL": ("8B0000", "FFFFFF", True),
        "HIGH": ("C2410C", "FFFFFF", True),
        "MEDIUM": ("F59E0B", "111827", True),
        "LOW": ("93C5FD", "111827", False),
        "INFO": ("E2E8F0", "334155", False),
        "NONE": ("F1F5F9", "64748B", False),
    }

    def style_header(ws, row: int, col_count: int) -> None:
        for col in range(1, col_count + 1):
            cell = ws.cell(row=row, column=col)
            cell.fill = header_fill
            cell.font = header_font
            cell.alignment = Alignment(wrap_text=True, vertical="center", horizontal="center")
            cell.border = border
        ws.row_dimensions[row].height = 28

    def style_severity(cell, severity: str) -> None:
        fill, color, bold = SEVERITY_STYLES.get(str(severity).upper(), SEVERITY_STYLES["INFO"])
        cell.fill = PatternFill("solid", fgColor=fill)
        cell.font = Font(bold=bold, color=color, size=10)
        cell.alignment = Alignment(horizontal="center", vertical="center", wrap_text=True)
        cell.border = border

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
        "STT", "Mã CVE / Rule", "Miền", "Tên tài sản", "CWE", "Tiêu đề", "Mức gốc", "CVSS",
        "STRIDE", "Trạng thái xác minh", "Bằng chứng xác minh", "Kiểm soát bù", "Mức tồn dư",
        "Phơi nhiễm hiệu lực", "Cảnh báo di chuyển ngang", "Nhóm TCVN 11930 — Ánh xạ tham chiếu kỹ thuật (sơ bộ)", "Khuyến nghị", "Bằng chứng cần thu thập",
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
                ", ".join(f["tcvn_group_names"]),
                f["recommendation"],
                f["required_evidence_hint"],
            ]
        )
    widths = [6, 20, 18, 28, 16, 42, 12, 8, 14, 24, 40, 22, 12, 18, 16, 30, 44, 40]
    for idx, width in enumerate(widths, start=1):
        ws2.column_dimensions[get_column_letter(idx)].width = width
    for row in ws2.iter_rows(min_row=2, max_row=ws2.max_row, max_col=len(headers)):
        for cell in row:
            cell.alignment = wrap
            cell.border = border
        style_severity(row[6], str(row[6].value or ""))
        style_severity(row[12], str(row[12].value or ""))
    status_values = ",".join(STATUS_LABELS.values())
    control_values = ",".join(v for v in CONTROL_LABELS.values() if "," not in v)
    dv_status = DataValidation(type="list", formula1=f'"{status_values}"', allow_blank=False)
    dv_status.error = "Chọn trạng thái xác minh hợp lệ."
    dv_status.errorTitle = "Trạng thái xác minh"
    dv_status.prompt = "Chọn trạng thái xác minh từ danh sách."
    dv_status.promptTitle = "Trạng thái xác minh"
    dv_control = DataValidation(type="list", formula1=f'"{control_values}"', allow_blank=True)
    dv_control.error = "Chọn loại kiểm soát bù hợp lệ."
    dv_control.errorTitle = "Kiểm soát bù"
    dv_control.prompt = "Chọn loại kiểm soát bù từ danh sách."
    dv_control.promptTitle = "Kiểm soát bù"
    ws2.add_data_validation(dv_status)
    ws2.add_data_validation(dv_control)
    if ws2.max_row >= 2:
        dv_status.add(f"J2:J{ws2.max_row}")
        dv_control.add(f"L2:L{ws2.max_row}")
    ws2.freeze_panes = "A2"
    ws2.auto_filter.ref = f"A1:{get_column_letter(len(headers))}{max(1, ws2.max_row)}"
    cf_ranges = f"G2:H{max(2, ws2.max_row)}"
    cf_styles = [
        ("CRITICAL", "8B0000", "FFFFFF", True),
        ("HIGH", "C2410C", "FFFFFF", True),
        ("MEDIUM", "F59E0B", "111827", True),
        ("LOW", "93C5FD", "111827", False),
        ("INFO", "E2E8F0", "334155", False),
        ("NONE", "F1F5F9", "64748B", False),
    ]
    for value, fill_hex, font_hex, bold in cf_styles:
        ws2.conditional_formatting.add(
            cf_ranges,
            CellIsRule(
                operator="equal",
                formula=[f'"{value}"'],
                fill=PatternFill(start_color=fill_hex, end_color=fill_hex, fill_type="solid"),
                font=Font(color=font_hex, bold=bold, size=10),
            ),
        )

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

    # Sheet 06: TCVN 11930 summary
    ws6 = wb.create_sheet("06_TCVN_11930_Summary")
    tcvn = data["tcvn_11930_summary"]
    ws6["A1"] = f"{TCVN_DISCLAIMER} — {tcvn['standard']}: {tcvn['title']}"
    ws6["A1"].font = title_font
    ws6["A2"] = f"Tổng phát hiện: {tcvn['overall']['total_findings']} · Chưa khắc phục: {tcvn['overall']['unresolved']} · Nhóm đạt: {tcvn['overall']['compliant_groups']}/{tcvn['overall']['total_groups']} · Cấp cao nhất còn tồn tại: {tcvn['overall']['highest_level']}"
    ws6.append([])
    ws6.append(["Nhóm yêu cầu", "Yêu cầu kỹ thuật", "Tổng phát hiện", "Chưa khắc phục", "Cao / Nghiêm trọng", "Điểm tồn dư", "Trạng thái"])
    style_header(ws6, 4, 7)
    for g in tcvn["groups"]:
        ws6.append([g["name"], g["requirement"], g["total"], g["unresolved"], g["high_critical"], g["residual_risk_score"], TCVN_STATUS_LABELS.get(g["status"], g["status"])])
    ws6.append([])
    ws6.append(["Cấp độ TCVN", "Diễn giải", "Số phát hiện chưa khắc phục"])
    style_header(ws6, ws6.max_row, 3)
    for level in tcvn["levels"]:
        ws6.append([f"{level['name']} — {level['level']}", level["description"], level["unresolved"]])
    for idx, width in enumerate([30, 64, 16, 18, 20, 14, 20], start=1):
        ws6.column_dimensions[get_column_letter(idx)].width = width
    for row in ws6.iter_rows(min_row=5, max_row=ws6.max_row, max_col=7):
        for cell in row:
            cell.alignment = wrap
            cell.border = border

    # Sheet 07: Attack paths & choke points (with saved what-if)
    ws7 = wb.create_sheet("07_Attack_Paths_Choke_Points")
    ws7["A1"] = "Đường tấn công, Choke Point & khuyến nghị ưu tiên"
    ws7["A1"].font = title_font
    ws7.append([])
    ws7.append(["STT", "Mã đường", "Chi phí", "Các lớp", "Diễn giải đường tấn công", "Crown Jewel"])
    style_header(ws7, ws7.max_row, 6)
    for idx, path in enumerate(data["attack_paths"]["paths"], start=1):
        ws7.append([idx, path["canonical_path_hash"], path["cost"], " → ".join(path["layers"]), path["narrative"], path["cluster_labels"][-1] if path["cluster_labels"] else ""])
    ws7.append([])
    ws7.append(["Choke Point", "Loại", "Lớp", "Số đường đi qua", "Exposure Reduction (%)"])
    style_header(ws7, ws7.max_row, 5)
    for cp in data["attack_paths"]["choke_points"]:
        ws7.append([cp["label"], cp["type"], cp.get("layer", ""), cp["paths_through"], cp["exposure_reduction_pct"]])
    for idx, width in enumerate([32, 28, 14, 20, 80, 28], start=1):
        ws7.column_dimensions[get_column_letter(idx)].width = width
    for row in ws7.iter_rows(min_row=2, max_row=ws7.max_row, max_col=6):
        for cell in row:
            cell.alignment = wrap
            cell.border = border

    buffer = io.BytesIO()
    wb.save(buffer)
    return buffer.getvalue()

