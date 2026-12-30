from __future__ import annotations

import io
from typing import Any

from openpyxl import Workbook
from openpyxl.styles import Alignment, Border, Font, PatternFill, Side
from openpyxl.utils import get_column_letter
from sqlalchemy.orm import Session

from app.models import Project
from app.services.exporters.context import (
    DOMAIN_LABELS,
    SEVERITY_LABELS,
    STATUS_LABELS,
    vn_time,
)
from app.services.snapshot_service import retest_diff

HEADER_FILL = PatternFill("solid", fgColor="1E3A8A")
HEADER_FONT = Font(bold=True, color="FFFFFF", size=10)
TITLE_FONT = Font(bold=True, size=14, color="0F172A")
SUBTLE_FILL = PatternFill("solid", fgColor="F1F5F9")
THIN = Side(style="thin", color="CBD5E1")
BORDER = Border(left=THIN, right=THIN, top=THIN, bottom=THIN)
WRAP = Alignment(wrap_text=True, vertical="top")
SEVERITY_STYLES = {
    "CRITICAL": ("8B0000", "FFFFFF", True),
    "HIGH": ("C2410C", "FFFFFF", True),
    "MEDIUM": ("F59E0B", "111827", True),
    "LOW": ("93C5FD", "111827", False),
    "INFO": ("E2E8F0", "334155", False),
    "NONE": ("F1F5F9", "64748B", False),
}


def _style_header(ws, row: int, col_count: int) -> None:
    for col in range(1, col_count + 1):
        cell = ws.cell(row=row, column=col)
        cell.fill = HEADER_FILL
        cell.font = HEADER_FONT
        cell.alignment = Alignment(wrap_text=True, vertical="center", horizontal="center")
        cell.border = BORDER
    ws.row_dimensions[row].height = 28


def _style_severity(cell, severity: str) -> None:
    fill, color, bold = SEVERITY_STYLES.get(str(severity).upper(), SEVERITY_STYLES["INFO"])
    cell.fill = PatternFill("solid", fgColor=fill)
    cell.font = Font(bold=bold, color=color, size=10)
    cell.alignment = Alignment(horizontal="center", vertical="center", wrap_text=True)
    cell.border = BORDER


def _severity_label(value: Any) -> str:
    code = str(value or "").upper()
    label = SEVERITY_LABELS.get(code)
    return f"{label} ({code})" if label else code


def _status_label(value: Any) -> str:
    code = str(value or "").upper()
    return STATUS_LABELS.get(code, code)


def _domain_label(value: Any) -> str:
    code = str(value or "").upper()
    return DOMAIN_LABELS.get(code, code)


def _add_table(ws, headers: list[str], rows: list[list[Any]], widths: list[int], empty_text: str, severity_cols: list[int] | None = None) -> None:
    ws.append(headers)
    _style_header(ws, 1, len(headers))
    if rows:
        for row in rows:
            ws.append(row)
    else:
        ws.append([empty_text] + [""] * (len(headers) - 1))
    for idx, width in enumerate(widths, start=1):
        ws.column_dimensions[get_column_letter(idx)].width = width
    for row in ws.iter_rows(min_row=2, max_row=ws.max_row, max_col=len(headers)):
        for cell in row:
            cell.alignment = WRAP
            cell.border = BORDER
        for col in severity_cols or []:
            _style_severity(row[col - 1], str(row[col - 1].value or ""))
    ws.freeze_panes = "A2"
    ws.auto_filter.ref = f"A1:{get_column_letter(len(headers))}{max(1, ws.max_row)}"


def _snapshot_line(meta: dict[str, Any]) -> str:
    kind = meta.get("kind") or ""
    label = meta.get("label") or ""
    created = meta.get("created_at")
    created_text = vn_time(_parse_dt(created)) if created else ""
    parts = [part for part in (str(kind), str(label)) if part]
    line = " · ".join(parts)
    if created_text:
        line = f"{line} · {created_text}"
    return line


def _parse_dt(value: Any):
    if not isinstance(value, str) or not value.strip():
        return None
    try:
        from datetime import datetime, timezone

        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
        return parsed if parsed.tzinfo else parsed.replace(tzinfo=timezone.utc)
    except ValueError:
        return None


def build_retest_diff_xlsx(session: Session, project: Project, baseline_id: str, current_id: str | None = None) -> bytes:
    diff = retest_diff(session, project, baseline_id, current_id=current_id)
    summary = diff["summary"]
    baseline = diff["baseline"]
    current = diff["current"]
    generated_at = vn_time()

    wb = Workbook()
    ws = wb.active
    ws.title = "Tổng quan Retest"
    ws["A1"] = "EVAT — Đối chiếu Retest giữa hai mốc đánh giá"
    ws["A1"].font = TITLE_FONT
    ws["A2"] = f"Dự án: {project.name} ({project.code}) · Xuất lúc: {generated_at}"
    ws["A2"].font = Font(italic=True, color="475569")
    ws["A3"] = f"Baseline: {_snapshot_line(baseline)}"
    ws["A4"] = f"Đối chiếu với: {_snapshot_line(current)}"
    for row_idx in (3, 4):
        ws.cell(row=row_idx, column=1).font = Font(color="334155")

    ws.append([])
    ws.append(["Chỉ số đối chiếu", "Giá trị"])
    _style_header(ws, ws.max_row, 2)
    metrics = [
        ("Phát hiện đã khắc phục", summary["fixed"], "Có trong baseline nhưng không còn trong mốc đối chiếu"),
        ("Phát hiện còn tồn tại", summary["still_open"], "Hiện diện ở cả hai mốc"),
        ("Phát hiện phát sinh mới", summary["new"], "Chỉ xuất hiện ở mốc đối chiếu"),
        ("Đường tấn công đã chặn", summary["paths_blocked"], "Có trong baseline nhưng không còn ở mốc đối chiếu"),
        ("Đường tấn công còn sống", summary["paths_still_open"], "Hiện diện ở cả hai mốc"),
        ("Đường tấn công phát sinh mới", summary["paths_new"], "Chỉ xuất hiện ở mốc đối chiếu"),
        ("Tổng phát hiện baseline", baseline.get("summary", {}).get("findings", 0), ""),
        ("Tổng phát hiện mốc đối chiếu", current.get("summary", {}).get("findings", 0), ""),
        ("Cao/Nghiêm trọng baseline", baseline.get("summary", {}).get("critical_high", 0), ""),
        ("Cao/Nghiêm trọng mốc đối chiếu", current.get("summary", {}).get("critical_high", 0), ""),
        ("Tổng đường tấn công baseline", baseline.get("summary", {}).get("paths", 0), ""),
        ("Tổng đường tấn công mốc đối chiếu", current.get("summary", {}).get("paths", 0), ""),
    ]
    for label, value, note in metrics:
        ws.append([label, value, note])
    for row in ws.iter_rows(min_row=6, max_row=ws.max_row, max_col=3):
        for cell in row:
            cell.border = BORDER
            cell.alignment = WRAP
    for row_idx in range(7, ws.max_row + 1):
        ws.cell(row=row_idx, column=1).fill = SUBTLE_FILL
    ws.column_dimensions["A"].width = 40
    ws.column_dimensions["B"].width = 18
    ws.column_dimensions["C"].width = 58
    ws.freeze_panes = "A6"

    fixed_headers = [
        "STT",
        "Mã CVE / Rule",
        "Miền",
        "Tài sản",
        "Tiêu đề",
        "Mức gốc",
        "Tồn dư baseline",
        "Trạng thái xác minh baseline",
    ]
    fixed_rows = [
        [
            idx,
            item.get("cve") or item.get("vuln_id") or "",
            _domain_label(item.get("source_domain")),
            item.get("asset_name") or "",
            item.get("title") or "",
            _severity_label(item.get("severity")),
            _severity_label(item.get("residual_severity")),
            _status_label(item.get("verification_status")),
        ]
        for idx, item in enumerate(diff["findings"]["fixed"], start=1)
    ]
    _add_table(
        wb.create_sheet("Đã khắc phục"),
        fixed_headers,
        fixed_rows,
        [6, 22, 18, 28, 48, 18, 18, 26],
        "Không có phát hiện nào được khắc phục so với baseline.",
        severity_cols=[6, 7],
    )

    still_headers = [
        "STT",
        "Mã CVE / Rule",
        "Miền",
        "Tài sản",
        "Tiêu đề",
        "Mức gốc baseline",
        "Mức gốc hiện tại",
        "Tồn dư baseline",
        "Tồn dư hiện tại",
        "Trạng thái xác minh",
        "Thay đổi mức",
    ]
    still_rows = [
        [
            idx,
            item.get("cve") or item.get("vuln_id") or "",
            _domain_label(item.get("source_domain")),
            item.get("asset_name") or "",
            item.get("title") or "",
            _severity_label(item.get("baseline_severity")),
            _severity_label(item.get("current_severity")),
            _severity_label(item.get("baseline_residual")),
            _severity_label(item.get("current_residual")),
            _status_label(item.get("verification_status")),
            "Có" if item.get("severity_changed") else "Không",
        ]
        for idx, item in enumerate(diff["findings"]["still_open"], start=1)
    ]
    _add_table(
        wb.create_sheet("Còn tồn tại"),
        still_headers,
        still_rows,
        [6, 22, 18, 28, 44, 18, 18, 18, 18, 26, 12],
        "Không có phát hiện nào còn tồn tại giữa hai mốc.",
        severity_cols=[6, 7, 8, 9],
    )

    new_headers = [
        "STT",
        "Mã CVE / Rule",
        "Miền",
        "Tài sản",
        "Tiêu đề",
        "Mức gốc",
        "Tồn dư hiện tại",
        "Trạng thái xác minh",
    ]
    new_rows = [
        [
            idx,
            item.get("cve") or item.get("vuln_id") or "",
            _domain_label(item.get("source_domain")),
            item.get("asset_name") or "",
            item.get("title") or "",
            _severity_label(item.get("severity")),
            _severity_label(item.get("residual_severity")),
            _status_label(item.get("verification_status")),
        ]
        for idx, item in enumerate(diff["findings"]["new"], start=1)
    ]
    _add_table(
        wb.create_sheet("Phát sinh mới"),
        new_headers,
        new_rows,
        [6, 22, 18, 28, 48, 18, 18, 26],
        "Không có phát hiện nào phát sinh mới ở mốc đối chiếu.",
        severity_cols=[6, 7],
    )

    path_headers = ["STT", "Mã đường (canonical hash)", "Chi phí", "Crown Jewel", "Liên miền", "Diễn giải đường tấn công"]
    path_rows = [
        [
            idx,
            item.get("hash") or "",
            item.get("cost"),
            item.get("crown_jewel_key") or "",
            "Có" if item.get("crosses_domains") else "Không",
            item.get("narrative") or "",
        ]
        for idx, item in enumerate(diff["paths"]["blocked"], start=1)
    ]
    _add_table(
        wb.create_sheet("Đường tấn công đã chặn"),
        path_headers,
        path_rows,
        [6, 30, 10, 28, 12, 96],
        "Không có đường tấn công nào bị chặn so với baseline.",
    )

    buffer = io.BytesIO()
    wb.save(buffer)
    return buffer.getvalue()
