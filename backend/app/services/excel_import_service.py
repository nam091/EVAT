from __future__ import annotations

import hashlib
import io
import re
from typing import Any

from openpyxl import load_workbook
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.errors import ApiError
from app.engines.attack_simulator import feedback_after_change
from app.engines.verification import VerificationValidationError, compute_residual, validate_verification_payload
from app.models import Finding, FindingVerification, GraphNode, Project, User
from app.services.analysis_service import verification_to_dict
from app.services.audit_service import write_audit
from app.services.exporters.context import CONTROL_LABELS, STATUS_LABELS
from app.services.ingest_service import ensure_project_writable
from app.services.verification_service import (
    _apply_verification,
    _finding_view,
    _infer_lateral_for,
    _lateral_context,
    _simulate,
)

SHEET_NAME = "Bảng 3 lớp"
MAX_IMPORT_BYTES = 15 * 1024 * 1024
MAX_ROWS = 5000
REQUIRED_COLUMNS = ("finding_ref_id", "Trạng thái xác minh", "Bằng chứng xác minh", "Kiểm soát bù")


def _norm(value: Any) -> str:
    return re.sub(r"\s+", " ", str(value or "").strip()).casefold()


def _build_reverse_map(labels: dict[str, str]) -> dict[str, str]:
    mapping: dict[str, str] = {}
    for code, label in labels.items():
        mapping[_norm(label)] = code
        mapping[_norm(code)] = code
    return mapping


STATUS_BY_TEXT = _build_reverse_map(STATUS_LABELS)
CONTROL_BY_TEXT = _build_reverse_map(CONTROL_LABELS)


def _cell_text(value: Any) -> str:
    if value is None:
        return ""
    if isinstance(value, bool):
        return "Có" if value else "Không"
    if isinstance(value, float) and value.is_integer():
        return str(int(value))
    return str(value).strip()


def _parse_status(value: Any) -> str | None:
    text = _norm(value)
    if not text:
        return None
    return STATUS_BY_TEXT.get(text)


def _parse_control(value: Any) -> tuple[str | None, bool]:
    text = _cell_text(value)
    if not text:
        return None, True
    code = CONTROL_BY_TEXT.get(_norm(text))
    return code, code is not None


def import_verifications_excel(session: Session, project: Project, user: User, *, filename: str, data: bytes) -> dict[str, Any]:
    ensure_project_writable(project, user)
    clean_filename = str(filename or "verifications.xlsx").strip() or "verifications.xlsx"
    if not clean_filename.lower().endswith(".xlsx"):
        raise ApiError(422, "INVALID_EXCEL", "Tệp nhập xác minh phải có định dạng .xlsx.")
    if not data:
        raise ApiError(422, "INVALID_EXCEL", "Tệp Excel rỗng.")
    if len(data) > MAX_IMPORT_BYTES:
        raise ApiError(413, "EXCEL_TOO_LARGE", "Tệp Excel vượt quá giới hạn 15 MB.")
    if not data.startswith(b"PK"):
        raise ApiError(422, "INVALID_EXCEL", "Nội dung tệp không phải workbook .xlsx hợp lệ.")
    try:
        workbook = load_workbook(io.BytesIO(data), read_only=True, data_only=True)
    except Exception as exc:  # noqa: BLE001
        raise ApiError(422, "INVALID_EXCEL", "Không đọc được workbook .xlsx.") from exc
    try:
        if SHEET_NAME not in workbook.sheetnames:
            raise ApiError(422, "INVALID_EXCEL", f"Workbook thiếu sheet '{SHEET_NAME}'. Hãy dùng tệp Excel xuất từ EVAT.")
        ws = workbook[SHEET_NAME]
        rows_iter = ws.iter_rows(values_only=True)
        try:
            header_row = next(rows_iter)
        except StopIteration as exc:
            raise ApiError(422, "INVALID_EXCEL", f"Sheet '{SHEET_NAME}' không có dòng tiêu đề.") from exc
        headers = [_cell_text(cell) for cell in header_row]
        header_index: dict[str, int] = {}
        for index, header in enumerate(headers):
            if header and header not in header_index:
                header_index[header] = index
        missing = [column for column in REQUIRED_COLUMNS if column not in header_index]
        if missing:
            raise ApiError(
                422,
                "INVALID_EXCEL",
                "Sheet 'Bảng 3 lớp' thiếu cột bắt buộc: " + ", ".join(missing) + ". Hãy dùng tệp Excel xuất từ EVAT (không xóa cột ẩn finding_ref_id).",
                details={"missing_columns": missing},
            )
        ref_idx = header_index["finding_ref_id"]
        status_idx = header_index["Trạng thái xác minh"]
        note_idx = header_index["Bằng chứng xác minh"]
        control_idx = header_index["Kiểm soát bù"]

        findings = {
            finding.finding_ref_id: finding
            for finding in session.scalars(
                select(Finding).where(Finding.project_id == project.id, Finding.is_active.is_(True))
            )
        }
        existing_by_ref = {
            row.finding_ref_id: row
            for row in session.scalars(select(FindingVerification).where(FindingVerification.project_id == project.id))
        }

        errors: list[dict[str, Any]] = []
        plans: list[dict[str, Any]] = []
        seen_refs: set[str] = set()
        total_rows = 0
        empty_rows = 0
        unchanged_count = 0
        no_verification_unverified = 0

        for row_number, row in enumerate(rows_iter, start=2):
            if row_number > MAX_ROWS + 1:
                raise ApiError(422, "EXCEL_TOO_MANY_ROWS", f"Sheet '{SHEET_NAME}' vượt quá giới hạn {MAX_ROWS} dòng dữ liệu.")
            if row is None or all(_cell_text(cell) == "" for cell in row):
                empty_rows += 1
                continue
            total_rows += 1
            ref = _cell_text(row[ref_idx] if ref_idx < len(row) else "")
            if not ref:
                errors.append({"row": row_number, "finding_ref_id": "", "message": "Thiếu finding_ref_id (cột ẩn S)."})
                continue
            if ref in seen_refs:
                errors.append({"row": row_number, "finding_ref_id": ref, "message": "finding_ref_id bị lặp trong tệp Excel."})
                continue
            seen_refs.add(ref)
            finding = findings.get(ref)
            if finding is None:
                errors.append({"row": row_number, "finding_ref_id": ref, "message": "Không tìm thấy phát hiện đang hoạt động với finding_ref_id này."})
                continue

            status_raw = row[status_idx] if status_idx < len(row) else None
            note_raw = row[note_idx] if note_idx < len(row) else None
            control_raw = row[control_idx] if control_idx < len(row) else None
            note_text = _cell_text(note_raw)
            status = _parse_status(status_raw)
            control, control_ok = _parse_control(control_raw)
            existing = existing_by_ref.get(ref)

            if status is None and _cell_text(status_raw) == "":
                errors.append({"row": row_number, "finding_ref_id": ref, "message": "Thiếu trạng thái xác minh."})
                continue
            if status is None:
                errors.append(
                    {"row": row_number, "finding_ref_id": ref, "message": f"Trạng thái xác minh không hợp lệ: {_cell_text(status_raw)!r}."}
                )
                continue
            if not control_ok:
                errors.append(
                    {"row": row_number, "finding_ref_id": ref, "message": f"Kiểm soát bù không hợp lệ: {_cell_text(control_raw)!r}."}
                )
                continue

            if existing is None and status == "UNVERIFIED" and note_text == "" and control is None:
                no_verification_unverified += 1
                unchanged_count += 1
                continue
            if (
                existing is not None
                and existing.status == status
                and str(existing.evidence_note or "").strip() == note_text
                and existing.compensating_control_type == control
            ):
                unchanged_count += 1
                continue

            try:
                valid_status, valid_note, valid_control = validate_verification_payload(
                    status=status,
                    evidence_note=note_text,
                    compensating_control_type=control,
                )
            except VerificationValidationError as exc:
                errors.append({"row": row_number, "finding_ref_id": ref, "message": str(exc)})
                continue

            plans.append(
                {
                    "row": row_number,
                    "finding": finding,
                    "existing": existing,
                    "status": valid_status,
                    "note": valid_note,
                    "control": valid_control,
                }
            )

        if errors:
            preview = "; ".join(f"Dòng {err['row']}: {err['message']}" for err in errors[:5])
            suffix = "" if len(errors) <= 5 else f" (+{len(errors) - 5} lỗi khác)"
            raise ApiError(
                422,
                "EXCEL_IMPORT_INVALID",
                f"Excel có {len(errors)} dòng lỗi, chưa cập nhật dữ liệu nào: {preview}{suffix}",
                details={"error_count": len(errors), "errors": errors[:100]},
            )

        nodes = {node.node_key: node for node in session.scalars(select(GraphNode).where(GraphNode.project_id == project.id))}
        lateral_context = _lateral_context(session, project)
        before = _simulate(session, project)

        prepared: list[dict[str, Any]] = []
        for plan in plans:
            finding = plan["finding"]
            node = nodes.get(finding.asset_key)
            lateral = _infer_lateral_for(finding, node, lateral_context)
            try:
                residual, exposure = compute_residual(
                    original_severity=str(finding.severity).upper(),
                    status=plan["status"],
                    compensating_control_type=plan["control"],
                    lateral_movement_warning=lateral,
                )
            except VerificationValidationError as exc:
                raise ApiError(422, "EXCEL_IMPORT_INVALID", f"Dòng {plan['row']}: {exc}") from exc
            prepared.append({**plan, "node": node, "lateral": lateral, "residual": residual, "exposure": exposure})

        created_count = 0
        updated_count = 0
        rows: list[FindingVerification] = []
        for plan in prepared:
            existing = plan["existing"]
            row = _apply_verification(
                session,
                project,
                user,
                plan["finding"],
                plan["node"],
                status=plan["status"],
                evidence_note=plan["note"],
                control=plan["control"],
                lateral_warning=plan["lateral"],
                existing=existing,
            )
            rows.append(row)
            if existing is None:
                created_count += 1
            else:
                updated_count += 1
        session.flush()
        after = _simulate(session, project)
        any_lateral = any(plan["lateral"] for plan in prepared)
        feedback = feedback_after_change(before, after, lateral_movement_warning=any_lateral)
        refs = [plan["finding"].finding_ref_id for plan in prepared]
        write_audit(
            session,
            tenant_id=project.tenant_id,
            project_id=project.id,
            actor=user,
            action="verification.excel_imported",
            target_type="finding_verification",
            target_id=",".join(refs)[:500] if refs else "no-change",
            detail={
                "filename": clean_filename[:200],
                "file_sha256": hashlib.sha256(data).hexdigest(),
                "total_rows": total_rows,
                "updated_count": len(prepared),
                "created_count": created_count,
                "changed_existing_count": updated_count,
                "unchanged_count": unchanged_count,
                "no_verification_unverified": no_verification_unverified,
                "empty_rows": empty_rows,
                "finding_ref_ids": refs,
                "status_counts": {
                    status: sum(1 for plan in prepared if plan["status"] == status)
                    for status in sorted({plan["status"] for plan in prepared})
                },
                "paths_before": feedback.get("paths_before"),
                "paths_after": feedback.get("paths_after"),
                "eliminated_count": feedback.get("eliminated_count"),
            },
        )
        return {
            "total_rows": total_rows,
            "updated_count": len(prepared),
            "created_count": created_count,
            "changed_existing_count": updated_count,
            "unchanged_count": unchanged_count,
            "no_verification_unverified": no_verification_unverified,
            "empty_rows": empty_rows,
            "finding_ref_ids": refs,
            "verifications": [verification_to_dict(row) for row in rows],
            "findings": [
                _finding_view(plan["finding"], row, plan["node"], lateral_context=lateral_context)
                for plan, row in zip(prepared, rows)
            ],
            "feedback": feedback,
        }
    finally:
        workbook.close()
