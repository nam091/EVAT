from __future__ import annotations

import hashlib
import json
import os
import uuid
from pathlib import Path
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.core.errors import ApiError
from app.models import (
    EVIDENCE_EXTENSIONS,
    EvidenceAttachment,
    Finding,
    Project,
    StrideAssessment,
    User,
)
from app.services.audit_service import write_audit
from app.services.ingest_service import ensure_project_writable

ALLOWED_CONTENT_TYPES: dict[str, set[str]] = {
    ".png": {"image/png", "application/octet-stream"},
    ".jpg": {"image/jpeg", "image/jpg", "application/octet-stream"},
    ".jpeg": {"image/jpeg", "image/jpg", "application/octet-stream"},
    ".webp": {"image/webp", "application/octet-stream"},
    ".txt": {"text/plain", "application/octet-stream"},
    ".log": {"text/plain", "application/octet-stream"},
    ".json": {"application/json", "text/plain", "application/octet-stream"},
    ".csv": {"text/csv", "text/plain", "application/octet-stream"},
    ".pdf": {"application/pdf", "application/octet-stream"},
}
EXTENSION_TYPES: dict[str, str] = {
    ".png": "image/png",
    ".jpg": "image/jpeg",
    ".jpeg": "image/jpeg",
    ".webp": "image/webp",
    ".txt": "text/plain",
    ".log": "text/plain",
    ".json": "application/json",
    ".csv": "text/csv",
    ".pdf": "application/pdf",
}


def evidence_root() -> Path:
    root = Path(get_settings().evidence_dir).resolve()
    root.mkdir(parents=True, exist_ok=True)
    return root


def _validate_filename(filename: str) -> tuple[str, str]:
    raw = str(filename or "").strip()
    if not raw or len(raw) > 200:
        raise ApiError(422, "INVALID_FILENAME", "Tên tệp bằng chứng không hợp lệ.")
    if any(token in raw for token in ("/", "\\", "\x00", "..")) or raw in {".", ".."}:
        raise ApiError(422, "INVALID_FILENAME", "Tên tệp không được chứa đường dẫn hoặc ký tự không an toàn.")
    if any(ord(ch) < 32 for ch in raw):
        raise ApiError(422, "INVALID_FILENAME", "Tên tệp chứa ký tự điều khiển không hợp lệ.")
    ext = Path(raw).suffix.lower()
    if ext not in EVIDENCE_EXTENSIONS:
        raise ApiError(
            422,
            "UNSUPPORTED_EVIDENCE_TYPE",
            "Chỉ chấp nhận bằng chứng: " + ", ".join(EVIDENCE_EXTENSIONS) + ".",
        )
    return raw, ext


def _validate_content(data: bytes, ext: str, content_type: str | None) -> str:
    if not data:
        raise ApiError(422, "EMPTY_FILE", "Tệp bằng chứng rỗng.")
    settings = get_settings()
    limit = min(int(settings.max_evidence_bytes), 10 * 1024 * 1024)
    if len(data) > limit:
        raise ApiError(413, "EVIDENCE_TOO_LARGE", f"Tệp bằng chứng vượt quá giới hạn {limit // (1024 * 1024)} MB.")
    provided = str(content_type or "").split(";", 1)[0].strip().lower()
    allowed = ALLOWED_CONTENT_TYPES[ext]
    if provided and provided not in allowed:
        raise ApiError(422, "MIME_MISMATCH", f"MIME type '{provided}' không khớp phần mở rộng {ext}.")
    if ext == ".png":
        if not data.startswith(b"\x89PNG\r\n\x1a\n"):
            raise ApiError(422, "INVALID_MAGIC_BYTES", "Nội dung tệp không phải ảnh PNG hợp lệ.")
    elif ext in {".jpg", ".jpeg"}:
        if not data.startswith(b"\xff\xd8\xff"):
            raise ApiError(422, "INVALID_MAGIC_BYTES", "Nội dung tệp không phải ảnh JPEG hợp lệ.")
    elif ext == ".webp":
        if len(data) < 12 or data[:4] != b"RIFF" or data[8:12] != b"WEBP":
            raise ApiError(422, "INVALID_MAGIC_BYTES", "Nội dung tệp không phải ảnh WEBP hợp lệ.")
    elif ext == ".pdf":
        if not data.startswith(b"%PDF-"):
            raise ApiError(422, "INVALID_MAGIC_BYTES", "Nội dung tệp không phải PDF hợp lệ.")
    else:
        if b"\x00" in data:
            raise ApiError(422, "INVALID_MAGIC_BYTES", "Tệp văn bản/log không được chứa dữ liệu nhị phân.")
        try:
            text = data.decode("utf-8-sig")
        except UnicodeDecodeError as exc:
            raise ApiError(422, "INVALID_MAGIC_BYTES", "Tệp văn bản/log phải mã hóa UTF-8 hợp lệ.") from exc
        if ext == ".json":
            try:
                json.loads(text)
            except json.JSONDecodeError as exc:
                raise ApiError(422, "INVALID_MAGIC_BYTES", "Tệp JSON bằng chứng không hợp lệ.") from exc
    return EXTENSION_TYPES[ext]


def serialize_evidence(row: EvidenceAttachment) -> dict[str, Any]:
    return {
        "id": str(row.id),
        "project_id": str(row.project_id),
        "finding_ref_id": row.finding_ref_id,
        "stride_assessment_id": str(row.stride_assessment_id) if row.stride_assessment_id else None,
        "filename": row.filename,
        "content_type": row.content_type,
        "size_bytes": row.size_bytes,
        "sha256": row.sha256,
        "uploaded_by": str(row.uploaded_by) if row.uploaded_by else None,
        "created_at": row.created_at.isoformat() if row.created_at else None,
        "content_url": f"/api/v1/projects/{row.project_id}/evidences/{row.id}/content",
    }


def upload_evidence(
    session: Session,
    project: Project,
    user: User,
    *,
    filename: str,
    content_type: str | None,
    data: bytes,
    finding_ref_id: str | None = None,
    stride_assessment_id: Any | None = None,
) -> dict[str, Any]:
    ensure_project_writable(project, user)
    clean_name, ext = _validate_filename(filename)
    canonical_type = _validate_content(data, ext, content_type)
    finding_ref = str(finding_ref_id or "").strip() or None
    stride_id = None
    if stride_assessment_id is not None and str(stride_assessment_id).strip():
        try:
            stride_id = uuid.UUID(str(stride_assessment_id).strip())
        except (ValueError, TypeError) as exc:
            raise ApiError(422, "INVALID_STRIDE_ASSESSMENT", "Mã đánh giá STRIDE không hợp lệ.") from exc
    if not finding_ref and not stride_id:
        raise ApiError(422, "EVIDENCE_TARGET_REQUIRED", "Bằng chứng phải gắn với finding_ref_id hoặc stride_assessment_id.")
    if finding_ref:
        finding = session.scalar(
            select(Finding).where(Finding.project_id == project.id, Finding.finding_ref_id == finding_ref)
        )
        if finding is None:
            raise ApiError(404, "FINDING_NOT_FOUND", "Không tìm thấy phát hiện để gắn bằng chứng.")
    if stride_id:
        assessment = session.get(StrideAssessment, stride_id)
        if assessment is None or assessment.project_id != project.id:
            raise ApiError(404, "STRIDE_TARGET_NOT_FOUND", "Không tìm thấy đánh giá STRIDE để gắn bằng chứng.")

    root = evidence_root()
    stored_name = f"{uuid.uuid4().hex}{ext}"
    target = (root / stored_name).resolve()
    if root not in target.parents:
        raise ApiError(400, "INVALID_PATH", "Đường dẫn lưu bằng chứng không hợp lệ.")
    temp = target.with_name(f".tmp-{uuid.uuid4().hex}")
    try:
        with open(temp, "wb") as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temp, target)
    except OSError as exc:
        try:
            temp.unlink(missing_ok=True)
        except OSError:
            pass
        raise ApiError(500, "EVIDENCE_STORAGE_ERROR", "Không lưu được tệp bằng chứng trên máy chủ.") from exc

    row = EvidenceAttachment(
        tenant_id=project.tenant_id,
        project_id=project.id,
        finding_ref_id=finding_ref,
        stride_assessment_id=stride_id,
        filename=clean_name,
        stored_name=stored_name,
        content_type=canonical_type,
        size_bytes=len(data),
        sha256=hashlib.sha256(data).hexdigest(),
        uploaded_by=user.id,
    )
    session.add(row)
    try:
        session.flush()
    except Exception:
        target.unlink(missing_ok=True)
        raise
    write_audit(
        session,
        tenant_id=project.tenant_id,
        project_id=project.id,
        actor=user,
        action="evidence.uploaded",
        target_type="evidence_attachment",
        target_id=str(row.id),
        detail={
            "filename": clean_name,
            "content_type": canonical_type,
            "size_bytes": len(data),
            "sha256": row.sha256,
            "finding_ref_id": finding_ref,
            "stride_assessment_id": str(stride_id) if stride_id else None,
        },
    )
    return serialize_evidence(row)


def list_evidences(
    session: Session,
    project: Project,
    *,
    finding_ref_id: str | None = None,
    stride_assessment_id: Any | None = None,
) -> list[dict[str, Any]]:
    query = select(EvidenceAttachment).where(EvidenceAttachment.project_id == project.id)
    if finding_ref_id:
        query = query.where(EvidenceAttachment.finding_ref_id == finding_ref_id)
    if stride_assessment_id:
        try:
            sid = uuid.UUID(str(stride_assessment_id))
        except (ValueError, TypeError):
            return []
        query = query.where(EvidenceAttachment.stride_assessment_id == sid)
    rows = session.scalars(query.order_by(EvidenceAttachment.created_at.desc())).all()
    return [serialize_evidence(row) for row in rows]


def get_evidence_for_content(session: Session, project: Project, evidence_id: Any) -> tuple[EvidenceAttachment, Path]:
    row = session.get(EvidenceAttachment, evidence_id)
    if row is None or row.project_id != project.id:
        raise ApiError(404, "EVIDENCE_NOT_FOUND", "Không tìm thấy tệp bằng chứng.")
    root = evidence_root()
    path = (root / row.stored_name).resolve()
    if root not in path.parents or not path.is_file():
        raise ApiError(404, "EVIDENCE_FILE_MISSING", "Tệp bằng chứng không còn tồn tại trên máy chủ.")
    return row, path


def delete_evidence(session: Session, project: Project, user: User, evidence_id: Any) -> dict[str, Any]:
    ensure_project_writable(project, user)
    row = session.get(EvidenceAttachment, evidence_id)
    if row is None or row.project_id != project.id:
        raise ApiError(404, "EVIDENCE_NOT_FOUND", "Không tìm thấy tệp bằng chứng.")
    detail = {
        "filename": row.filename,
        "finding_ref_id": row.finding_ref_id,
        "stride_assessment_id": str(row.stride_assessment_id) if row.stride_assessment_id else None,
    }
    root = evidence_root()
    path = (root / row.stored_name).resolve()
    session.delete(row)
    session.flush()
    if root in path.parents:
        try:
            path.unlink(missing_ok=True)
        except OSError:
            pass
    write_audit(
        session,
        tenant_id=project.tenant_id,
        project_id=project.id,
        actor=user,
        action="evidence.deleted",
        target_type="evidence_attachment",
        target_id=str(evidence_id),
        detail=detail,
    )
    return {"deleted": True}


def cleanup_project_evidence_files(session: Session, project_id: Any) -> int:
    rows = session.scalars(select(EvidenceAttachment).where(EvidenceAttachment.project_id == project_id)).all()
    root = evidence_root()
    removed = 0
    for row in rows:
        path = (root / row.stored_name).resolve()
        if root in path.parents:
            try:
                if path.exists():
                    path.unlink()
                    removed += 1
            except OSError:
                pass
    return removed
