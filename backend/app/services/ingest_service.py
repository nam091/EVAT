from __future__ import annotations

from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.errors import ApiError
from app.core.rbac import Role, can_write_project_data, coerce_role
from app.engines.sanitizer import read_upload_bytes
from app.ingestors.registry import get_ingestor
from app.models import IngestBatch, KnowledgeOverride, Project, User
from app.services.audit_service import write_audit
from app.services.graph_store import IngestWriter

SUPPORTED_KINDS = ("NESSUS", "K8S", "NETWORK", "AD", "ARCHITECTURE", "HOST_AUDIT")


def ensure_project_writable(project: Project, user: User) -> None:
    role = coerce_role(user.role)
    if not can_write_project_data(role):
        raise ApiError(403, "READ_ONLY_ROLE", "Vai trò DEV_INFRA chỉ được đọc dữ liệu dự án.")
    if project.status == "FINALIZED":
        raise ApiError(409, "PROJECT_FINALIZED", "Dự án đã FINALIZED (append-only); không thể thay đổi dữ liệu.")


def ingest_file(
    session: Session,
    project: Project,
    user: User,
    *,
    source_kind: str,
    filename: str,
    data: bytes,
    source_mode: str = "auto",
) -> dict[str, Any]:
    ensure_project_writable(project, user)
    kind = source_kind.strip().upper()
    if kind not in SUPPORTED_KINDS:
        raise ApiError(422, "UNSUPPORTED_SOURCE", f"Nguồn dữ liệu không hỗ trợ: {source_kind}")
    payload = read_upload_bytes(data, filename)
    safe_name = (filename or "upload.bin").replace("\\", "/").rsplit("/", 1)[-1][:200]
    spec = get_ingestor(kind)
    if spec is None:
        raise ApiError(422, "UNSUPPORTED_SOURCE", f"Nguồn dữ liệu không hỗ trợ: {source_kind}")
    writer = IngestWriter(session, project, user, source_kind=kind, filename=safe_name, source_mode="")
    cve_override_row = session.scalar(
        select(KnowledgeOverride)
        .where(KnowledgeOverride.tenant_id == project.tenant_id, KnowledgeOverride.kind == "cve_cwe")
        .order_by(KnowledgeOverride.updated_at.desc())
    )
    writer.cve_cwe_override = cve_override_row.payload if cve_override_row is not None else None
    writer.requested_source_mode = source_mode
    extra = spec.ingest(payload, safe_name, writer)

    summary = writer.finalize(extra)
    write_audit(
        session,
        tenant_id=project.tenant_id,
        project_id=project.id,
        actor=user,
        action="ingest.completed",
        target_type="ingest_batch",
        target_id=summary["batch_id"],
        detail={
            "source_kind": kind,
            "filename": safe_name,
            "source_mode": summary["source_mode"],
            "stats": summary["stats"],
            "warnings": summary["warnings"],
        },
    )
    return summary


def list_batches(session: Session, project: Project) -> list[dict[str, Any]]:
    rows = session.scalars(
        select(IngestBatch).where(IngestBatch.project_id == project.id).order_by(IngestBatch.created_at.desc()).limit(100)
    ).all()
    return [
        {
            "id": str(row.id),
            "source_kind": row.source_kind,
            "filename": row.filename,
            "source_mode": row.source_mode,
            "stats": row.stats or {},
            "warnings": row.warnings or [],
            "created_at": row.created_at.isoformat() if row.created_at else None,
        }
        for row in rows
    ]
