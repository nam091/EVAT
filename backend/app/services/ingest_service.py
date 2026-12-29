from __future__ import annotations

from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.errors import ApiError
from app.core.rbac import Role, can_write_project_data, coerce_role
from app.engines.sanitizer import read_upload_bytes
from app.ingestors.ad import ingest_ad
from app.ingestors.architecture import ingest_architecture
from app.ingestors.k8s import ingest_k8s
from app.ingestors.nessus import parse_nessus
from app.ingestors.network import ingest_network
from app.models import IngestBatch, Project, User
from app.services.audit_service import write_audit
from app.services.graph_store import IngestWriter

SUPPORTED_KINDS = ("NESSUS", "K8S", "NETWORK", "AD", "ARCHITECTURE")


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
    writer = IngestWriter(session, project, user, source_kind=kind, filename=safe_name, source_mode="")
    extra: dict[str, Any] = {}
    if kind == "NESSUS":
        writer.batch.source_mode = "NESSUS"
        parsed = parse_nessus(payload)
        host_keys: dict[str, str] = {}
        for host in parsed.hosts:
            resolved_key = writer.upsert_node(host)
            host_keys[host["node_key"]] = resolved_key
            writer.touched_assets.add(resolved_key)
        for finding in parsed.findings:
            asset_key = host_keys.get(finding["asset_default_key"])
            if not asset_key:
                continue
            candidate = {k: v for k, v in finding.items() if k != "asset_default_key"}
            writer.upsert_finding(candidate, asset_key)
        writer.stats["info_skipped"] += parsed.info_skipped
        writer.deactivate_missing_findings("VA", scope_assets=set(writer.touched_assets))
        extra = {"hosts": len(parsed.hosts), "info_skipped": parsed.info_skipped}
    elif kind == "K8S":
        extra = ingest_k8s(writer, payload, safe_name, source_mode)
    elif kind == "NETWORK":
        extra = ingest_network(writer, payload, safe_name)
    elif kind == "AD":
        extra = ingest_ad(writer, payload, safe_name)
    elif kind == "ARCHITECTURE":
        extra = ingest_architecture(writer, payload, safe_name)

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
