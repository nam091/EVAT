from __future__ import annotations

import re
from datetime import datetime, timezone
from typing import Any

from sqlalchemy import delete, func, select
from sqlalchemy.orm import Session

from app.core.errors import ApiError
from app.core.rbac import can_write_project_data, coerce_role
from app.models import (
    AssessmentSnapshot,
    AuditLog,
    EvidenceAttachment,
    Finding,
    FindingVerification,
    GraphEdge,
    GraphNode,
    IngestBatch,
    Project,
    StrideAssessment,
    User,
)
from app.services.audit_service import write_audit
from app.services.evidence_service import cleanup_project_evidence_files

STATUS_TRANSITIONS = {
    "DRAFT": {"ACTIVE", "TEST", "FINALIZED"},
    "TEST": {"ACTIVE", "DRAFT", "FINALIZED"},
    "ACTIVE": {"TEST", "FINALIZED"},
    "FINALIZED": set(),
}


def _serialize(project: Project, counts: dict[str, Any] | None = None) -> dict[str, Any]:
    data = {
        "id": str(project.id),
        "name": project.name,
        "code": project.code,
        "description": project.description,
        "status": project.status,
        "crown_jewel_roles": project.crown_jewel_roles or ["Database"],
        "created_by": str(project.created_by) if project.created_by else None,
        "created_at": project.created_at.isoformat() if project.created_at else None,
        "updated_at": project.updated_at.isoformat() if project.updated_at else None,
        "finalized_at": project.finalized_at.isoformat() if project.finalized_at else None,
    }
    if counts:
        data.update(counts)
    return data


def _counts_for(session: Session, project: Project) -> dict[str, Any]:
    nodes = session.scalar(select(func.count()).select_from(GraphNode).where(GraphNode.project_id == project.id)) or 0
    edges = session.scalar(select(func.count()).select_from(GraphEdge).where(GraphEdge.project_id == project.id)) or 0
    findings = session.scalar(
        select(func.count()).select_from(Finding).where(Finding.project_id == project.id, Finding.is_active.is_(True))
    ) or 0
    critical = session.scalar(
        select(func.count()).select_from(Finding).where(
            Finding.project_id == project.id, Finding.is_active.is_(True), Finding.severity.in_(("CRITICAL", "HIGH"))
        )
    ) or 0
    batches = session.scalar(select(func.count()).select_from(IngestBatch).where(IngestBatch.project_id == project.id)) or 0
    return {"node_count": int(nodes), "edge_count": int(edges), "finding_count": int(findings), "high_critical_count": int(critical), "batch_count": int(batches)}


def list_projects(session: Session, user: User) -> list[dict[str, Any]]:
    projects = session.scalars(select(Project).order_by(Project.created_at.desc())).all()
    return [_serialize(p, _counts_for(session, p)) for p in projects]


def get_project_or_404(session: Session, project_id: Any) -> Project:
    project = session.get(Project, project_id)
    if project is None:
        raise ApiError(404, "PROJECT_NOT_FOUND", "Không tìm thấy dự án.")
    return project


def create_project(session: Session, user: User, payload: dict[str, Any]) -> dict[str, Any]:
    name = str(payload.get("name") or "").strip()
    if len(name) < 2:
        raise ApiError(422, "INVALID_PROJECT", "Tên dự án cần tối thiểu 2 ký tự.")
    code = str(payload.get("code") or "").strip().upper()
    if not code:
        base = re.sub(r"[^A-Za-z0-9]+", "-", name).strip("-").upper()[:24] or "EVAT"
        code = f"{base}-{datetime.now(timezone.utc).strftime('%m%d%H%M')}"
    existing = session.scalar(select(Project).where(Project.code == code))
    if existing is not None:
        raise ApiError(409, "PROJECT_CODE_EXISTS", f"Mã dự án {code} đã tồn tại.")
    roles = payload.get("crown_jewel_roles")
    if roles is None:
        roles = ["Database"]
    if not isinstance(roles, list) or not all(isinstance(r, str) and r.strip() for r in roles):
        raise ApiError(422, "INVALID_CROWN_JEWEL_ROLES", "crown_jewel_roles phải là danh sách chuỗi.")
    status = str(payload.get("status") or "DRAFT").upper()
    if status not in {"DRAFT", "TEST"}:
        status = "DRAFT"
    project = Project(
        tenant_id=user.tenant_id,
        name=name,
        code=code,
        description=str(payload.get("description") or ""),
        status=status,
        crown_jewel_roles=[r.strip() for r in roles],
        created_by=user.id,
    )
    session.add(project)
    session.flush()
    write_audit(session, tenant_id=user.tenant_id, project_id=project.id, actor=user, action="project.created", target_type="project", target_id=str(project.id), detail={"name": name, "code": code})
    return _serialize(project, _counts_for(session, project))


def update_project(session: Session, project: Project, user: User, payload: dict[str, Any]) -> dict[str, Any]:
    if project.status == "FINALIZED":
        raise ApiError(409, "PROJECT_FINALIZED", "Dự án đã FINALIZED; không thể chỉnh sửa.")
    if "name" in payload and payload["name"] is not None:
        name = str(payload["name"]).strip()
        if len(name) < 2:
            raise ApiError(422, "INVALID_PROJECT", "Tên dự án cần tối thiểu 2 ký tự.")
        project.name = name
    if "description" in payload and payload["description"] is not None:
        project.description = str(payload["description"])
    if "crown_jewel_roles" in payload and payload["crown_jewel_roles"] is not None:
        roles = payload["crown_jewel_roles"]
        if not isinstance(roles, list) or not all(isinstance(r, str) and r.strip() for r in roles):
            raise ApiError(422, "INVALID_CROWN_JEWEL_ROLES", "crown_jewel_roles phải là danh sách chuỗi.")
        project.crown_jewel_roles = [r.strip() for r in roles]
    session.flush()
    write_audit(session, tenant_id=user.tenant_id, project_id=project.id, actor=user, action="project.updated", target_type="project", target_id=str(project.id), detail={"fields": sorted(payload.keys())})
    return _serialize(project, _counts_for(session, project))


def change_status(session: Session, project: Project, user: User, new_status: str) -> dict[str, Any]:
    target = new_status.strip().upper()
    if target not in {"DRAFT", "ACTIVE", "TEST", "FINALIZED"}:
        raise ApiError(422, "INVALID_STATUS", "Trạng thái dự án không hợp lệ.")
    if target not in STATUS_TRANSITIONS.get(project.status, set()):
        raise ApiError(409, "INVALID_TRANSITION", f"Không thể chuyển dự án từ {project.status} sang {target}.")
    project.status = target
    if target == "FINALIZED":
        project.finalized_at = datetime.now(timezone.utc)
    session.flush()
    action = "project.finalized" if target == "FINALIZED" else "project.status_changed"
    write_audit(session, tenant_id=user.tenant_id, project_id=project.id, actor=user, action=action, target_type="project", target_id=str(project.id), detail={"status": target})
    return _serialize(project, _counts_for(session, project))


def delete_project(session: Session, project: Project, user: User) -> dict[str, Any]:
    if project.status == "FINALIZED":
        raise ApiError(409, "PROJECT_FINALIZED", "Dự án FINALIZED được bảo vệ append-only, không thể xóa.")
    project_id = project.id
    tenant_id = project.tenant_id
    code = project.code
    cleanup_project_evidence_files(session, project_id)
    # audit logs have no FK cascade; remove explicitly so a DRAFT/TEST project leaves zero rows.
    session.execute(delete(AuditLog).where(AuditLog.project_id == project_id))
    session.execute(delete(Project).where(Project.id == project_id))
    session.flush()
    write_audit(session, tenant_id=tenant_id, project_id=None, actor=user, action="project.deleted", target_type="project", target_id=str(project_id), detail={"code": code})
    return {"deleted": True, "project_id": str(project_id)}


def remaining_rows(session: Session, project_id: Any) -> dict[str, int]:
    tables = {
        "projects": Project,
        "ingest_batches": IngestBatch,
        "graph_nodes": GraphNode,
        "graph_edges": GraphEdge,
        "findings": Finding,
        "finding_verifications": FindingVerification,
        "stride_assessments": StrideAssessment,
        "assessment_snapshots": AssessmentSnapshot,
        "audit_logs": AuditLog,
        "evidence_attachments": EvidenceAttachment,
    }
    result: dict[str, int] = {}
    for name, model in tables.items():
        column = model.id if name == "projects" else model.project_id
        result[name] = int(session.scalar(select(func.count()).select_from(model).where(column == project_id)) or 0)
    return result
