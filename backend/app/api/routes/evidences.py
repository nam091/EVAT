from __future__ import annotations

from urllib.parse import quote

from fastapi import APIRouter, Depends, File, Form, Query, UploadFile
from fastapi.responses import FileResponse
from sqlalchemy.orm import Session

from app.api.deps import get_session, parse_uuid, require_project_reader, require_project_writer
from app.core.config import get_settings
from app.models import Project, User
from app.services import evidence_service, project_service

router = APIRouter(prefix="/projects/{project_id}/evidences", tags=["evidences"])


def _project(session: Session, project_id: str) -> Project:
    return project_service.get_project_or_404(session, parse_uuid(project_id, "dự án"))


@router.post("", status_code=201)
async def upload_evidence_route(
    project_id: str,
    file: UploadFile = File(...),
    finding_ref_id: str | None = Form(default=None),
    stride_assessment_id: str | None = Form(default=None),
    user: User = Depends(require_project_writer),
    session: Session = Depends(get_session),
):
    project = _project(session, project_id)
    limit = min(int(get_settings().max_evidence_bytes), 10 * 1024 * 1024)
    data = await file.read(limit + 1)
    return evidence_service.upload_evidence(
        session,
        project,
        user,
        filename=file.filename or "evidence.bin",
        content_type=file.content_type,
        data=data,
        finding_ref_id=finding_ref_id,
        stride_assessment_id=stride_assessment_id,
    )


@router.get("")
def list_evidences_route(
    project_id: str,
    finding_ref_id: str | None = Query(default=None),
    stride_assessment_id: str | None = Query(default=None),
    user: User = Depends(require_project_reader),
    session: Session = Depends(get_session),
):
    project = _project(session, project_id)
    rows = evidence_service.list_evidences(
        session, project, finding_ref_id=finding_ref_id, stride_assessment_id=stride_assessment_id
    )
    return {"evidences": rows, "total": len(rows)}


@router.get("/{evidence_id}/content")
def get_evidence_content_route(
    project_id: str,
    evidence_id: str,
    user: User = Depends(require_project_reader),
    session: Session = Depends(get_session),
):
    project = _project(session, project_id)
    row, path = evidence_service.get_evidence_for_content(session, project, parse_uuid(evidence_id, "bằng chứng"))
    safe_name = quote(row.filename)
    headers = {
        "Content-Disposition": f"inline; filename*=UTF-8''{safe_name}",
        "X-Evidence-SHA256": row.sha256,
    }
    return FileResponse(path, media_type=row.content_type, headers=headers)


@router.delete("/{evidence_id}")
def delete_evidence_route(
    project_id: str,
    evidence_id: str,
    user: User = Depends(require_project_writer),
    session: Session = Depends(get_session),
):
    project = _project(session, project_id)
    return evidence_service.delete_evidence(session, project, user, parse_uuid(evidence_id, "bằng chứng"))
