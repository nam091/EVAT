from __future__ import annotations

from fastapi import APIRouter, Depends, File, Form, UploadFile
from pydantic import BaseModel
from sqlalchemy.orm import Session

from app.api.deps import get_session, parse_uuid, require_audit_reader, require_project_reader, require_project_writer
from app.core.errors import ApiError, fail
from app.models import Project, User
from app.services import ingest_service, project_service
from app.services.admin_service import list_audit_logs

router = APIRouter(prefix="/projects", tags=["projects"])


class ProjectCreate(BaseModel):
    name: str
    code: str | None = None
    description: str | None = ""
    status: str | None = "DRAFT"
    crown_jewel_roles: list[str] | None = None


class ProjectUpdate(BaseModel):
    name: str | None = None
    description: str | None = None
    crown_jewel_roles: list[str] | None = None


class StatusPayload(BaseModel):
    status: str


def _project(session: Session, user: User, project_id: str) -> Project:
    return project_service.get_project_or_404(session, parse_uuid(project_id, "dự án"))


@router.get("")
def list_projects(user: User = Depends(require_project_reader), session: Session = Depends(get_session)):
    return {"projects": project_service.list_projects(session, user)}


@router.post("", status_code=201)
def create_project(payload: ProjectCreate, user: User = Depends(require_project_writer), session: Session = Depends(get_session)):
    return project_service.create_project(session, user, payload.model_dump())


@router.get("/{project_id}")
def get_project(project_id: str, user: User = Depends(require_project_reader), session: Session = Depends(get_session)):
    project = _project(session, user, project_id)
    counts = project_service._counts_for(session, project)
    return project_service._serialize(project, counts)


@router.patch("/{project_id}")
def update_project(project_id: str, payload: ProjectUpdate, user: User = Depends(require_project_writer), session: Session = Depends(get_session)):
    project = _project(session, user, project_id)
    return project_service.update_project(session, project, user, payload.model_dump(exclude_unset=True))


@router.post("/{project_id}/status")
def change_status(project_id: str, payload: StatusPayload, user: User = Depends(require_project_writer), session: Session = Depends(get_session)):
    project = _project(session, user, project_id)
    return project_service.change_status(session, project, user, payload.status)


@router.delete("/{project_id}")
def delete_project(project_id: str, user: User = Depends(require_project_writer), session: Session = Depends(get_session)):
    project = _project(session, user, project_id)
    pid = project.id
    result = project_service.delete_project(session, project, user)
    result["remaining_rows"] = project_service.remaining_rows(session, pid)
    return result


@router.get("/{project_id}/audit-logs")
def project_audit(project_id: str, user: User = Depends(require_audit_reader), session: Session = Depends(get_session)):
    project = _project(session, user, project_id)
    return {"logs": list_audit_logs(session, project_id=project.id, limit=200)}


@router.get("/{project_id}/ingest/batches")
def ingest_batches(project_id: str, user: User = Depends(require_project_reader), session: Session = Depends(get_session)):
    project = _project(session, user, project_id)
    return {"batches": ingest_service.list_batches(session, project)}


async def _handle_ingest(project_id: str, kind: str, file: UploadFile, source_mode: str, user: User, session: Session):
    project = _project(session, user, project_id)
    data = await file.read()
    try:
        return ingest_service.ingest_file(session, project, user, source_kind=kind, filename=file.filename or "upload", data=data, source_mode=source_mode)
    except ApiError:
        raise


@router.post("/{project_id}/ingest/nessus")
async def ingest_nessus(
    project_id: str,
    file: UploadFile = File(...),
    user: User = Depends(require_project_writer),
    session: Session = Depends(get_session),
):
    return await _handle_ingest(project_id, "NESSUS", file, "NESSUS", user, session)


@router.post("/{project_id}/ingest/k8s")
async def ingest_k8s_route(
    project_id: str,
    file: UploadFile = File(...),
    source_mode: str = Form("auto"),
    user: User = Depends(require_project_writer),
    session: Session = Depends(get_session),
):
    return await _handle_ingest(project_id, "K8S", file, source_mode, user, session)


@router.post("/{project_id}/ingest/network")
async def ingest_network_route(
    project_id: str,
    file: UploadFile = File(...),
    user: User = Depends(require_project_writer),
    session: Session = Depends(get_session),
):
    return await _handle_ingest(project_id, "NETWORK", file, "CONFIG", user, session)


@router.post("/{project_id}/ingest/ad")
async def ingest_ad_route(
    project_id: str,
    file: UploadFile = File(...),
    user: User = Depends(require_project_writer),
    session: Session = Depends(get_session),
):
    return await _handle_ingest(project_id, "AD", file, "BLOODHOUND", user, session)


@router.post("/{project_id}/ingest/architecture")
async def ingest_architecture_route(
    project_id: str,
    file: UploadFile = File(...),
    user: User = Depends(require_project_writer),
    session: Session = Depends(get_session),
):
    return await _handle_ingest(project_id, "ARCHITECTURE", file, "ARCHITECTURE", user, session)


@router.post("/{project_id}/ingest/host-audit")
async def ingest_host_audit_route(
    project_id: str,
    file: UploadFile = File(...),
    user: User = Depends(require_project_writer),
    session: Session = Depends(get_session),
):
    return await _handle_ingest(project_id, "HOST_AUDIT", file, "HOST_AUDIT", user, session)
