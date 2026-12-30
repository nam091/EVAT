from __future__ import annotations

from fastapi import APIRouter, Depends, Query
from pydantic import BaseModel
from sqlalchemy.orm import Session

from app.api.deps import get_session, parse_uuid, require_project_reader, require_project_writer
from app.models import Project, User
from app.services import kpi_service, project_service, snapshot_service

router = APIRouter(prefix="/projects/{project_id}", tags=["overview"])


def _project(session: Session, project_id: str) -> Project:
    return project_service.get_project_or_404(session, parse_uuid(project_id, "dự án"))


class SnapshotCreate(BaseModel):
    label: str
    kind: str = "BASELINE"


@router.get("/kpi")
def get_kpi(project_id: str, user: User = Depends(require_project_reader), session: Session = Depends(get_session)):
    project = _project(session, project_id)
    return kpi_service.build_kpi(session, project)


@router.get("/snapshots")
def list_snapshots(project_id: str, user: User = Depends(require_project_reader), session: Session = Depends(get_session)):
    project = _project(session, project_id)
    return {"snapshots": snapshot_service.list_snapshots(session, project)}


@router.post("/snapshots", status_code=201)
def create_snapshot(
    project_id: str,
    payload: SnapshotCreate,
    user: User = Depends(require_project_writer),
    session: Session = Depends(get_session),
):
    project = _project(session, project_id)
    return snapshot_service.capture_snapshot(session, project, user, label=payload.label, kind=payload.kind)


@router.get("/retest-diff")
def get_retest_diff(
    project_id: str,
    baseline_id: str = Query(...),
    current_id: str | None = Query(default=None),
    user: User = Depends(require_project_reader),
    session: Session = Depends(get_session),
):
    project = _project(session, project_id)
    return snapshot_service.retest_diff(session, project, baseline_id, current_id=current_id)
