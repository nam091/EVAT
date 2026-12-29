from __future__ import annotations

import json

from fastapi import APIRouter, Depends, Query, Response
from pydantic import BaseModel
from sqlalchemy.orm import Session

from app.api.deps import get_session, parse_uuid, require_project_reader, require_project_writer
from app.models import Project, User
from app.services import export_service, kpi_service, project_service, snapshot_service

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
    user: User = Depends(require_project_reader),
    session: Session = Depends(get_session),
):
    project = _project(session, project_id)
    return snapshot_service.retest_diff(session, project, baseline_id)


@router.get("/export/findings.json")
def export_json(project_id: str, user: User = Depends(require_project_reader), session: Session = Depends(get_session)):
    project = _project(session, project_id)
    data = export_service.build_findings_json(session, project)
    return Response(
        content=json.dumps(data, ensure_ascii=False, indent=2),
        media_type="application/json; charset=utf-8",
        headers={"Content-Disposition": f'attachment; filename="evat-{project.code}-findings.json"'},
    )


@router.get("/export/findings.xlsx")
def export_xlsx(project_id: str, user: User = Depends(require_project_reader), session: Session = Depends(get_session)):
    project = _project(session, project_id)
    content = export_service.build_findings_xlsx(session, project)
    return Response(
        content=content,
        media_type="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
        headers={"Content-Disposition": f'attachment; filename="evat-{project.code}-findings.xlsx"'},
    )


@router.get("/export/diagram.drawio")
def export_drawio(project_id: str, user: User = Depends(require_project_reader), session: Session = Depends(get_session)):
    project = _project(session, project_id)
    xml = export_service.build_drawio_xml(session, project)
    return Response(
        content=xml,
        media_type="application/xml; charset=utf-8",
        headers={"Content-Disposition": f'attachment; filename="evat-{project.code}-diagram.drawio"'},
    )
