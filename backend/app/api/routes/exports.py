from __future__ import annotations

import json

from fastapi import APIRouter, Depends, Query, Response
from sqlalchemy.orm import Session

from app.api.deps import get_session, parse_uuid, require_project_reader
from app.models import Project, User
from app.services import export_service, project_service

router = APIRouter(prefix="/projects/{project_id}/export", tags=["exports"])
retest_router = APIRouter(prefix="/projects/{project_id}", tags=["exports"])


def _project(session: Session, project_id: str) -> Project:
    return project_service.get_project_or_404(session, parse_uuid(project_id, "dự án"))


@router.get("/findings.json")
def export_json(project_id: str, user: User = Depends(require_project_reader), session: Session = Depends(get_session)):
    project = _project(session, project_id)
    data = export_service.build_findings_json(session, project)
    return Response(
        content=json.dumps(data, ensure_ascii=False, indent=2),
        media_type="application/json; charset=utf-8",
        headers={"Content-Disposition": f'attachment; filename="evat-{project.code}-findings.json"'},
    )


@router.get("/findings.xlsx")
def export_xlsx(project_id: str, user: User = Depends(require_project_reader), session: Session = Depends(get_session)):
    project = _project(session, project_id)
    content = export_service.build_findings_xlsx(session, project)
    return Response(
        content=content,
        media_type="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
        headers={"Content-Disposition": f'attachment; filename="evat-{project.code}-findings.xlsx"'},
    )


@router.get("/excel")
def export_excel(project_id: str, user: User = Depends(require_project_reader), session: Session = Depends(get_session)):
    project = _project(session, project_id)
    content = export_service.build_findings_xlsx(session, project)
    return Response(
        content=content,
        media_type="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
        headers={"Content-Disposition": f'attachment; filename="evat-{project.code}-report.xlsx"'},
    )


@router.get("/diagram.drawio")
def export_drawio(project_id: str, user: User = Depends(require_project_reader), session: Session = Depends(get_session)):
    project = _project(session, project_id)
    xml = export_service.build_drawio_xml(session, project)
    return Response(
        content=xml,
        media_type="application/xml; charset=utf-8",
        headers={"Content-Disposition": f'attachment; filename="evat-{project.code}-diagram.drawio"'},
    )


@router.get("/retest-diff.xlsx")
def export_retest_diff_xlsx(
    project_id: str,
    baseline_id: str = Query(...),
    current_id: str | None = Query(default=None),
    user: User = Depends(require_project_reader),
    session: Session = Depends(get_session),
):
    project = _project(session, project_id)
    content = export_service.build_retest_diff_xlsx(session, project, baseline_id, current_id=current_id)
    return Response(
        content=content,
        media_type="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
        headers={"Content-Disposition": f'attachment; filename="evat-{project.code}-retest-diff.xlsx"'},
    )


@retest_router.get("/retest-diff.xlsx")
def export_retest_diff_xlsx_alias(
    project_id: str,
    baseline_id: str = Query(...),
    current_id: str | None = Query(default=None),
    user: User = Depends(require_project_reader),
    session: Session = Depends(get_session),
):
    return export_retest_diff_xlsx(project_id, baseline_id=baseline_id, current_id=current_id, user=user, session=session)
