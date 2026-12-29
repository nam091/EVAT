from __future__ import annotations

from fastapi import APIRouter, Depends
from sqlalchemy.orm import Session

from app.api.deps import get_session, parse_uuid, require_project_reader
from app.models import Project, User
from app.services import project_service, tcvn_service, verification_service

router = APIRouter(prefix="/projects/{project_id}", tags=["tcvn"])


def _project(session: Session, project_id: str) -> Project:
    return project_service.get_project_or_404(session, parse_uuid(project_id, "dự án"))


@router.get("/tcvn")
def get_tcvn(project_id: str, user: User = Depends(require_project_reader), session: Session = Depends(get_session)):
    project = _project(session, project_id)
    listing = verification_service.list_findings_with_verification(session, project)
    return tcvn_service.build_tcvn_summary(session, project, listing)
