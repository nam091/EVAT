from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from app.api.deps import get_session, parse_uuid, require_project_reader
from app.models import Project, User
from app.services import project_service, what_if_service

router = APIRouter(prefix="/projects/{project_id}/simulate", tags=["what-if"])


def _project(session: Session, project_id: str) -> Project:
    return project_service.get_project_or_404(session, parse_uuid(project_id, "dự án"))


class WhatIfPayload(BaseModel):
    actions: list[dict[str, Any]] = Field(default_factory=list)


@router.post("/what-if")
def simulate_what_if(
    project_id: str,
    payload: WhatIfPayload,
    user: User = Depends(require_project_reader),
    session: Session = Depends(get_session),
):
    project = _project(session, project_id)
    return what_if_service.simulate_what_if(session, project, user, payload.model_dump())


@router.post("/remediation-plan")
def get_remediation_plan(
    project_id: str,
    user: User = Depends(require_project_reader),
    session: Session = Depends(get_session),
):
    project = _project(session, project_id)
    return what_if_service.remediation_plan(session, project, user, {})
