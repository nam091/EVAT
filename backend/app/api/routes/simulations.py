from __future__ import annotations

from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy.orm import Session

from app.api.deps import get_db, get_scoped_project, require_roles
from app.core.rbac import READ_ROLES, WRITE_ROLES
from app.core.security import AuthenticatedUser
from app.models import Project
from app.schemas.posture import PostureCheckResponse
from app.schemas.risk import ScenarioCreate, ScenarioOut, SimulationRunOut, SimulationRunRequest
from app.services import simulation_service
from app.services.risk_service import RiskConflictError, RiskNotFoundError, RiskValidationError

router = APIRouter(prefix="/projects/{project_id}/simulations", tags=["simulations"])

_reader = require_roles(*READ_ROLES)
_writer = require_roles(*WRITE_ROLES)


def _project(project_id: UUID, session: Session) -> Project:
    project = session.get(Project, project_id)
    if project is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Project not found")
    return project


@router.post("/run", response_model=SimulationRunOut)
def run_simulation(
    payload: SimulationRunRequest,
    user: AuthenticatedUser = Depends(_reader),
    project_id: UUID = Depends(get_scoped_project),
    session: Session = Depends(get_db),
) -> dict:
    project = _project(project_id, session)
    try:
        return simulation_service.run_simulation(session, project, user, payload)
    except RiskValidationError as exc:
        raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_ENTITY, detail=str(exc)) from exc


@router.post("/posture-check", response_model=PostureCheckResponse)
def posture_check(
    user: AuthenticatedUser = Depends(_reader),
    project_id: UUID = Depends(get_scoped_project),
    session: Session = Depends(get_db),
) -> dict:
    project = _project(project_id, session)
    return simulation_service.run_posture_check(session, project, user)


@router.get("/scenarios", response_model=list[ScenarioOut])
def list_scenarios(
    user: AuthenticatedUser = Depends(_reader),
    project_id: UUID = Depends(get_scoped_project),
    session: Session = Depends(get_db),
) -> list[dict]:
    return simulation_service.list_scenarios(session, project_id)


@router.post("/scenarios", response_model=ScenarioOut, status_code=status.HTTP_201_CREATED)
def create_scenario(
    payload: ScenarioCreate,
    user: AuthenticatedUser = Depends(_writer),
    project_id: UUID = Depends(get_scoped_project),
    session: Session = Depends(get_db),
) -> dict:
    project = _project(project_id, session)
    try:
        return simulation_service.create_scenario(session, project, user, payload)
    except RiskValidationError as exc:
        raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_ENTITY, detail=str(exc)) from exc
    except RiskConflictError as exc:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=str(exc)) from exc


@router.delete("/scenarios/{scenario_id}", status_code=status.HTTP_204_NO_CONTENT)
def delete_scenario(
    scenario_id: UUID,
    user: AuthenticatedUser = Depends(_writer),
    project_id: UUID = Depends(get_scoped_project),
    session: Session = Depends(get_db),
):
    project = _project(project_id, session)
    try:
        simulation_service.delete_scenario(session, project, user, scenario_id)
    except RiskNotFoundError as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc
