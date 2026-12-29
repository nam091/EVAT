from __future__ import annotations

from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy.orm import Session

from app.ai_gateway import GuardrailViolationError
from app.api.deps import get_db, get_scoped_project, require_roles
from app.core.container import get_container
from app.core.rbac import READ_ROLES, WRITE_ROLES
from app.core.security import AuthenticatedUser
from app.models import Project
from app.ports.ai import AiPolicyDisabledError, AiProviderError
from app.schemas.risk import AiEnrichOut, RiskAutoGenerateOut, RiskCreate, RiskOut, RiskUpdate
from app.services import risk_service
from app.services.ai_service import AiInvalidResponseError, AiProviderUnavailableError
from app.services.risk_service import RiskConflictError, RiskNotFoundError, RiskValidationError

router = APIRouter(prefix="/projects/{project_id}/risks", tags=["risks"])

_reader = require_roles(*READ_ROLES)
_writer = require_roles(*WRITE_ROLES)


def _project(project_id: UUID, session: Session) -> Project:
    project = session.get(Project, project_id)
    if project is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Project not found")
    return project


@router.get("", response_model=list[RiskOut])
def list_risks(
    user: AuthenticatedUser = Depends(_reader),
    project_id: UUID = Depends(get_scoped_project),
    session: Session = Depends(get_db),
) -> list[dict]:
    return risk_service.list_risks(session, project_id)


@router.post("/auto-generate", response_model=RiskAutoGenerateOut)
def auto_generate_risks(
    user: AuthenticatedUser = Depends(_writer),
    project_id: UUID = Depends(get_scoped_project),
    session: Session = Depends(get_db),
) -> dict:
    project = _project(project_id, session)
    return risk_service.auto_generate(session, project, user)


@router.post("", response_model=RiskOut, status_code=status.HTTP_201_CREATED)
def create_risk(
    payload: RiskCreate,
    user: AuthenticatedUser = Depends(_writer),
    project_id: UUID = Depends(get_scoped_project),
    session: Session = Depends(get_db),
) -> dict:
    project = _project(project_id, session)
    try:
        return risk_service.create_risk(session, project, user, payload)
    except RiskValidationError as exc:
        raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_ENTITY, detail=str(exc)) from exc
    except RiskConflictError as exc:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=str(exc)) from exc


@router.patch("/{risk_id}", response_model=RiskOut)
def update_risk(
    risk_id: UUID,
    payload: RiskUpdate,
    user: AuthenticatedUser = Depends(_writer),
    project_id: UUID = Depends(get_scoped_project),
    session: Session = Depends(get_db),
) -> dict:
    project = _project(project_id, session)
    try:
        return risk_service.update_risk(session, project, user, risk_id, payload)
    except RiskNotFoundError as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc


@router.delete("/{risk_id}", status_code=status.HTTP_204_NO_CONTENT)
def delete_risk(
    risk_id: UUID,
    user: AuthenticatedUser = Depends(_writer),
    project_id: UUID = Depends(get_scoped_project),
    session: Session = Depends(get_db),
):
    project = _project(project_id, session)
    try:
        risk_service.delete_risk(session, project, user, risk_id)
    except RiskNotFoundError as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc


@router.post("/ai-enrich", response_model=AiEnrichOut)
def ai_enrich_risks(
    user: AuthenticatedUser = Depends(_writer),
    project_id: UUID = Depends(get_scoped_project),
    session: Session = Depends(get_db),
) -> dict:
    project = _project(project_id, session)
    container = get_container()
    try:
        return risk_service.ai_enrich(session, project, user)
    except AiPolicyDisabledError as exc:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail={"code": "ai_policy_disabled", "message": str(exc)},
        ) from exc
    except GuardrailViolationError as exc:
        container.audit.log(
            "ai.preview_rejected",
            user=user,
            project_id=project_id,
            outcome="DENIED",
            metadata={"violation_count": len(exc.violations), "rules": sorted({v.rule for v in exc.violations})},
        )
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail={"code": "guardrail_violation", "violations": [v.as_dict() for v in exc.violations]},
        ) from exc
    except AiProviderUnavailableError as exc:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail={"code": "ai_provider_unavailable", "message": str(exc)},
        ) from exc
    except AiInvalidResponseError as exc:
        raise HTTPException(
            status_code=status.HTTP_502_BAD_GATEWAY,
            detail={"code": "ai_invalid_response", "message": str(exc)},
        ) from exc
    except AiProviderError as exc:
        raise HTTPException(
            status_code=status.HTTP_502_BAD_GATEWAY,
            detail={"code": "ai_provider_error", "message": str(exc)},
        ) from exc
