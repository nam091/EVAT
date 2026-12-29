from __future__ import annotations

from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy.orm import Session

from app.ai_gateway import ConfirmTokenError, GuardrailViolationError
from app.api.deps import get_db, get_scoped_project, require_roles
from app.core.container import get_container
from app.core.rbac import WRITE_ROLES
from app.core.security import AuthenticatedUser
from app.models import Project
from app.ports.ai import AiProviderError
from app.schemas.ai import AiAnalyzeRequest, AiDismissRequest
from app.services import ai_service
from app.services.ai_service import (
    AiInvalidResponseError,
    AiProviderUnavailableError,
    PayloadChangedError,
    ProposalAlreadyReviewedError,
    ProposalNotFoundError,
)

router = APIRouter(prefix="/projects/{project_id}/ai", tags=["ai"])

_writer = require_roles(*WRITE_ROLES)


def _project_for_ai(project_id: UUID, session: Session) -> Project:
    project = session.get(Project, project_id)
    if project is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Project not found")
    if project.ai_policy != "CLOUD_ZDR":
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail={"code": "ai_policy_disabled", "message": "AI is disabled for this project (ai_policy=DISABLED)"},
        )
    return project


@router.post("/preview")
def preview_ai(
    user: AuthenticatedUser = Depends(_writer),
    project_id: UUID = Depends(get_scoped_project),
    session: Session = Depends(get_db),
) -> dict:
    project = _project_for_ai(project_id, session)
    container = get_container()
    try:
        return ai_service.preview(session, project, user)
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


@router.post("/analyze")
def analyze_ai(
    payload: AiAnalyzeRequest,
    user: AuthenticatedUser = Depends(_writer),
    project_id: UUID = Depends(get_scoped_project),
    session: Session = Depends(get_db),
) -> dict:
    project = _project_for_ai(project_id, session)
    try:
        return ai_service.analyze(session, project, user, payload.confirm_token)
    except ConfirmTokenError as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail={"code": "invalid_confirm_token", "message": str(exc)},
        ) from exc
    except PayloadChangedError as exc:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail={"code": "payload_changed", "message": str(exc)},
        ) from exc
    except GuardrailViolationError as exc:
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


@router.get("/proposals")
def list_ai_proposals(
    status_filter: str | None = Query(default=None, alias="status"),
    user: AuthenticatedUser = Depends(_writer),
    project_id: UUID = Depends(get_scoped_project),
    session: Session = Depends(get_db),
) -> list[dict]:
    _project_for_ai(project_id, session)
    return ai_service.list_proposals(session, project_id, status_filter)


@router.post("/proposals/{proposal_id}/accept")
def accept_ai_proposal(
    proposal_id: UUID,
    user: AuthenticatedUser = Depends(_writer),
    project_id: UUID = Depends(get_scoped_project),
    session: Session = Depends(get_db),
) -> dict:
    project = _project_for_ai(project_id, session)
    try:
        return ai_service.accept_proposal(session, project, user, proposal_id)
    except ProposalNotFoundError as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc
    except ProposalAlreadyReviewedError as exc:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail={"code": "proposal_already_reviewed", "message": str(exc)},
        ) from exc


@router.post("/proposals/{proposal_id}/dismiss")
def dismiss_ai_proposal(
    proposal_id: UUID,
    payload: AiDismissRequest,
    user: AuthenticatedUser = Depends(_writer),
    project_id: UUID = Depends(get_scoped_project),
    session: Session = Depends(get_db),
) -> dict:
    project = _project_for_ai(project_id, session)
    try:
        return ai_service.dismiss_proposal(session, project, user, proposal_id, payload.reason)
    except ProposalNotFoundError as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc
    except ProposalAlreadyReviewedError as exc:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail={"code": "proposal_already_reviewed", "message": str(exc)},
        ) from exc
