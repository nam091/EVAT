from __future__ import annotations

from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Response, status
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.api.deps import get_db, get_scoped_project, require_roles
from app.core.container import get_container
from app.core.rbac import READ_ROLES, WRITE_ROLES
from app.core.security import AuthenticatedUser
from app.engines.verification_engine import (
    VerificationValidationError,
    normalize_token,
)
from app.models.verification import (
    VERIFICATION_SEVERITIES,
    VERIFICATION_SOURCE_DOMAINS,
    VERIFICATION_STATUSES,
)
from app.schemas.verification import VerificationUpdate, VerificationUpsert
from app.services import verification_service

router = APIRouter(prefix="/projects/{project_id}", tags=["verifications"])

_reader = require_roles(*READ_ROLES)
_writer = require_roles(*WRITE_ROLES)


def _validate_filter(value: str | None, allowed: tuple[str, ...], label: str) -> str | None:
    if value is None or not value.strip():
        return None
    cleaned = normalize_token(value)
    if cleaned not in allowed:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail=f"{label} must be one of {', '.join(allowed)}",
        )
    return cleaned


def _audit_metadata(row, *, action: str) -> dict:
    return {
        "action": action,
        "source_domain": row.source_domain,
        "finding_ref_id": row.finding_ref_id,
        "original_severity": row.original_severity,
        "verification_status": row.verification_status,
        "compensating_control_type": row.compensating_control_type,
        "residual_severity": row.residual_severity,
        "effective_exposure": row.effective_exposure,
        "lateral_movement_warning": bool(row.lateral_movement_warning),
    }


@router.get("/verifications/summary")
def get_verification_summary(
    user: AuthenticatedUser = Depends(_reader),
    project_id: UUID = Depends(get_scoped_project),
    session: Session = Depends(get_db),
) -> dict:
    return verification_service.verification_summary(session, project_id)


@router.get("/verifications")
def list_verifications(
    source_domain: str | None = None,
    verification_status: str | None = None,
    residual_severity: str | None = None,
    user: AuthenticatedUser = Depends(_reader),
    project_id: UUID = Depends(get_scoped_project),
    session: Session = Depends(get_db),
) -> list[dict]:
    domain = _validate_filter(source_domain, VERIFICATION_SOURCE_DOMAINS, "source_domain")
    status_filter = _validate_filter(verification_status, VERIFICATION_STATUSES, "verification_status")
    residual = _validate_filter(residual_severity, VERIFICATION_SEVERITIES, "residual_severity")
    return verification_service.list_verifications(
        session,
        project_id,
        source_domain=domain,
        verification_status=status_filter,
        residual_severity=residual,
    )


@router.post("/verifications")
def record_verification(
    payload: VerificationUpsert,
    response: Response,
    user: AuthenticatedUser = Depends(_writer),
    project_id: UUID = Depends(get_scoped_project),
    session: Session = Depends(get_db),
) -> dict:
    container = get_container()
    try:
        row, created = verification_service.record_verification(
            session,
            tenant_id=user.tenant_id,
            project_id=project_id,
            payload=payload.model_dump(),
            verified_by=user.username or user.subject,
        )
    except VerificationValidationError as exc:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail=str(exc),
        ) from exc
    except ValueError as exc:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail=str(exc),
        ) from exc
    except IntegrityError as exc:
        session.rollback()
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail="Verification overlay violates a database constraint",
        ) from exc
    response.status_code = status.HTTP_201_CREATED if created else status.HTTP_200_OK
    container.audit.log(
        "verification.recorded",
        user=user,
        project_id=project_id,
        resource_type="finding_verification",
        resource_id=row.id,
        metadata=_audit_metadata(row, action="created" if created else "updated"),
    )
    return verification_service.serialize_verification(row)


@router.get("/verifications/by-ref/{source_domain}/{finding_ref_id}")
def get_verification_by_ref(
    source_domain: str,
    finding_ref_id: str,
    user: AuthenticatedUser = Depends(_reader),
    project_id: UUID = Depends(get_scoped_project),
    session: Session = Depends(get_db),
) -> dict:
    domain = _validate_filter(source_domain, VERIFICATION_SOURCE_DOMAINS, "source_domain")
    row = verification_service.get_verification_by_ref(session, project_id, domain or "", finding_ref_id)
    if row is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Verification overlay not found")
    return verification_service.serialize_verification(row)


@router.get("/verifications/{verification_id}")
def get_verification(
    verification_id: UUID,
    user: AuthenticatedUser = Depends(_reader),
    project_id: UUID = Depends(get_scoped_project),
    session: Session = Depends(get_db),
) -> dict:
    row = verification_service.get_verification(session, project_id, verification_id)
    if row is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Verification overlay not found")
    return verification_service.serialize_verification(row)


@router.patch("/verifications/{verification_id}")
@router.put("/verifications/{verification_id}")
def update_verification(
    verification_id: UUID,
    payload: VerificationUpdate,
    user: AuthenticatedUser = Depends(_writer),
    project_id: UUID = Depends(get_scoped_project),
    session: Session = Depends(get_db),
) -> dict:
    container = get_container()
    row = verification_service.get_verification(session, project_id, verification_id)
    if row is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Verification overlay not found")
    try:
        updated = verification_service.update_verification(
            session,
            row=row,
            payload=payload.model_dump(exclude_unset=True),
            fields_set=set(payload.model_fields_set),
            verified_by=user.username or user.subject,
        )
    except VerificationValidationError as exc:
        raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_ENTITY, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_ENTITY, detail=str(exc)) from exc
    except IntegrityError as exc:
        session.rollback()
        raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_ENTITY, detail="Verification overlay violates a database constraint") from exc
    container.audit.log(
        "verification.recorded",
        user=user,
        project_id=project_id,
        resource_type="finding_verification",
        resource_id=updated.id,
        metadata=_audit_metadata(updated, action="updated"),
    )
    return verification_service.serialize_verification(updated)


@router.delete("/verifications/{verification_id}", status_code=status.HTTP_204_NO_CONTENT)
def delete_verification(
    verification_id: UUID,
    user: AuthenticatedUser = Depends(_writer),
    project_id: UUID = Depends(get_scoped_project),
    session: Session = Depends(get_db),
) -> Response:
    container = get_container()
    row = verification_service.get_verification(session, project_id, verification_id)
    if row is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Verification overlay not found")
    metadata = _audit_metadata(row, action="deleted")
    verification_service.delete_verification(session, row)
    container.audit.log(
        "verification.deleted",
        user=user,
        project_id=project_id,
        resource_type="finding_verification",
        resource_id=verification_id,
        metadata=metadata,
    )
    return Response(status_code=status.HTTP_204_NO_CONTENT)


@router.get("/findings/{finding_ref_id}/verification")
def get_finding_verification(
    finding_ref_id: str,
    source_domain: str = "VA",
    user: AuthenticatedUser = Depends(_reader),
    project_id: UUID = Depends(get_scoped_project),
    session: Session = Depends(get_db),
) -> dict:
    domain = _validate_filter(source_domain, VERIFICATION_SOURCE_DOMAINS, "source_domain")
    row = verification_service.get_verification_by_ref(session, project_id, domain or "VA", finding_ref_id)
    if row is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Verification overlay not found")
    return verification_service.serialize_verification(row)
