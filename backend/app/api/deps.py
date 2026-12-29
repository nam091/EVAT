from __future__ import annotations

import logging
from typing import Callable, Iterator
from uuid import UUID

from fastapi import Depends, HTTPException, Request, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from sqlalchemy import text
from sqlalchemy.orm import Session

from app.core.container import get_container
from app.core.db import rls_session
from app.core.rbac import Role
from app.core.security import AuthenticatedUser, TokenError
from app.models import Project

logger = logging.getLogger(__name__)

_bearer = HTTPBearer(auto_error=False)


def get_current_user(credentials: HTTPAuthorizationCredentials | None = Depends(_bearer)) -> AuthenticatedUser:
    if credentials is None or credentials.scheme.lower() != "bearer":
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Missing bearer token",
            headers={"WWW-Authenticate": "Bearer"},
        )
    try:
        return get_container().verifier.verify(credentials.credentials)
    except TokenError as exc:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail=f"Invalid token: {exc}",
            headers={"WWW-Authenticate": "Bearer"},
        ) from exc


def require_roles(*allowed: Role) -> Callable[..., AuthenticatedUser]:
    allowed_set = frozenset(allowed)

    def dependency(
        request: Request,
        user: AuthenticatedUser = Depends(get_current_user),
    ) -> AuthenticatedUser:
        if user.role not in allowed_set:
            try:
                get_container().audit.log(
                    "rbac.denied",
                    user=user,
                    outcome="DENIED",
                    metadata={
                        "path": request.url.path,
                        "method": request.method,
                        "required_roles": sorted(r.value for r in allowed_set),
                    },
                )
            except Exception:  # pragma: no cover - audit outage must not mask the 403
                logger.exception("Failed to audit rbac.denied event")
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"Role {user.role.value} is not permitted for this operation",
            )
        return user

    return dependency


def get_db(user: AuthenticatedUser = Depends(get_current_user)) -> Iterator[Session]:
    with rls_session(
        tenant_id=user.tenant_id,
        role=user.role.value,
        project_scope=user.project_scope(),
        subject=user.subject,
    ) as session:
        yield session


def has_project_access(session: Session, user: AuthenticatedUser, project_id: UUID) -> bool:
    """VA_LEAD sees every project in its tenant; others need token scope or DB membership."""
    if user.role == Role.VA_LEAD:
        return True
    if user.role == Role.PLATFORM_ADMIN:
        return False
    if str(project_id) in user.project_ids:
        return True
    row = session.execute(
        text("SELECT 1 FROM project_memberships WHERE project_id = :project_id AND user_subject = :subject"),
        {"project_id": project_id, "subject": user.subject},
    ).first()
    return row is not None


def get_scoped_project(
    project_id: UUID,
    user: AuthenticatedUser = Depends(get_current_user),
    session: Session = Depends(get_db),
) -> UUID:
    """Resolve {project_id}: 403 when outside token scope + memberships, 404 when invisible to RLS."""
    if not has_project_access(session, user, project_id):
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Project is not assigned to this user")
    if session.get(Project, project_id) is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Project not found")
    return project_id
