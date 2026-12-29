from __future__ import annotations

from fastapi import APIRouter, Depends

from app.api.deps import get_current_user
from app.core.container import get_container
from app.core.rbac import (
    Role,
    can_approve_risk_acceptance,
    can_close_finding,
    can_read_audit_log,
    can_read_project_data,
    can_view_exploit_notes,
    can_write_project_data,
)
from app.core.security import AuthenticatedUser
from app.schemas.auth import MeOut, SessionAck

router = APIRouter(prefix="/auth", tags=["auth"])


@router.get("/me", response_model=MeOut)
def me(user: AuthenticatedUser = Depends(get_current_user)) -> MeOut:
    return MeOut(
        subject=user.subject,
        username=user.username,
        email=user.email,
        role=user.role.value,
        tenant_id=user.tenant_id,
        project_ids=sorted(user.project_ids),
        permissions={
            "read_project_data": can_read_project_data(user.role),
            "write_project_data": can_write_project_data(user.role),
            "view_exploit_notes": can_view_exploit_notes(user.role),
            "approve_risk_acceptance": can_approve_risk_acceptance(user.role),
            "close_finding": can_close_finding(user.role),
            "read_audit_log": can_read_audit_log(user.role),
            "platform_admin": user.role == Role.PLATFORM_ADMIN,
        },
        features={"enable_cloud_iac": bool(get_container().settings.enable_cloud_iac)},
    )


@router.post("/session", response_model=SessionAck)
def record_login(user: AuthenticatedUser = Depends(get_current_user)) -> SessionAck:
    get_container().audit.log("auth.login", user=user, metadata={"username": user.username})
    return SessionAck(recorded=True)
