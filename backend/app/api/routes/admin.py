from __future__ import annotations

from fastapi import APIRouter, Depends, Query
from pydantic import BaseModel
from sqlalchemy.orm import Session

from app.api.deps import get_session, parse_uuid, require_admin
from app.core.config import get_settings
from app.models import User
from app.services import admin_service, settings_service

router = APIRouter(prefix="/admin", tags=["admin"])


class UserCreate(BaseModel):
    username: str
    password: str
    role: str
    display_name: str | None = None
    email: str | None = None


class UserUpdate(BaseModel):
    display_name: str | None = None
    email: str | None = None
    role: str | None = None
    is_active: bool | None = None
    password: str | None = None


class FlagsUpdate(BaseModel):
    enable_ai_advisory: bool | None = None
    enable_cloud_iac: bool | None = None


@router.get("/users")
def list_users(admin: User = Depends(require_admin), session: Session = Depends(get_session)):
    return {"users": admin_service.list_users(session, admin)}


@router.post("/users", status_code=201)
def create_user(payload: UserCreate, admin: User = Depends(require_admin), session: Session = Depends(get_session)):
    return admin_service.create_user(session, admin, payload.model_dump())


@router.patch("/users/{user_id}")
def update_user(user_id: str, payload: UserUpdate, admin: User = Depends(require_admin), session: Session = Depends(get_session)):
    return admin_service.update_user(session, admin, parse_uuid(user_id, "người dùng"), payload.model_dump(exclude_unset=True))


@router.get("/settings")
def get_settings_route(admin: User = Depends(require_admin), session: Session = Depends(get_session)):
    settings = get_settings()
    return {"flags": settings_service.get_flags(session), "version": settings.app_version, "app_name": settings.app_name}


@router.put("/settings")
def update_settings_route(payload: FlagsUpdate, admin: User = Depends(require_admin), session: Session = Depends(get_session)):
    flags = settings_service.set_flags(session, admin, payload.model_dump(exclude_unset=True))
    return {"flags": flags}


@router.get("/audit-logs")
def admin_audit_logs(
    action: str | None = Query(default=None),
    limit: int = Query(default=200, ge=1, le=500),
    admin: User = Depends(require_admin),
    session: Session = Depends(get_session),
):
    return {"logs": admin_service.list_audit_logs(session, action=action, limit=limit)}
