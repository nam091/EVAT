from __future__ import annotations

from fastapi import APIRouter, Depends
from pydantic import BaseModel
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.api.deps import get_current_user, get_session
from app.core.config import get_settings
from app.core.db import apply_rls_context
from app.core.errors import fail
from app.core.security import create_access_token, verify_password
from app.models import Tenant, User
from app.services.audit_service import write_audit
from app.services.settings_service import get_flags

router = APIRouter(prefix="/auth", tags=["auth"])


class LoginPayload(BaseModel):
    username: str
    password: str


@router.post("/login")
def login(payload: LoginPayload, session: Session = Depends(get_session)):
    username = payload.username.strip()
    user = session.scalar(select(User).where(User.username == username))
    if user is None or not user.is_active or not verify_password(payload.password, user.password_hash):
        raise fail(401, "INVALID_CREDENTIALS", "Tên đăng nhập hoặc mật khẩu không đúng.")
    tenant = session.get(Tenant, user.tenant_id)
    token, expires_in = create_access_token(user_id=str(user.id), username=user.username, role=user.role, tenant_id=str(user.tenant_id))
    apply_rls_context(session, user.tenant_id, user.id)
    write_audit(session, tenant_id=user.tenant_id, project_id=None, actor=user, action="auth.login", target_type="user", target_id=str(user.id), detail={"username": user.username})
    return {
        "access_token": token,
        "token_type": "bearer",
        "expires_in": expires_in,
        "user": {
            "id": str(user.id),
            "username": user.username,
            "display_name": user.display_name,
            "email": user.email,
            "role": user.role,
            "tenant_id": str(user.tenant_id),
            "tenant_name": tenant.name if tenant else "",
        },
    }


@router.get("/me")
def me(user: User = Depends(get_current_user), session: Session = Depends(get_session)):
    settings = get_settings()
    tenant = session.get(Tenant, user.tenant_id)
    return {
        "user": {
            "id": str(user.id),
            "username": user.username,
            "display_name": user.display_name,
            "email": user.email,
            "role": user.role,
            "tenant_id": str(user.tenant_id),
            "tenant_name": tenant.name if tenant else "",
        },
        "flags": get_flags(session),
        "version": settings.app_version,
        "app_name": settings.app_name,
    }


@router.get("/demo-accounts")
def demo_accounts():
    settings = get_settings()
    if not settings.seed_demo_users:
        return {"accounts": []}
    return {
        "accounts": [
            {"username": "lead", "password": settings.demo_password, "role": "VA_LEAD", "display_name": "Trưởng nhóm VA"},
            {"username": "engineer", "password": settings.demo_password, "role": "VA_ENGINEER", "display_name": "Kỹ sư VA"},
            {"username": "dev", "password": settings.demo_password, "role": "DEV_INFRA", "display_name": "Dev / Infra (chỉ đọc)"},
            {"username": "admin", "password": settings.demo_password, "role": "PLATFORM_ADMIN", "display_name": "Quản trị nền tảng"},
        ]
    }


@router.post("/logout")
def logout():
    return {"ok": True}
