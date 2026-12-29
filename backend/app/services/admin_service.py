from __future__ import annotations

import re
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.errors import ApiError
from app.core.rbac import ALL_ROLES, Role
from app.core.security import hash_password
from app.models import AuditLog, Project, User
from app.services.audit_service import write_audit
from app.services.knowledge_service import (  # noqa: F401
    delete_cve_cwe_override,
    get_knowledge_state,
    serialize_knowledge_override,
    upload_cve_cwe_override,
)

USERNAME_RE = re.compile(r"^[a-zA-Z0-9._-]{3,40}$")


def serialize_user(user: User) -> dict[str, Any]:
    return {
        "id": str(user.id),
        "username": user.username,
        "display_name": user.display_name,
        "email": user.email,
        "role": user.role,
        "is_active": user.is_active,
        "created_at": user.created_at.isoformat() if user.created_at else None,
        "updated_at": user.updated_at.isoformat() if user.updated_at else None,
    }


def list_users(session: Session, admin: User) -> list[dict[str, Any]]:
    users = session.scalars(select(User).where(User.tenant_id == admin.tenant_id).order_by(User.created_at)).all()
    return [serialize_user(u) for u in users]


def create_user(session: Session, admin: User, payload: dict[str, Any]) -> dict[str, Any]:
    username = str(payload.get("username") or "").strip()
    if not USERNAME_RE.match(username):
        raise ApiError(422, "INVALID_USERNAME", "Tên đăng nhập 3–40 ký tự, chỉ gồm chữ, số, dấu chấm, gạch dưới, gạch ngang.")
    password = str(payload.get("password") or "")
    if len(password) < 8:
        raise ApiError(422, "WEAK_PASSWORD", "Mật khẩu cần tối thiểu 8 ký tự.")
    role = str(payload.get("role") or "").strip().upper()
    if role not in {r.value for r in ALL_ROLES}:
        raise ApiError(422, "INVALID_ROLE", "Vai trò phải là một trong 4 vai trò: VA_LEAD, VA_ENGINEER, DEV_INFRA, PLATFORM_ADMIN.")
    existing = session.scalar(select(User).where(User.username == username))
    if existing is not None:
        raise ApiError(409, "USERNAME_EXISTS", "Tên đăng nhập đã tồn tại.")
    user = User(
        tenant_id=admin.tenant_id,
        username=username,
        display_name=str(payload.get("display_name") or username),
        email=str(payload.get("email") or ""),
        password_hash=hash_password(password),
        role=role,
        is_active=True,
    )
    session.add(user)
    session.flush()
    write_audit(session, tenant_id=admin.tenant_id, project_id=None, actor=admin, action="admin.user_created", target_type="user", target_id=str(user.id), detail={"username": username, "role": role})
    return serialize_user(user)


def update_user(session: Session, admin: User, user_id: Any, payload: dict[str, Any]) -> dict[str, Any]:
    user = session.get(User, user_id)
    if user is None or user.tenant_id != admin.tenant_id:
        raise ApiError(404, "USER_NOT_FOUND", "Không tìm thấy người dùng.")
    changes: list[str] = []
    if "display_name" in payload and payload["display_name"] is not None:
        user.display_name = str(payload["display_name"])
        changes.append("display_name")
    if "email" in payload and payload["email"] is not None:
        user.email = str(payload["email"])
        changes.append("email")
    if "role" in payload and payload["role"] is not None:
        role = str(payload["role"]).strip().upper()
        if role not in {r.value for r in ALL_ROLES}:
            raise ApiError(422, "INVALID_ROLE", "Vai trò phải là một trong 4 vai trò hiện có.")
        if user.id == admin.id and role != user.role:
            raise ApiError(422, "SELF_ROLE_CHANGE", "Không thể tự thay đổi vai trò của chính mình.")
        user.role = role
        changes.append("role")
    if "is_active" in payload and payload["is_active"] is not None:
        active = bool(payload["is_active"])
        if user.id == admin.id and not active:
            raise ApiError(422, "SELF_DEACTIVATE", "Không thể tự vô hiệu hóa tài khoản của chính mình.")
        user.is_active = active
        changes.append("is_active")
    if payload.get("password"):
        password = str(payload["password"])
        if len(password) < 8:
            raise ApiError(422, "WEAK_PASSWORD", "Mật khẩu cần tối thiểu 8 ký tự.")
        user.password_hash = hash_password(password)
        changes.append("password")
    session.flush()
    write_audit(session, tenant_id=admin.tenant_id, project_id=None, actor=admin, action="admin.user_updated", target_type="user", target_id=str(user.id), detail={"username": user.username, "changes": changes})
    return serialize_user(user)


def serialize_audit(row: AuditLog) -> dict[str, Any]:
    return {
        "id": str(row.id),
        "project_id": str(row.project_id) if row.project_id else None,
        "actor_username": row.actor_username,
        "actor_role": row.actor_role,
        "action": row.action,
        "target_type": row.target_type,
        "target_id": row.target_id,
        "detail": row.detail or {},
        "created_at": row.created_at.isoformat() if row.created_at else None,
    }


def list_audit_logs(session: Session, *, project_id: Any | None = None, action: str | None = None, limit: int = 200) -> list[dict[str, Any]]:
    query = select(AuditLog).order_by(AuditLog.created_at.desc()).limit(max(1, min(limit, 500)))
    if project_id is not None:
        query = query.where(AuditLog.project_id == project_id)
    if action:
        query = query.where(AuditLog.action == action)
    return [serialize_audit(row) for row in session.scalars(query)]


def count_projects(session: Session, tenant_id: Any) -> int:
    return len(session.scalars(select(Project.id).where(Project.tenant_id == tenant_id)).all())
