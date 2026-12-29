from __future__ import annotations

import uuid
from typing import Any, Iterator

from fastapi import Depends
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from sqlalchemy.orm import Session

from app.core.db import SessionLocal, apply_rls_context
from app.core.errors import fail
from app.core.rbac import (
    Role,
    can_manage_platform,
    can_read_audit_log,
    can_read_project_data,
    can_write_project_data,
    coerce_role,
)
from app.core.security import decode_access_token
from app.models import User

bearer = HTTPBearer(auto_error=False)


def get_session() -> Iterator[Session]:
    session = SessionLocal()
    try:
        yield session
        session.commit()
    except Exception:
        session.rollback()
        raise
    finally:
        session.close()


def get_current_user(
    credentials: HTTPAuthorizationCredentials | None = Depends(bearer),
    session: Session = Depends(get_session),
) -> User:
    if credentials is None or not credentials.credentials:
        raise fail(401, "UNAUTHENTICATED", "Cần đăng nhập để truy cập.")
    try:
        payload = decode_access_token(credentials.credentials)
    except Exception as exc:  # noqa: BLE001
        raise fail(401, "INVALID_TOKEN", "Phiên đăng nhập không hợp lệ hoặc đã hết hạn.") from exc
    try:
        user_id = uuid.UUID(str(payload.get("sub")))
    except (ValueError, TypeError) as exc:
        raise fail(401, "INVALID_TOKEN", "Token không hợp lệ.") from exc
    user = session.get(User, user_id)
    if user is None or not user.is_active:
        raise fail(401, "INVALID_TOKEN", "Tài khoản không tồn tại hoặc đã bị vô hiệu hóa.")
    apply_rls_context(session, user.tenant_id, user.id)
    return user


def require_project_reader(user: User = Depends(get_current_user)) -> User:
    role = coerce_role(user.role)
    if not can_read_project_data(role):
        raise fail(403, "PLATFORM_ADMIN_NO_PROJECT_ACCESS", "PLATFORM_ADMIN quản trị hệ thống và không được truy cập dữ liệu dự án (403).")
    return user


def require_project_writer(user: User = Depends(require_project_reader)) -> User:
    role = coerce_role(user.role)
    if not can_write_project_data(role):
        raise fail(403, "READ_ONLY_ROLE", "Vai trò DEV_INFRA chỉ được đọc dữ liệu dự án.")
    return user


def require_admin(user: User = Depends(get_current_user)) -> User:
    role = coerce_role(user.role)
    if not can_manage_platform(role):
        raise fail(403, "ADMIN_REQUIRED", "Chỉ PLATFORM_ADMIN được truy cập khu vực quản trị.")
    return user


def require_audit_reader(user: User = Depends(require_project_reader)) -> User:
    role = coerce_role(user.role)
    if not can_read_audit_log(role):
        raise fail(403, "AUDIT_FORBIDDEN", "Vai trò của bạn không được đọc audit log dự án.")
    return user


def parse_uuid(value: Any, label: str = "mã định danh") -> uuid.UUID:
    try:
        return uuid.UUID(str(value))
    except (ValueError, TypeError) as exc:
        raise fail(404, "NOT_FOUND", f"Không tìm thấy {label}.") from exc


def ensure_role(role_value: str, allowed: set[Role]) -> None:
    if coerce_role(role_value) not in allowed:
        raise fail(403, "FORBIDDEN", "Vai trò không đủ quyền thực hiện thao tác này.")
