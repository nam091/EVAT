from __future__ import annotations

from typing import Any

from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.core.errors import ApiError
from app.models import AppSetting, User


def get_flags(session: Session) -> dict[str, Any]:
    settings = get_settings()
    stored = session.get(AppSetting, "feature_flags")
    value = stored.value if stored is not None and isinstance(stored.value, dict) else {}
    return {
        "enable_cloud_iac": False,
        "enable_ai_advisory": bool(value.get("enable_ai_advisory", settings.enable_ai_advisory)),
        "ai_endpoint_configured": bool(settings.ai_endpoint),
    }


def set_flags(session: Session, user: User, payload: dict[str, Any]) -> dict[str, Any]:
    if payload.get("enable_cloud_iac") is True:
        raise ApiError(422, "CLOUD_IAC_LOCKED", "Cloud / IaC nằm ngoài luồng VA-First; cổng EVAT_ENABLE_CLOUD_IAC được khóa ở false.")
    current = get_flags(session)
    ai_value = payload.get("enable_ai_advisory")
    new_value = bool(ai_value) if ai_value is not None else current["enable_ai_advisory"]
    row = session.get(AppSetting, "feature_flags")
    if row is None:
        row = AppSetting(key="feature_flags", value={"enable_ai_advisory": new_value}, updated_by=user.id)
        session.add(row)
    else:
        row.value = {"enable_ai_advisory": new_value}
        row.updated_by = user.id
    session.flush()
    return get_flags(session)
