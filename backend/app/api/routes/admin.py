from __future__ import annotations

from fastapi import APIRouter, Depends
from sqlalchemy import text

from app.api.deps import require_roles
from app.core.container import get_container
from app.core.db import get_engine
from app.core.rbac import Role
from app.core.security import AuthenticatedUser

router = APIRouter(prefix="/admin", tags=["admin"])

_admin_only = require_roles(Role.PLATFORM_ADMIN)


@router.get("/health")
def admin_health(user: AuthenticatedUser = Depends(_admin_only)) -> dict:
    container = get_container()
    components: dict[str, dict] = {}
    try:
        with get_engine().connect() as connection:
            connection.execute(text("SELECT 1"))
        components["database"] = {"status": "ok"}
    except Exception as exc:  # pragma: no cover
        components["database"] = {"status": "error", "detail": type(exc).__name__}
    components["kms"] = container.kms.health()
    components["audit"] = container.audit_sink.health()
    components["diagram"] = container.diagram_provider.provider_info()
    components["ai"] = container.ai_provider.health()
    components["rls"] = {"status": "enforced", "mode": "ENABLE + FORCE ROW LEVEL SECURITY"}
    return {"status": "ok", "components": components}


@router.get("/config")
def admin_config(user: AuthenticatedUser = Depends(_admin_only)) -> dict:
    container = get_container()
    settings = container.settings
    return {
        "app_name": settings.app_name,
        "app_env": settings.app_env,
        "api_prefix": settings.api_prefix,
        "oidc": {
            "issuer": settings.keycloak_issuer,
            "audience": settings.keycloak_audience,
        },
        "kms": {"provider": container.kms.provider_name},
        "audit": {"sink": container.audit_sink.health().get("sink", settings.audit_sink)},
        "diagram": container.diagram_provider.provider_info(),
        "ai": container.ai_provider.health(),
        "rls": {"enabled": True, "forced": True, "app_db_role": "sac_app_user"},
    }
