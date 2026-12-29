from __future__ import annotations

from fastapi import APIRouter, Response, status
from sqlalchemy import text

from app.core.container import get_container
from app.core.db import get_engine

router = APIRouter(tags=["health"])


@router.get("/health")
def health() -> dict:
    return {"status": "ok", "service": "sac-tm-backend"}


@router.get("/ready")
def ready(response: Response) -> dict:
    container = get_container()
    components: dict[str, dict] = {}
    try:
        with get_engine().connect() as connection:
            connection.execute(text("SELECT 1"))
        components["database"] = {"status": "ok"}
    except Exception as exc:  # pragma: no cover - depends on runtime infra
        components["database"] = {"status": "error", "detail": type(exc).__name__}
    for name, probe in (
        ("kms", container.kms.health),
        ("audit", container.audit_sink.health),
        ("ai", container.ai_provider.health),
    ):
        try:
            components[name] = probe()
        except Exception as exc:  # pragma: no cover
            components[name] = {"status": "error", "detail": type(exc).__name__}
    healthy = all(c.get("status") in ("ok", "disabled_by_policy", "configured") for c in components.values())
    if not healthy:
        response.status_code = status.HTTP_503_SERVICE_UNAVAILABLE
    return {"status": "ok" if healthy else "degraded", "components": components}
