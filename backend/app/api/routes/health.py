from __future__ import annotations

from fastapi import APIRouter
from sqlalchemy import text

from app.core.config import get_settings
from app.core.db import SessionLocal
from app.models import PROJECT_DATA_TABLES
from app.services import settings_service

router = APIRouter(tags=["health"])


@router.get("/health")
def health():
    settings = get_settings()
    db_ok = False
    rls_tables: list[str] = []
    error = None
    flags = {"enable_cloud_iac": False, "enable_ai_advisory": settings.enable_ai_advisory}
    session = SessionLocal()
    try:
        session.execute(text("SELECT 1"))
        db_ok = True
        rows = session.execute(
            text(
                "SELECT c.relname, c.relrowsecurity, c.relforcerowsecurity FROM pg_class c "
                "JOIN pg_namespace n ON n.oid = c.relnamespace WHERE n.nspname = 'public' AND c.relkind = 'r'"
            )
        ).all()
        rls_tables = sorted(name for name, enabled, forced in rows if enabled and forced)
        flags = settings_service.get_flags(session)
    except Exception as exc:  # noqa: BLE001
        error = str(exc)[:200]
    finally:
        session.close()
    expected = sorted(PROJECT_DATA_TABLES)
    all_rls = all(t in rls_tables for t in expected)
    return {
        "status": "ok" if db_ok and all_rls else "degraded",
        "db": db_ok,
        "version": settings.app_version,
        "app_name": settings.app_name,
        "rls_enabled_tables": len([t for t in expected if t in rls_tables]),
        "rls_expected_tables": len(expected),
        "rls_forced_all": all(t in rls_tables for t in expected),
        "flags": flags,
        "error": error,
    }
