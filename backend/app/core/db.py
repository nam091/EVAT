from __future__ import annotations

from contextlib import contextmanager
from typing import Iterator

from sqlalchemy import create_engine, text
from sqlalchemy.orm import Session, sessionmaker

from app.core.config import get_settings

_engine = None
_owner_engine = None
_SessionLocal = None
_OwnerSessionLocal = None


def get_engine():
    global _engine, _SessionLocal
    if _engine is None:
        settings = get_settings()
        _engine = create_engine(settings.database_url, pool_pre_ping=True, future=True)
        _SessionLocal = sessionmaker(bind=_engine, autoflush=False, expire_on_commit=False, future=True)
    return _engine


def get_owner_engine():
    global _owner_engine, _OwnerSessionLocal
    if _owner_engine is None:
        settings = get_settings()
        _owner_engine = create_engine(settings.migration_database_url, pool_pre_ping=True, future=True)
        _OwnerSessionLocal = sessionmaker(bind=_owner_engine, autoflush=False, expire_on_commit=False, future=True)
    return _owner_engine


def reset_engines() -> None:
    global _engine, _owner_engine, _SessionLocal, _OwnerSessionLocal
    if _engine is not None:
        _engine.dispose()
    if _owner_engine is not None:
        _owner_engine.dispose()
    _engine = _owner_engine = _SessionLocal = _OwnerSessionLocal = None


def SessionLocal() -> Session:
    get_engine()
    assert _SessionLocal is not None
    return _SessionLocal()


def OwnerSessionLocal() -> Session:
    get_owner_engine()
    assert _OwnerSessionLocal is not None
    return _OwnerSessionLocal()


def apply_rls_context(session: Session, tenant_id: str, user_id: str | None = None) -> None:
    session.execute(
        text("SELECT set_config('app.tenant_id', :tid, true), set_config('app.user_id', :uid, true)"),
        {"tid": str(tenant_id), "uid": str(user_id or "")},
    )


@contextmanager
def session_scope(*, tenant_id: str | None = None, user_id: str | None = None, owner: bool = False) -> Iterator[Session]:
    session = OwnerSessionLocal() if owner else SessionLocal()
    try:
        if tenant_id is not None and not owner:
            apply_rls_context(session, tenant_id, user_id)
        yield session
        session.commit()
    except Exception:
        session.rollback()
        raise
    finally:
        session.close()
