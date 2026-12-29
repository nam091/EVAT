from __future__ import annotations

from contextlib import contextmanager
from typing import Iterator

from sqlalchemy import Engine, create_engine, text
from sqlalchemy.orm import Session, sessionmaker

from app.core.config import get_settings

_engine: Engine | None = None
_session_factory: sessionmaker[Session] | None = None


def get_engine() -> Engine:
    global _engine
    if _engine is None:
        settings = get_settings()
        _engine = create_engine(settings.database_url, pool_pre_ping=True, pool_size=5, max_overflow=10)
    return _engine


def get_session_factory() -> sessionmaker[Session]:
    global _session_factory
    if _session_factory is None:
        _session_factory = sessionmaker(bind=get_engine(), expire_on_commit=False, autoflush=False)
    return _session_factory


def reset_engine() -> None:
    global _engine, _session_factory
    if _engine is not None:
        _engine.dispose()
    _engine = None
    _session_factory = None


def set_rls_context(
    session: Session,
    *,
    tenant_id: str,
    role: str,
    project_scope: str,
    subject: str = "",
) -> None:
    """Set transaction-local RLS context. Values are bound parameters, never string-formatted."""
    session.execute(
        text(
            "SELECT set_config('app.current_tenant_id', :tenant_id, true), "
            "set_config('app.current_role', :role, true), "
            "set_config('app.allowed_project_ids', :project_scope, true), "
            "set_config('app.current_subject', :subject, true)"
        ),
        {"tenant_id": tenant_id, "role": role, "project_scope": project_scope, "subject": subject},
    )


def merge_membership_scope(session: Session, *, role: str, project_scope: str, subject: str) -> str:
    """Extend the JWT project allowlist with DB-backed project memberships for this subject.

    The membership table RLS only exposes rows where user_subject = app.current_subject and
    tenant_id = app.current_tenant_id, so this cannot widen access across tenants.
    """
    if not subject or role in ("VA_LEAD", "PLATFORM_ADMIN"):
        return project_scope
    rows = session.execute(
        text("SELECT project_id::text FROM project_memberships WHERE user_subject = :subject"),
        {"subject": subject},
    ).scalars().all()
    if not rows:
        return project_scope
    token_ids = {p for p in project_scope.split(",") if p}
    effective = ",".join(sorted(token_ids | set(rows)))
    session.execute(
        text("SELECT set_config('app.allowed_project_ids', :scope, true)"),
        {"scope": effective},
    )
    return effective


@contextmanager
def rls_session(
    *,
    tenant_id: str,
    role: str,
    project_scope: str,
    subject: str = "",
) -> Iterator[Session]:
    """Open one transaction with RLS context applied. Commits on success, rolls back on error."""
    session = get_session_factory()()
    try:
        with session.begin():
            set_rls_context(session, tenant_id=tenant_id, role=role, project_scope=project_scope, subject=subject)
            merge_membership_scope(session, role=role, project_scope=project_scope, subject=subject)
            yield session
    finally:
        session.close()
