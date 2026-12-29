from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

from sqlalchemy.orm import Session

from app.models import AuditLog, User


def write_audit(
    session: Session,
    *,
    tenant_id: Any,
    project_id: Any | None,
    actor: User | None,
    action: str,
    target_type: str = "",
    target_id: str = "",
    detail: dict[str, Any] | None = None,
) -> None:
    session.add(
        AuditLog(
            tenant_id=tenant_id,
            project_id=project_id,
            actor_id=actor.id if actor else None,
            actor_username=actor.username if actor else "system",
            actor_role=actor.role if actor else "SYSTEM",
            action=action,
            target_type=target_type,
            target_id=str(target_id or ""),
            detail=detail or {},
            created_at=datetime.now(timezone.utc),
        )
    )
