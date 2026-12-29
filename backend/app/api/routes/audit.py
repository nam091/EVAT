from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy.orm import Session

from app.api.deps import get_db, require_roles
from app.core.container import get_container
from app.core.rbac import AUDIT_LOG_READERS
from app.core.security import AuthenticatedUser
from app.ports.audit import IAuditLogReader

router = APIRouter(prefix="/audit", tags=["audit"])

_audit_reader = require_roles(*AUDIT_LOG_READERS)


@router.get("/events")
def list_audit_events(
    limit: int = Query(default=100, ge=1, le=1000),
    project_id: str | None = Query(default=None),
    user: AuthenticatedUser = Depends(_audit_reader),
    session: Session = Depends(get_db),
) -> dict:
    sink = get_container().audit_sink
    if not isinstance(sink, IAuditLogReader):
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Audit log is shipped to external SIEM/WORM; query it there",
        )
    candidates = sink.read_events(limit=1000, project_id=project_id)
    events: list[dict] = []
    for record in candidates:
        event = record.get("event") or {}
        if event.get("tenant_id") != user.tenant_id:
            continue
        events.append(record)
        if len(events) >= limit:
            break
    return {"count": len(events), "events": events}
