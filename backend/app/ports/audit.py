"""Port: append-only audit sink (SIEM/WORM in production, append-only file in dev/test)."""
from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Mapping


class AuditSinkError(Exception):
    pass


@dataclass(frozen=True)
class AuditEvent:
    event_type: str
    actor_subject: str
    actor_role: str
    tenant_id: str
    outcome: str = "SUCCESS"
    project_id: str | None = None
    resource_type: str | None = None
    resource_id: str | None = None
    metadata: Mapping[str, Any] = field(default_factory=dict)
    occurred_at: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())


class IAuditSink(ABC):
    @abstractmethod
    def emit(self, event: AuditEvent) -> None:
        """Append one structured audit record. Never overwrite or delete."""

    @abstractmethod
    def health(self) -> dict: ...


class IAuditLogReader(ABC):
    @abstractmethod
    def read_events(self, *, limit: int = 200, project_id: str | None = None) -> list[dict]:
        """Read recent audit records (newest first) for the audit-log API."""
