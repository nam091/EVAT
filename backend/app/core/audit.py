from __future__ import annotations

import logging
from typing import Any, Mapping

from app.core.security import AuthenticatedUser
from app.ports.audit import AuditEvent, IAuditSink

logger = logging.getLogger("sac.audit")

FORBIDDEN_METADATA_KEYS = frozenset(
    {
        "dfd_xml",
        "dfd_xml_enc",
        "sac_exploit_notes",
        "sac_exploit_notes_enc",
        "va_raw_evidence",
        "va_raw_evidence_enc",
        "frozen_bundle",
        "frozen_bundle_enc",
        "raw_yaml",
        "raw_annotations",
        "annotations",
        "password",
        "passwd",
        "token",
        "access_token",
        "secret",
        "authorization",
        "cookie",
        "glossary_terms",
        "payload",
        "body",
    }
)
MAX_STR_LEN = 200
MAX_LIST_LEN = 20


def sanitize_metadata(metadata: Mapping[str, Any] | None) -> dict[str, Any]:
    """Drop raw-payload keys and truncate free text so audit records never carry raw sensitive data."""
    out: dict[str, Any] = {}
    for key, value in (metadata or {}).items():
        k = str(key)
        if k.lower() in FORBIDDEN_METADATA_KEYS:
            continue
        if value is None or isinstance(value, (bool, int, float)):
            out[k] = value
        elif isinstance(value, str):
            out[k] = value[:MAX_STR_LEN]
        elif isinstance(value, (list, tuple, set)):
            out[k] = [str(item)[:MAX_STR_LEN] for item in list(value)[:MAX_LIST_LEN]]
        elif isinstance(value, Mapping):
            out[k] = sanitize_metadata(value)
        else:
            out[k] = str(value)[:MAX_STR_LEN]
    return out


class AuditService:
    def __init__(self, sink: IAuditSink) -> None:
        self._sink = sink

    @property
    def sink(self) -> IAuditSink:
        return self._sink

    def log(
        self,
        event_type: str,
        *,
        user: AuthenticatedUser | None = None,
        project_id: Any = None,
        resource_type: str | None = None,
        resource_id: Any = None,
        outcome: str = "SUCCESS",
        metadata: Mapping[str, Any] | None = None,
        actor_subject: str | None = None,
        actor_role: str | None = None,
        tenant_id: str | None = None,
    ) -> None:
        event = AuditEvent(
            event_type=event_type,
            actor_subject=user.subject if user else (actor_subject or "anonymous"),
            actor_role=user.role.value if user else (actor_role or "NONE"),
            tenant_id=user.tenant_id if user else (tenant_id or "unknown"),
            outcome=outcome,
            project_id=str(project_id) if project_id else None,
            resource_type=resource_type,
            resource_id=str(resource_id) if resource_id else None,
            metadata=sanitize_metadata(metadata),
        )
        self._sink.emit(event)
        logger.info("audit event=%s actor=%s role=%s outcome=%s", event_type, event.actor_subject, event.actor_role, outcome)
