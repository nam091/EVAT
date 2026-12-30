from __future__ import annotations

from typing import Any

from sqlalchemy.orm import Session

from app.core.errors import ApiError
from app.engines.remediation_planner import build_remediation_plan
from app.engines.what_if import WhatIfValidationError, simulate_what_if_in_memory
from app.models import Project, User
from app.services.analysis_service import load_raw


def simulate_what_if(session: Session, project: Project, user: User, payload: dict[str, Any]) -> dict[str, Any]:
    raw = load_raw(session, project)
    try:
        return simulate_what_if_in_memory(
            nodes=raw["nodes"],
            edges=raw["edges"],
            findings=raw["findings"],
            verifications=raw["verifications"],
            crown_jewel_roles=list(project.crown_jewel_roles or ["Database"]),
            actions=payload.get("actions") or [],
        )
    except WhatIfValidationError as exc:
        raise ApiError(422, exc.code, exc.message) from exc


def remediation_plan(session: Session, project: Project, user: User, payload: dict[str, Any]) -> dict[str, Any]:
    raw = load_raw(session, project)
    try:
        return build_remediation_plan(
            nodes=raw["nodes"],
            edges=raw["edges"],
            findings=raw["findings"],
            verifications=raw["verifications"],
            crown_jewel_roles=list(project.crown_jewel_roles or ["Database"]),
        )
    except WhatIfValidationError as exc:
        raise ApiError(422, exc.code, exc.message) from exc
