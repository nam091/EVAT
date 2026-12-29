from __future__ import annotations

from enum import Enum
from typing import Iterable


class Role(str, Enum):
    PLATFORM_ADMIN = "PLATFORM_ADMIN"
    VA_LEAD = "VA_LEAD"
    VA_ENGINEER = "VA_ENGINEER"
    DEV_INFRA = "DEV_INFRA"


ROLE_GROUPS: dict[str, frozenset[Role]] = {
    "PLATFORM_ADMIN": frozenset({Role.PLATFORM_ADMIN}),
    "VA_LEAD": frozenset({Role.VA_LEAD}),
    "VA_ENGINEER": frozenset({Role.VA_ENGINEER}),
    "DEV_INFRA": frozenset({Role.DEV_INFRA}),
}

WRITE_ROLES = frozenset({Role.VA_LEAD, Role.VA_ENGINEER})
READ_ROLES = frozenset({Role.VA_LEAD, Role.VA_ENGINEER, Role.DEV_INFRA})
EXPLOIT_NOTES_READERS = frozenset({Role.VA_LEAD, Role.VA_ENGINEER})
AUDIT_LOG_READERS = frozenset({Role.VA_LEAD})
DEV_MAX_FINDING_STATUS = "READY_FOR_RETEST"
DEV_ALLOWED_FINDING_STATUSES = frozenset({"OPEN", "IN_PROGRESS", "READY_FOR_RETEST"})
SAC_ALLOWED_DISPOSITIONS = frozenset({"MITIGATE", "ELIMINATE", "TRANSFER"})
FLOW_VERIFY_FIELDS = (
    "idempotency_implemented",
    "object_level_authz_verified",
    "sensitive_logging_masked",
    "rate_limit_and_lockout_verified",
    "webhook_hmac_and_replay_verified",
)


class RoleResolutionError(Exception):
    pass


def resolve_canonical_role(realm_roles: Iterable[str]) -> Role:
    """Map Keycloak realm roles to exactly one canonical role (strict SoD: >1 role -> error)."""
    present = {Role(r) for r in realm_roles if r in Role._value2member_map_}
    if not present:
        raise RoleResolutionError("token carries no canonical SAC role")
    if len(present) > 1:
        raise RoleResolutionError(
            "token carries roles from multiple SoD groups: " + ", ".join(sorted(r.value for r in present))
        )
    return next(iter(present))


def can_read_project_data(role: Role) -> bool:
    return role in READ_ROLES


def can_write_project_data(role: Role) -> bool:
    return role in WRITE_ROLES


def can_view_exploit_notes(role: Role) -> bool:
    return role in EXPLOIT_NOTES_READERS


def can_approve_risk_acceptance(role: Role) -> bool:
    return role == Role.VA_LEAD


def can_close_finding(role: Role) -> bool:
    return role in WRITE_ROLES


def can_read_audit_log(role: Role) -> bool:
    return role in AUDIT_LOG_READERS


def can_manage_members(role: Role) -> bool:
    return role == Role.VA_LEAD


def can_manage_project_policy(role: Role) -> bool:
    return role == Role.VA_LEAD


def can_answer_flow_questions(role: Role) -> bool:
    return role in WRITE_ROLES or role == Role.DEV_INFRA


def allowed_finding_statuses(role: Role) -> frozenset[str]:
    from app.models.finding import FINDING_STATUSES

    if role in WRITE_ROLES:
        return frozenset(FINDING_STATUSES)
    if role == Role.DEV_INFRA:
        return DEV_ALLOWED_FINDING_STATUSES
    return frozenset()

