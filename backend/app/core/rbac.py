from __future__ import annotations

from enum import Enum
from typing import Iterable


class Role(str, Enum):
    PLATFORM_ADMIN = "PLATFORM_ADMIN"
    VA_LEAD = "VA_LEAD"
    VA_ENGINEER = "VA_ENGINEER"
    DEV_INFRA = "DEV_INFRA"


ALL_ROLES: tuple[Role, ...] = (
    Role.PLATFORM_ADMIN,
    Role.VA_LEAD,
    Role.VA_ENGINEER,
    Role.DEV_INFRA,
)
WRITE_ROLES = frozenset({Role.VA_LEAD, Role.VA_ENGINEER})
READ_ROLES = frozenset({Role.VA_LEAD, Role.VA_ENGINEER, Role.DEV_INFRA})
AUDIT_READ_ROLES = frozenset({Role.VA_LEAD, Role.VA_ENGINEER})


def coerce_role(value: str | Role) -> Role:
    if isinstance(value, Role):
        return value
    try:
        return Role(str(value))
    except ValueError as exc:
        raise ValueError(f"unknown role: {value!r}") from exc


def resolve_canonical_role(roles: Iterable[str]) -> Role:
    present = {Role(r) for r in roles if r in Role._value2member_map_}
    if len(present) != 1:
        raise ValueError("exactly one canonical EVAT role is required")
    return next(iter(present))


def can_read_project_data(role: Role) -> bool:
    return role in READ_ROLES


def can_write_project_data(role: Role) -> bool:
    return role in WRITE_ROLES


def can_manage_platform(role: Role) -> bool:
    return role == Role.PLATFORM_ADMIN


def can_read_audit_log(role: Role) -> bool:
    return role in AUDIT_READ_ROLES
