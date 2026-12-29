from __future__ import annotations

import pytest

from app.core.rbac import Role, RoleResolutionError, resolve_canonical_role
from app.core.security import KeycloakJwtVerifier, TokenError
from tests.conftest import TEST_AUDIENCE, TEST_ISSUER, TEST_KID


def _verifier(rsa_keys, calls: list[str] | None = None) -> KeycloakJwtVerifier:
    def fetcher(url: str) -> dict:
        if calls is not None:
            calls.append(url)
        return rsa_keys["jwks"]

    return KeycloakJwtVerifier(issuer=TEST_ISSUER, audience=TEST_AUDIENCE, jwks_fetcher=fetcher)


def test_valid_token_maps_claims_to_authenticated_user(rsa_keys, make_token) -> None:
    verifier = _verifier(rsa_keys)
    token = make_token("VA_ENGINEER", "tenant-x", ["p-1", "p-2"], username="engineer1")
    user = verifier.verify(token)
    assert user.role == Role.VA_ENGINEER
    assert user.tenant_id == "tenant-x"
    assert user.project_ids == frozenset({"p-1", "p-2"})
    assert user.username == "engineer1"
    assert user.project_scope() == "p-1,p-2"


def test_project_scope_rules(rsa_keys, make_token) -> None:
    verifier = _verifier(rsa_keys)
    lead = verifier.verify(make_token("VA_LEAD", "tenant-x", []))
    assert lead.project_scope() == "*"
    admin = verifier.verify(make_token("PLATFORM_ADMIN", "tenant-x", ["p-1"]))
    assert admin.project_scope() == ""
    dev = verifier.verify(make_token("DEV_INFRA", "tenant-x", ["p-9"]))
    assert dev.project_scope() == "p-9"
    engineer = verifier.verify(make_token("VA_ENGINEER", "tenant-x", ["p-1", "p-2"]))
    assert engineer.project_scope() == "p-1,p-2"


def test_four_roles_resolve_and_multi_role_tokens_are_rejected() -> None:
    assert resolve_canonical_role(["VA_LEAD"]) == Role.VA_LEAD
    assert resolve_canonical_role(["VA_ENGINEER"]) == Role.VA_ENGINEER
    assert resolve_canonical_role(["ignored-role", "DEV_INFRA"]) == Role.DEV_INFRA
    assert resolve_canonical_role(["PLATFORM_ADMIN"]) == Role.PLATFORM_ADMIN
    # Strict SoD: any token carrying more than one canonical role is rejected.
    for roles in (
        ["VA_LEAD", "VA_ENGINEER"],
        ["VA_LEAD", "PLATFORM_ADMIN"],
        ["VA_ENGINEER", "DEV_INFRA"],
        ["VA_LEAD", "VA_ENGINEER", "DEV_INFRA"],
    ):
        with pytest.raises(RoleResolutionError):
            resolve_canonical_role(roles)
    # Legacy roles from the 5-role model are no longer canonical.
    for legacy in ("SAC_LEAD", "SAC_ENGINEER", "RISK_OWNER", "SECURITY_AUDITOR"):
        with pytest.raises(RoleResolutionError):
            resolve_canonical_role([legacy])
    with pytest.raises(RoleResolutionError):
        resolve_canonical_role(["viewer"])


def test_invalid_tokens_are_rejected(rsa_keys, other_rsa_keys, make_token) -> None:
    verifier = _verifier(rsa_keys)
    cases = {
        "expired": make_token("VA_LEAD", exp_delta=-3600),
        "wrong_issuer": make_token("VA_LEAD", issuer="https://evil.example/realms/sac-tm"),
        "wrong_audience": make_token("VA_LEAD", audience="another-api"),
        "wrong_key": make_token("VA_LEAD", private_pem=other_rsa_keys["private_pem"]),
        "unknown_kid": make_token("VA_LEAD", kid="missing-kid"),
        "no_role": make_token(None, roles=[]),
        "ambiguous": make_token(None, roles=["VA_LEAD", "VA_ENGINEER"]),
        "legacy_role": make_token("SAC_LEAD"),
        "missing_tenant": make_token("VA_LEAD", extra={"tenant_id": None}),
        "bad_project_ids": make_token("VA_LEAD", extra={"project_ids": "p-1"}),
    }
    for label, token in cases.items():
        with pytest.raises(TokenError):
            verifier.verify(token)
    with pytest.raises(TokenError):
        verifier.verify("not-a-jwt")


def test_jwks_is_cached_and_refreshed_for_unknown_kid(rsa_keys, make_token) -> None:
    calls: list[str] = []
    verifier = _verifier(rsa_keys, calls)
    token = make_token("VA_LEAD", "tenant-x", ["p-1"])
    for _ in range(3):
        verifier.verify(token)
    assert len(calls) == 1
    assert calls[0] == f"{TEST_ISSUER}/protocol/openid-connect/certs"
    with pytest.raises(TokenError):
        verifier.verify(make_token("VA_LEAD", kid="rotated-kid"))
    assert len(calls) == 2
