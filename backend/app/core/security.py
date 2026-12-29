from __future__ import annotations

import logging
import time
from dataclasses import dataclass, field
from typing import Any, Callable, Mapping

import httpx
import jwt
from jwt.algorithms import get_default_algorithms

from app.core.rbac import Role, RoleResolutionError, resolve_canonical_role

logger = logging.getLogger(__name__)

ALLOWED_ALGS = ("RS256", "RS384", "RS512", "ES256", "ES384")


class TokenError(Exception):
    pass


@dataclass(frozen=True)
class AuthenticatedUser:
    subject: str
    username: str
    email: str | None
    role: Role
    tenant_id: str
    project_ids: frozenset[str]
    claims: Mapping[str, Any] = field(default_factory=dict, repr=False)

    def project_scope(self) -> str:
        """Value for app.allowed_project_ids: '*' for VA_LEAD, CSV of assigned projects otherwise."""
        if self.role == Role.VA_LEAD:
            return "*"
        if self.role == Role.PLATFORM_ADMIN:
            return ""
        return ",".join(sorted(self.project_ids))


class JwksCache:
    def __init__(
        self,
        jwks_url: str,
        *,
        ttl_seconds: int = 300,
        fetcher: Callable[[str], dict] | None = None,
    ) -> None:
        self._url = jwks_url
        self._ttl = ttl_seconds
        self._fetcher = fetcher or self._http_fetch
        self._keys: dict[str, Any] = {}
        self._fetched_at: float = 0.0

    @staticmethod
    def _http_fetch(url: str) -> dict:
        response = httpx.get(url, timeout=5.0)
        response.raise_for_status()
        return response.json()

    def _refresh(self) -> None:
        data = self._fetcher(self._url)
        keys: dict[str, Any] = {}
        for jwk in data.get("keys", []):
            kid = jwk.get("kid")
            if not kid:
                continue
            try:
                keys[kid] = jwt.PyJWK.from_dict(jwk).key
            except Exception:  # pragma: no cover - malformed key in JWKS
                logger.warning("Skipping malformed JWK kid=%s", kid)
        self._keys = keys
        self._fetched_at = time.monotonic()

    def get_key(self, kid: str | None) -> Any | None:
        stale = (time.monotonic() - self._fetched_at) > self._ttl or not self._keys
        if stale:
            self._refresh()
        if kid is None:
            return next(iter(self._keys.values()), None)
        key = self._keys.get(kid)
        if key is None:
            self._refresh()
            key = self._keys.get(kid)
        return key


class KeycloakJwtVerifier:
    def __init__(
        self,
        *,
        issuer: str,
        audience: str,
        jwks_url: str | None = None,
        jwks_fetcher: Callable[[str], dict] | None = None,
        cache_ttl_seconds: int = 300,
        leeway_seconds: int = 30,
    ) -> None:
        self.issuer = issuer.rstrip("/")
        self.audience = audience
        self.leeway = leeway_seconds
        url = jwks_url or f"{self.issuer}/protocol/openid-connect/certs"
        self._jwks = JwksCache(url, ttl_seconds=cache_ttl_seconds, fetcher=jwks_fetcher)

    def verify(self, token: str) -> AuthenticatedUser:
        try:
            header = jwt.get_unverified_header(token)
        except jwt.PyJWTError as exc:
            raise TokenError("malformed token header") from exc
        alg = header.get("alg")
        if alg not in ALLOWED_ALGS or alg not in get_default_algorithms():
            raise TokenError(f"unsupported token algorithm: {alg}")
        key = self._jwks.get_key(header.get("kid"))
        if key is None:
            raise TokenError("no matching signing key in JWKS")
        try:
            claims = jwt.decode(
                token,
                key=key,
                algorithms=[alg],
                audience=self.audience,
                issuer=self.issuer,
                leeway=self.leeway,
                options={"require": ["exp", "iat", "iss", "sub"]},
            )
        except jwt.PyJWTError as exc:
            raise TokenError(f"token verification failed: {exc}") from exc

        tenant_id = claims.get("tenant_id")
        if not isinstance(tenant_id, str) or not tenant_id.strip():
            raise TokenError("token missing tenant_id claim")
        raw_projects = claims.get("project_ids") or []
        if not isinstance(raw_projects, list) or not all(isinstance(p, str) for p in raw_projects):
            raise TokenError("token project_ids claim must be a list of strings")
        realm_access = claims.get("realm_access") or {}
        realm_roles = realm_access.get("roles") or []
        try:
            role = resolve_canonical_role(realm_roles)
        except RoleResolutionError as exc:
            raise TokenError(str(exc)) from exc

        return AuthenticatedUser(
            subject=str(claims["sub"]),
            username=str(claims.get("preferred_username") or claims["sub"]),
            email=claims.get("email"),
            role=role,
            tenant_id=tenant_id.strip(),
            project_ids=frozenset(raw_projects),
            claims=claims,
        )
