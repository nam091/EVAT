"""Stateless HMAC-SHA256 pre-flight confirm token (no Redis, no DB mapping table)."""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import time
from dataclasses import dataclass

MAX_TTL_SECONDS = 600


class ConfirmTokenError(Exception):
    pass


@dataclass(frozen=True)
class ConfirmClaims:
    tenant_id: str
    project_id: str
    actor_sub: str
    payload_sha256: str
    exp: int


def _b64encode(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _b64decode(value: str) -> bytes:
    padding = "=" * (-len(value) % 4)
    return base64.urlsafe_b64decode(value + padding)


def _sign(secret: str, body_b64: str) -> str:
    digest = hmac.new(secret.encode("utf-8"), body_b64.encode("ascii"), hashlib.sha256).digest()
    return _b64encode(digest)


def issue_confirm_token(
    secret: str,
    *,
    tenant_id: str,
    project_id: str,
    actor_sub: str,
    payload_sha256: str,
    ttl_seconds: int = MAX_TTL_SECONDS,
    now: float | None = None,
) -> str:
    ttl = max(1, min(int(ttl_seconds), MAX_TTL_SECONDS))
    exp = int(now if now is not None else time.time()) + ttl
    body = {
        "tenant_id": tenant_id,
        "project_id": project_id,
        "actor_sub": actor_sub,
        "payload_sha256": payload_sha256,
        "exp": exp,
    }
    body_b64 = _b64encode(json.dumps(body, sort_keys=True, separators=(",", ":")).encode("utf-8"))
    return f"{body_b64}.{_sign(secret, body_b64)}"


def verify_confirm_token(
    secret: str,
    token: str,
    *,
    tenant_id: str,
    project_id: str,
    actor_sub: str,
    now: float | None = None,
) -> ConfirmClaims:
    if not isinstance(token, str) or token.count(".") != 1:
        raise ConfirmTokenError("Malformed confirm token")
    body_b64, signature = token.split(".", 1)
    expected = _sign(secret, body_b64)
    if not hmac.compare_digest(signature, expected):
        raise ConfirmTokenError("Invalid confirm token signature")
    try:
        body = json.loads(_b64decode(body_b64).decode("utf-8"))
    except Exception as exc:  # noqa: BLE001 - malformed token payload
        raise ConfirmTokenError("Malformed confirm token payload") from exc
    if not isinstance(body, dict):
        raise ConfirmTokenError("Malformed confirm token payload")
    claims = ConfirmClaims(
        tenant_id=str(body.get("tenant_id", "")),
        project_id=str(body.get("project_id", "")),
        actor_sub=str(body.get("actor_sub", "")),
        payload_sha256=str(body.get("payload_sha256", "")),
        exp=int(body.get("exp", 0)),
    )
    current = int(now if now is not None else time.time())
    if claims.exp <= current:
        raise ConfirmTokenError("Confirm token expired")
    if claims.tenant_id != tenant_id or claims.project_id != project_id or claims.actor_sub != actor_sub:
        raise ConfirmTokenError("Confirm token scope mismatch")
    if len(claims.payload_sha256) != 64:
        raise ConfirmTokenError("Malformed confirm token payload hash")
    return claims
