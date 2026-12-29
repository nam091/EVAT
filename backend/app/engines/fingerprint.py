"""Immutable finding fingerprints: full 64-hex SHA-256 (never truncated)."""
from __future__ import annotations

import hashlib


def make_fingerprint(*parts: str) -> str:
    """SHA-256 over normalized parts joined by '|' -> 64 lowercase hex characters.

    Matches the findings.fingerprint CHECK constraint (^[0-9a-f]{64}$).
    """
    joined = "|".join(str(p).strip().lower() for p in parts)
    return hashlib.sha256(joined.encode("utf-8")).hexdigest()
