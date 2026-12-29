from __future__ import annotations

import re

from app.engines.fingerprint import make_fingerprint
from app.engines.lifecycle import finding_fingerprint

HEX64 = re.compile(r"^[0-9a-f]{64}$")


def test_fingerprint_is_full_sha256_hex_never_truncated() -> None:
    fp = make_fingerprint("project-1", "svc-payment-gw", "R1")
    assert HEX64.match(fp)
    assert len(fp) == 64


def test_fingerprint_is_deterministic_and_normalized() -> None:
    assert make_fingerprint("Project-1", " SVC-Payment-GW ", "r1") == make_fingerprint("project-1", "svc-payment-gw", "R1")


def test_fingerprint_changes_with_any_part_or_order() -> None:
    base = make_fingerprint("p", "a", "b")
    assert make_fingerprint("p", "a", "c") != base
    assert make_fingerprint("p", "b", "a") != base
    assert make_fingerprint("p", "a", "b", "sub") != base


def test_finding_fingerprint_helper_is_full_length() -> None:
    fp = finding_fingerprint("project-1", "svc-auth", "R2", "sub-id")
    assert HEX64.match(fp)
    assert fp == make_fingerprint("project-1", "svc-auth", "R2", "sub-id")
