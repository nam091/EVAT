from __future__ import annotations

import hashlib
from uuid import uuid4

import pytest
from sqlalchemy import text
from sqlalchemy.exc import DBAPIError

from tests.helpers import TENANT_A, seed_asset, seed_finding, seed_flow, seed_project


def test_asset_key_regex_and_uniqueness(admin_engine) -> None:
    pid = seed_project(admin_engine, TENANT_A, "P")
    for bad in ("Bad_Key", "has space", "UPPER", "việt-nam", ""):
        with pytest.raises(DBAPIError):
            with admin_engine.begin() as conn:
                conn.execute(
                    text("INSERT INTO assets (tenant_id, project_id, asset_key, owner_team, zone) VALUES (:t, :p, :k, 'x', 'APP')"),
                    {"t": TENANT_A, "p": pid, "k": bad},
                )
    seed_asset(admin_engine, TENANT_A, pid, "svc-payment-gw")
    with pytest.raises(DBAPIError):
        seed_asset(admin_engine, TENANT_A, pid, "svc-payment-gw")
    other = seed_project(admin_engine, TENANT_A, "P2")
    seed_asset(admin_engine, TENANT_A, other, "svc-payment-gw")


def test_exposure_flags_must_be_boolean_only(admin_engine) -> None:
    pid = seed_project(admin_engine, TENANT_A, "P")
    seed_asset(admin_engine, TENANT_A, pid, "svc-a", exposure_flags={"is_public_ingress": True, "has_custom_nginx_snippet": False})
    for bad in ({"is_public_ingress": "yes"}, {"is_public_ingress": 1}, {"nested": {"x": True}}):
        with pytest.raises(DBAPIError):
            seed_asset(admin_engine, TENANT_A, pid, f"svc-bad-{uuid4().hex[:6]}", exposure_flags=bad)


def test_flow_key_regex_endpoint_match_and_enums(admin_engine) -> None:
    pid = seed_project(admin_engine, TENANT_A, "P")
    seed_asset(admin_engine, TENANT_A, pid, "ext-user", zone="INTERNET")
    seed_asset(admin_engine, TENANT_A, pid, "svc-auth")
    seed_flow(admin_engine, TENANT_A, pid, "ext-user->svc-auth:https-login", auth_mode="PUBLIC_AUTH_ENDPOINT", op_type="WRITE")

    with pytest.raises(DBAPIError):
        seed_flow(admin_engine, TENANT_A, pid, "ext-user->svc-auth:https-login")  # duplicate flow_key
    with pytest.raises(DBAPIError):
        seed_flow(admin_engine, TENANT_A, pid, "ext-user->svc-auth:https-2", source="svc-auth", target="ext-user")  # mismatch
    with pytest.raises(DBAPIError):
        seed_flow(admin_engine, TENANT_A, pid, "ext-user->svc-auth:https-3", auth_mode="BASIC")
    with pytest.raises(DBAPIError):
        seed_flow(admin_engine, TENANT_A, pid, "ext-user->svc-auth:https-4", op_type="DELETE")
    with pytest.raises(DBAPIError):
        seed_flow(admin_engine, TENANT_A, pid, "ext-user->svc-auth:https-5", data_class=["SECRET"])
    with pytest.raises(DBAPIError):
        seed_flow(admin_engine, TENANT_A, pid, "ext-user->svc-auth:https-6", idempotency_implemented="MAYBE")
    with pytest.raises(DBAPIError):
        seed_flow(admin_engine, TENANT_A, pid, "ext-user->svc-missing:https", source="ext-user", target="svc-missing")


def test_finding_constraints(admin_engine) -> None:
    pid = seed_project(admin_engine, TENANT_A, "P")
    other = seed_project(admin_engine, TENANT_A, "P2")
    fp = hashlib.sha256(b"fp-1").hexdigest()
    seed_finding(admin_engine, TENANT_A, pid, fingerprint=fp)
    with pytest.raises(DBAPIError):
        seed_finding(admin_engine, TENANT_A, pid, fingerprint=fp)  # duplicate per project
    seed_finding(admin_engine, TENANT_A, other, fingerprint=fp)  # same fingerprint allowed in another project
    for bad_fp in ("abc123", "Z" * 64, "a" * 63, "a" * 65):
        with pytest.raises(DBAPIError):
            seed_finding(admin_engine, TENANT_A, pid, fingerprint=bad_fp)
    with pytest.raises(DBAPIError):
        seed_finding(admin_engine, TENANT_A, pid, severity="Urgent")
    with pytest.raises(DBAPIError):
        seed_finding(admin_engine, TENANT_A, pid, jira_tag="OTHER")
    with pytest.raises(DBAPIError):
        seed_finding(admin_engine, TENANT_A, pid, owner_type="TEAM")
    accept_sql = text(
        "INSERT INTO findings (finding_id, tenant_id, project_id, fingerprint, jira_tag, owner_type, owner_team, severity, disposition, title, "
        "risk_acceptance_review_date, external_approver_name, approval_reference) "
        "VALUES (:f, :t, :p, :fp, 'TM-Design', 'APP', 'Team', 'High', 'ACCEPT', 'accept row', :rd, :ap, :ref)"
    )
    for index, params in enumerate(
        [
            {"rd": None, "ap": "CISO", "ref": "BB-1"},
            {"rd": "2027-01-01", "ap": None, "ref": "BB-1"},
            {"rd": "2027-01-01", "ap": "CISO", "ref": None},
            {"rd": "2027-01-01", "ap": "   ", "ref": "BB-1"},
            {"rd": "2027-01-01", "ap": "CISO", "ref": "   "},
        ]
    ):
        with pytest.raises(DBAPIError):
            with admin_engine.begin() as conn:
                conn.execute(
                    accept_sql,
                    {"f": uuid4(), "t": TENANT_A, "p": pid, "fp": hashlib.sha256(f"fp-accept-{index}".encode()).hexdigest(), **params},
                )
    with admin_engine.begin() as conn:
        conn.execute(
            accept_sql,
            {"f": uuid4(), "t": TENANT_A, "p": pid, "fp": hashlib.sha256(b"fp-accept-ok").hexdigest(), "rd": "2027-01-01", "ap": "CISO", "ref": "BB-1"},
        )


def test_assumption_linked_finding_must_belong_to_same_project(admin_engine) -> None:
    pid = seed_project(admin_engine, TENANT_A, "P")
    other = seed_project(admin_engine, TENANT_A, "P2")
    finding_other = seed_finding(admin_engine, TENANT_A, other, title="other finding")
    with pytest.raises(DBAPIError):
        with admin_engine.begin() as conn:
            conn.execute(
                text(
                    "INSERT INTO assumptions (tenant_id, project_id, assumption, impact_if_wrong, verifier, owner, linked_finding_id) "
                    "VALUES (:t, :p, 'a', 'i', 'v', 'o', :f)"
                ),
                {"t": TENANT_A, "p": pid, "f": finding_other},
            )
