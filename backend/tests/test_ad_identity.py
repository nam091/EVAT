from __future__ import annotations

import hashlib
import io
import json
import zipfile
from uuid import uuid4

import pytest
from sqlalchemy import text
from sqlalchemy.exc import DBAPIError

from app.core.db import rls_session
from app.engines.ad_simulator import detect_hygiene_findings, simulate_ad, summarize_ad
from tests.conftest import auth
from tests.helpers import TENANT_A, TENANT_B, seed_asset, seed_project

API = "/api/v1"


def _sid(n: int) -> str:
    return f"S-1-5-21-1000-2000-3000-{n}"


def _bh_files() -> dict[str, bytes]:
    users = {
        "data": [
            {
                "ObjectIdentifier": _sid(1),
                "Properties": {
                    "name": "entry.user",
                    "domain": "corp.local",
                    "enabled": True,
                    "hasspn": True,
                    "dontreqpreauth": True,
                    "admincount": False,
                },
                "PrimaryGroupSID": _sid(10),
            },
            {
                "ObjectIdentifier": _sid(2),
                "Properties": {
                    "name": "it.user",
                    "domain": "corp.local",
                    "enabled": True,
                    "hasspn": False,
                },
                "PrimaryGroupSID": _sid(10),
            },
            {
                "ObjectIdentifier": _sid(3),
                "Properties": {
                    "name": "admin.user",
                    "domain": "corp.local",
                    "enabled": True,
                    "admincount": True,
                    "service_account": True,
                    "is_tier0": True,
                },
                "PrimaryGroupSID": _sid(11),
                "Aces": [{"PrincipalSID": _sid(2), "RightName": "ForceChangePassword"}],
            },
            {
                "ObjectIdentifier": _sid(4),
                "Properties": {
                    "name": "krbtgt",
                    "domain": "corp.local",
                    "enabled": False,
                    "is_tier0": True,
                    "admincount": True,
                },
            },
        ]
    }
    groups = {
        "data": [
            {
                "ObjectIdentifier": _sid(10),
                "Properties": {"name": "IT", "domain": "corp.local", "admincount": False},
                "Members": [_sid(1), _sid(2)],
            },
            {
                "ObjectIdentifier": _sid(11),
                "Properties": {"name": "Domain Admins", "domain": "corp.local", "admincount": True, "is_tier0": True},
                "Members": [_sid(3)],
            },
        ]
    }
    computers = {
        "data": [
            {
                "ObjectIdentifier": _sid(20),
                "Properties": {
                    "name": "WS-01",
                    "domain": "corp.local",
                    "enabled": True,
                    "os": "Windows 11",
                    "haslaps": False,
                },
                "Sessions": [_sid(3)],
                "LocalAdmins": [_sid(21)],
                "AllowedToDelegate": [_sid(23)],
            },
            {
                "ObjectIdentifier": _sid(21),
                "Properties": {
                    "name": "APP-SRV-01",
                    "domain": "corp.local",
                    "enabled": True,
                    "os": "Windows Server 2022",
                    "haslaps": False,
                    "unconstraineddelegation": True,
                },
                "LocalAdmins": [_sid(2), _sid(3)],
                "DcomUsers": [_sid(3)],
                "AllowedToDelegate": [_sid(22), _sid(24)],
            },
            {
                "ObjectIdentifier": _sid(22),
                "Properties": {
                    "name": "DC-01",
                    "domain": "corp.local",
                    "enabled": True,
                    "os": "Windows Server 2022",
                    "is_dc": True,
                    "is_tier0": True,
                },
                "LocalAdmins": [_sid(3)],
                "RemoteDesktopUsers": [_sid(3)],
                "PSRemoteUsers": [_sid(3)],
                "AllowedToAct": [_sid(3)],
            },
            {
                "ObjectIdentifier": _sid(23),
                "Properties": {
                    "name": "DC-02",
                    "domain": "corp.local",
                    "enabled": True,
                    "os": "Windows Server 2022",
                    "is_dc": True,
                    "is_tier0": True,
                },
            },
            {
                "ObjectIdentifier": _sid(24),
                "Properties": {
                    "name": "DC-03",
                    "domain": "corp.local",
                    "enabled": True,
                    "os": "Windows Server 2022",
                    "is_dc": True,
                    "is_tier0": True,
                },
            },
            {
                "ObjectIdentifier": _sid(25),
                "Properties": {
                    "name": "DC-04",
                    "domain": "corp.local",
                    "enabled": True,
                    "os": "Windows Server 2022",
                    "is_dc": True,
                    "is_tier0": True,
                },
                "RemoteDesktopUsers": [_sid(2), _sid(3)],
                "DcomUsers": [_sid(1), _sid(2)],
            },
        ]
    }
    domains = {
        "data": [
            {
                "ObjectIdentifier": _sid(30),
                "Properties": {"name": "corp.local", "domain": "corp.local", "is_tier0": True},
                "Aces": [
                    {"PrincipalSID": _sid(3), "RightName": "GetChanges"},
                    {"PrincipalSID": _sid(3), "RightName": "GetChangesAll"},
                ],
                "ChildObjects": [_sid(20), _sid(21), _sid(22)],
            }
        ]
    }
    # Additional ACL edges encoded on target records.
    users["data"][1]["Aces"] = [{"PrincipalSID": _sid(1), "RightName": "GenericAll"}]
    groups["data"][1]["Aces"] = [{"PrincipalSID": _sid(3), "RightName": "AddMember"}]
    computers["data"][2]["Aces"] = [{"PrincipalSID": _sid(3), "RightName": "WriteDacl"}]
    gpos = {
        "data": [
            {
                "ObjectIdentifier": _sid(40),
                "Properties": {"name": "GPO-IT", "domain": "corp.local", "gpcpath": "\\\\corp.local\\sysvol\\Policies\\{1}"},
                "Links": [_sid(30)],
            }
        ]
    }
    ous = {
        "data": [
            {
                "ObjectIdentifier": _sid(50),
                "Properties": {"name": "OU=IT,DC=corp,DC=local", "domain": "corp.local", "distinguishedname": "OU=IT,DC=corp,DC=local"},
                "ChildObjects": [_sid(20)],
            }
        ]
    }
    return {
        "users.json": json.dumps(users).encode(),
        "groups.json": json.dumps(groups).encode(),
        "computers.json": json.dumps(computers).encode(),
        "domains.json": json.dumps(domains).encode(),
        "gpos.json": json.dumps(gpos).encode(),
        "ous.json": json.dumps(ous).encode(),
    }


def _zip_bytes(files: dict[str, bytes]) -> bytes:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) as archive:
        for name, data in files.items():
            archive.writestr(name, data)
    return buffer.getvalue()


def _upload(client, token, pid, files: dict[str, bytes], *, zip_name: str | None = None):
    if zip_name:
        return client.post(
            f"{API}/projects/{pid}/ingest/ad",
            files={"files": (zip_name, _zip_bytes(files), "application/zip")},
            headers=auth(token),
        )
    multipart = [("files", (name, data, "application/json")) for name, data in files.items()]
    return client.post(f"{API}/projects/{pid}/ingest/ad", files=multipart, headers=auth(token))


def _seed_project(admin_engine, tenant=TENANT_A, name="AD Project"):
    return seed_project(admin_engine, tenant, name)


def test_bloodhound_ingest_idempotent_bridge_summary_and_audit(client, make_token, admin_engine, container) -> None:
    pid = _seed_project(admin_engine, name="AD Ingest")
    seed_asset(admin_engine, TENANT_A, pid, "ws-01", selectors={"fqdns": ["ws-01.corp.local"]})
    token = make_token("VA_LEAD", TENANT_A, [str(pid)])
    files = _bh_files()

    first = _upload(client, token, pid, files)
    assert first.status_code == 200, first.text
    body = first.json()
    assert body["files"] == 6
    assert body["principals"]["created"] == 15
    assert body["principals"]["total"] == 15
    assert body["relations"]["created"] > 0
    assert body["linked_assets"] == 1
    assert body["tier0"] >= 3
    assert body["by_kind"]["USER"] == 4
    assert body["by_kind"]["GROUP"] == 2
    assert body["by_kind"]["COMPUTER"] == 6

    with admin_engine.connect() as conn:
        linked = conn.execute(
            text("SELECT linked_asset_id FROM ad_principals WHERE project_id = :p AND object_id = :o"),
            {"p": pid, "o": _sid(20)},
        ).scalar()
        assert linked is not None
        counts = conn.execute(
            text("SELECT (SELECT count(*) FROM ad_principals WHERE project_id = :p), (SELECT count(*) FROM ad_relations WHERE project_id = :p)"),
            {"p": pid},
        ).one()
        assert counts[0] == 15
        assert counts[1] == body["relations"]["total"]

    second = _upload(client, token, pid, files)
    assert second.status_code == 200, second.text
    again = second.json()
    assert again["principals"]["created"] == 0
    assert again["principals"]["updated"] == 0
    assert again["principals"]["unchanged"] == 15
    assert again["relations"]["created"] == 0
    assert again["relations"]["updated"] == 0
    assert again["relations"]["total"] == body["relations"]["total"]
    with admin_engine.connect() as conn:
        counts2 = conn.execute(
            text("SELECT (SELECT count(*) FROM ad_principals WHERE project_id = :p), (SELECT count(*) FROM ad_relations WHERE project_id = :p)"),
            {"p": pid},
        ).one()
        assert counts2 == counts

    summary = client.get(f"{API}/projects/{pid}/ad/summary", headers=auth(token))
    assert summary.status_code == 200, summary.text
    data = summary.json()
    assert data["principals"]["total"] == 15
    assert data["principals"]["by_kind"] == {"COMPUTER": 6, "DOMAIN": 1, "GPO": 1, "GROUP": 2, "OU": 1, "USER": 4}
    assert data["principals"]["tier0"] >= 3
    assert data["relations"]["total"] == body["relations"]["total"]
    assert data["hygiene_findings"]["total"] > 0
    assert data["attack_paths"]["total"] > 0
    assert data["choke_points"]
    assert "graph" not in data

    graph_summary = client.get(f"{API}/projects/{pid}/ad/summary?include_graph=true", headers=auth(token)).json()
    assert len(graph_summary["graph"]["nodes"]) == 15
    assert len(graph_summary["graph"]["edges"]) == body["relations"]["total"]

    audit_path = container.settings.audit_file_path
    events = [json.loads(line) for line in open(audit_path, encoding="utf-8") if line.strip()]
    ingested = [event for event in events if event["event"]["event_type"] == "ad.ingested"]
    assert len(ingested) == 2
    assert ingested[-1]["event"]["metadata"]["principals_created"] == 0
    assert "payload" not in json.dumps(ingested[-1]["event"]["metadata"]).lower()


def test_bloodhound_zip_ingest_and_fuzz_returns_422(client, make_token, admin_engine, monkeypatch) -> None:
    pid = _seed_project(admin_engine, name="AD Fuzz")
    token = make_token("VA_LEAD", TENANT_A, [str(pid)])
    files = _bh_files()
    zipped = _upload(client, token, pid, files, zip_name="bloodhound.zip")
    assert zipped.status_code == 200, zipped.text
    assert zipped.json()["principals"]["created"] == 15

    bad_payloads = [
        ("empty.json", b""),
        ("bad.json", b"{not-json"),
        ("wrong.json", json.dumps({"data": "nope"}).encode()),
        ("missing-id.json", json.dumps({"data": [{"Properties": {"name": "x"}}]}).encode()),
        ("missing-props.json", json.dumps({"data": [{"ObjectIdentifier": _sid(99)}]}).encode()),
        ("empty-data.json", json.dumps({"data": []}).encode()),
        ("bad-kind.json", json.dumps({"data": [{"ObjectIdentifier": _sid(98), "kind": "ALIEN", "Properties": {"name": "x"}}]}).encode()),
        ("unknown-ext.txt", b"hello"),
    ]
    for name, data in bad_payloads:
        response = client.post(
            f"{API}/projects/{pid}/ingest/ad",
            files={"files": (name, data, "application/octet-stream")},
            headers=auth(token),
        )
        assert response.status_code == 422, f"{name} -> {response.status_code} {response.text}"

    traversal = io.BytesIO()
    with zipfile.ZipFile(traversal, "w") as archive:
        archive.writestr("../evil.json", json.dumps({"data": []}))
    response = client.post(
        f"{API}/projects/{pid}/ingest/ad",
        files={"files": ("traversal.zip", traversal.getvalue(), "application/zip")},
        headers=auth(token),
    )
    assert response.status_code == 422

    no_json = io.BytesIO()
    with zipfile.ZipFile(no_json, "w") as archive:
        archive.writestr("readme.txt", "not json")
    response = client.post(
        f"{API}/projects/{pid}/ingest/ad",
        files={"files": ("nojson.zip", no_json.getvalue(), "application/zip")},
        headers=auth(token),
    )
    assert response.status_code == 422

    monkeypatch.setattr("app.ingestors.ad_bloodhound.MAX_AD_UNCOMPRESSED_BYTES", 1024)
    monkeypatch.setattr("app.ingestors.ad_bloodhound.MAX_AD_JSON_BYTES", 1024)
    big = json.dumps({"data": [{"ObjectIdentifier": _sid(97), "Properties": {"name": "x" * 2000}}]}).encode()
    response = client.post(
        f"{API}/projects/{pid}/ingest/ad",
        files={"files": ("bomb.zip", _zip_bytes({"users.json": big}), "application/zip")},
        headers=auth(token),
    )
    assert response.status_code == 422

    response = client.post(
        f"{API}/projects/{pid}/ingest/ad",
        files={"files": ("bad.zip", b"not a zip", "application/zip")},
        headers=auth(token),
    )
    assert response.status_code == 422


def test_ad_api_rbac_and_rls_isolation(client, make_token, admin_engine) -> None:
    pid_a = _seed_project(admin_engine, TENANT_A, "AD RBAC A")
    pid_b = _seed_project(admin_engine, TENANT_B, "AD RBAC B")
    lead_a = make_token("VA_LEAD", TENANT_A, [str(pid_a)])
    engineer_a = make_token("VA_ENGINEER", TENANT_A, [str(pid_a)])
    dev_a = make_token("DEV_INFRA", TENANT_A, [str(pid_a)])
    admin = make_token("PLATFORM_ADMIN", TENANT_A, [])
    lead_b = make_token("VA_LEAD", TENANT_B, [str(pid_b)])

    for token in (lead_a, engineer_a):
        response = _upload(client, token, pid_a, _bh_files())
        assert response.status_code == 200, response.text
    assert _upload(client, dev_a, pid_a, _bh_files()).status_code == 403
    assert _upload(client, admin, pid_a, _bh_files()).status_code == 403
    assert client.get(f"{API}/projects/{pid_a}/ad/summary", headers=auth(admin)).status_code == 403
    assert client.post(f"{API}/projects/{pid_a}/ad/simulate", json={}, headers=auth(admin)).status_code == 403
    assert client.get(f"{API}/projects/{pid_a}/ad/summary", headers=auth(dev_a)).status_code == 200
    assert client.post(f"{API}/projects/{pid_a}/ad/simulate", json={}, headers=auth(dev_a)).status_code == 200
    assert client.get(f"{API}/projects/{pid_a}/ad/summary", headers=auth(lead_b)).status_code == 404
    assert _upload(client, lead_b, pid_a, _bh_files()).status_code == 404

    # Cross-tenant RLS isolation at DB layer.
    with rls_session(tenant_id=TENANT_A, role="VA_LEAD", project_scope="", subject="user-va_lead") as session:
        assert session.execute(text("SELECT count(*) FROM ad_principals WHERE project_id = :p"), {"p": pid_b}).scalar() == 0
        assert session.execute(text("SELECT count(*) FROM ad_relations WHERE project_id = :p"), {"p": pid_b}).scalar() == 0
        assert session.execute(text("UPDATE ad_principals SET name = 'pwned' WHERE project_id = :p"), {"p": pid_b}).rowcount == 0
        assert session.execute(text("DELETE FROM ad_relations WHERE project_id = :p"), {"p": pid_b}).rowcount == 0
    with pytest.raises(DBAPIError):
        with rls_session(tenant_id=TENANT_A, role="VA_LEAD", project_scope="", subject="user-va_lead") as session:
            session.execute(
                text(
                    "INSERT INTO ad_principals (tenant_id, project_id, object_id, kind, name) "
                    "VALUES (:t, :p, 'S-1-5-21-EVIL', 'USER', 'evil')"
                ),
                {"t": TENANT_B, "p": pid_b},
            )
    with rls_session(tenant_id=TENANT_A, role="DEV_INFRA", project_scope=str(pid_a), subject="user-dev") as session:
        assert session.execute(text("SELECT count(*) FROM ad_principals WHERE project_id = :p"), {"p": pid_a}).scalar() == 15
        assert session.execute(text("UPDATE ad_principals SET name = 'hacked' WHERE project_id = :p"), {"p": pid_a}).rowcount == 0
        with pytest.raises(DBAPIError):
            with session.begin_nested():
                session.execute(
                    text(
                        "INSERT INTO ad_principals (tenant_id, project_id, object_id, kind, name) "
                        "VALUES (:t, :p, 'S-1-5-21-DEV', 'USER', 'dev')"
                    ),
                    {"t": TENANT_A, "p": pid_a},
                )
    with rls_session(tenant_id=TENANT_A, role="PLATFORM_ADMIN", project_scope="*") as session:
        assert session.execute(text("SELECT count(*) FROM ad_principals")).scalar() == 0
        assert session.execute(text("SELECT count(*) FROM ad_relations")).scalar() == 0


def test_ad_simulate_control_flip_and_no_db_mutation(client, make_token, admin_engine, container) -> None:
    pid = _seed_project(admin_engine, name="AD Simulate")
    token = make_token("VA_LEAD", TENANT_A, [str(pid)])
    assert _upload(client, token, pid, _bh_files()).status_code == 200

    def db_snapshot():
        with admin_engine.connect() as conn:
            principals = conn.execute(
                text("SELECT md5(coalesce(string_agg(row_to_json(t)::text, '|' ORDER BY row_to_json(t)::text), '')) FROM ad_principals t WHERE project_id = :p"),
                {"p": pid},
            ).scalar()
            relations = conn.execute(
                text("SELECT md5(coalesce(string_agg(row_to_json(t)::text, '|' ORDER BY row_to_json(t)::text), '')) FROM ad_relations t WHERE project_id = :p"),
                {"p": pid},
            ).scalar()
        return principals, relations

    before = db_snapshot()
    baseline = client.post(f"{API}/projects/{pid}/ad/simulate", json={}, headers=auth(token))
    assert baseline.status_code == 200, baseline.text
    base = baseline.json()
    assert base["summary"]["paths_total"] > 0
    assert base["summary"]["exploited"] == base["summary"]["paths_total"]
    assert base["summary"]["blocked"] == 0
    assert base["summary"]["detected"] == 0
    assert all(path["status"] == "EXPLOITED" for path in base["paths"])
    assert base["choke_points"]
    assert any(item["rule_id"] == "AD-DCSYNC" for item in base["hygiene_findings"])
    assert any(item["rule_id"] == "AD-KERBEROAST" for item in base["hygiene_findings"])
    assert any(item["rule_id"] == "AD-ASREP_ROASTING" for item in base["hygiene_findings"])
    assert any(item["rule_id"] == "AD-UNCONSTRAINED_DELEGATION" for item in base["hygiene_findings"])
    assert any(item["rule_id"] == "AD-RISKY_ACL" for item in base["hygiene_findings"])
    assert any(item["rule_id"] == "AD-TIER0_SESSION" for item in base["hygiene_findings"])
    assert any(item["rule_id"] == "AD-ADMINTO_NO_LAPS" for item in base["hygiene_findings"])
    assert any(item["rule_id"] in {"AD-DELEGATION_ABUSE", "AD-RBCD"} for item in base["hygiene_findings"])

    for control in ("LAPS", "PAM_TIERING", "MFA", "EDR", "PROTECTED_USERS", "REVOKE_RISKY_ACL"):
        response = client.post(
            f"{API}/projects/{pid}/ad/simulate",
            json={"what_if_overrides": {control: True}},
            headers=auth(token),
        )
        assert response.status_code == 200, response.text
        body = response.json()
        assert body["summary"]["blocked"] > 0, control
        assert any(path["status"] == "BLOCKED" and path["blocked_by"] for path in body["paths"]), control
        blocked_paths = [path for path in body["paths"] if path["status"] == "BLOCKED"]
        assert all(path["blocked_at_step"] is not None for path in blocked_paths)
        assert all(path["steps"][path["blocked_at_step"]]["status"] == "BLOCKED" for path in blocked_paths)

    siem = client.post(
        f"{API}/projects/{pid}/ad/simulate",
        json={"what_if_overrides": {"SIEM": True}},
        headers=auth(token),
    )
    assert siem.status_code == 200, siem.text
    siem_body = siem.json()
    assert siem_body["summary"]["blocked"] == 0
    assert siem_body["summary"]["exploited"] == siem_body["summary"]["paths_total"]
    assert siem_body["summary"]["detected"] == siem_body["summary"]["paths_total"]
    assert all(path["status"] == "EXPLOITED" and path["detection_status"] == "DETECTED" and path["alerted"] for path in siem_body["paths"])

    after = db_snapshot()
    assert after == before

    events = [json.loads(line) for line in open(container.settings.audit_file_path, encoding="utf-8") if line.strip()]
    simulated = [event for event in events if event["event"]["event_type"] == "ad.simulated"]
    assert simulated
    assert "payload" not in json.dumps(simulated[-1]["event"]["metadata"]).lower()

    invalid = client.post(
        f"{API}/projects/{pid}/ad/simulate",
        json={"what_if_overrides": {"UNKNOWN": True}},
        headers=auth(token),
    )
    assert invalid.status_code == 422
    unknown_entry = client.post(
        f"{API}/projects/{pid}/ad/simulate",
        json={"entry_object_ids": ["S-1-5-21-MISSING"]},
        headers=auth(token),
    )
    assert unknown_entry.status_code == 422


def test_ad_engine_deterministic_and_control_flip_direct() -> None:
    principals = [
        {"object_id": "u1", "kind": "USER", "name": "u1", "enabled": True, "properties": {"has_spn": True}},
        {"object_id": "u2", "kind": "USER", "name": "u2", "enabled": True, "properties": {}},
        {"object_id": "g1", "kind": "GROUP", "name": "g1", "is_tier0": True, "properties": {"admin_count": True}},
        {"object_id": "c1", "kind": "COMPUTER", "name": "c1", "properties": {"haslaps": False}},
        {"object_id": "dc1", "kind": "COMPUTER", "name": "dc1", "is_tier0": True, "properties": {"is_dc": True}},
    ]
    relations = [
        {"source_object_id": "u1", "target_object_id": "u2", "edge_type": "GenericAll", "is_acl": True},
        {"source_object_id": "u2", "target_object_id": "g1", "edge_type": "AddMember", "is_acl": True},
        {"source_object_id": "u2", "target_object_id": "c1", "edge_type": "AdminTo", "is_acl": False},
        {"source_object_id": "c1", "target_object_id": "dc1", "edge_type": "CanRDP", "is_acl": False},
    ]
    first = simulate_ad(principals, relations)
    second = simulate_ad(principals, relations)
    assert first == second
    assert first["summary"]["paths_total"] >= 1
    assert first["summary"]["exploited"] == first["summary"]["paths_total"]
    blocked = simulate_ad(principals, relations, what_if_overrides={"REVOKE_RISKY_ACL": True})
    assert blocked["summary"]["blocked"] > 0
    assert any(path["blocked_by"] == ["REVOKE_RISKY_ACL"] for path in blocked["paths"])
    summary = summarize_ad(principals, relations)
    assert summary["attack_paths"]["total"] == first["summary"]["paths_total"]
    findings = detect_hygiene_findings(
        {p["object_id"]: {**p, "is_tier0": bool(p.get("is_tier0")), "enabled": p.get("enabled", True), "properties": p.get("properties", {})} for p in principals},
        relations,
    )
    assert any(item["rule_id"] == "AD-KERBEROAST" for item in findings)


def _ce_fixture_files() -> dict[str, bytes]:
    domain_sid = "S-1-5-21-9000-9001-9002-500"
    user_sid = "S-1-5-21-9000-9001-9002-1101"
    computer_sid = "S-1-5-21-9000-9001-9002-2101"
    group_sid = "S-1-5-21-9000-9001-9002-3101"
    gpo_guid = "{11111111-1111-4111-8111-111111111111}"
    ou_guid = "{22222222-2222-4222-8222-222222222222}"
    users = {
        "data": [
            {
                "ObjectIdentifier": user_sid,
                "Properties": {
                    "name": "ce.user",
                    "domain": "ce.local",
                    "enabled": True,
                    "samaccountname": "ce.user",
                },
                "PrimaryGroupSID": group_sid,
            }
        ]
    }
    groups = {
        "data": [
            {
                "ObjectIdentifier": group_sid,
                "Properties": {"name": "CE Group", "domain": "ce.local", "admincount": False},
                "Members": [user_sid],
            }
        ]
    }
    computers = {
        "data": [
            {
                "ObjectIdentifier": computer_sid,
                "Properties": {
                    "name": "CE-WS-01",
                    "domain": "ce.local",
                    "enabled": True,
                    "os": "Windows 11",
                    "haslaps": False,
                },
                "Sessions": [user_sid],
                "Aces": [
                    {
                        "PrincipalSID": user_sid,
                        "RightName": "GenericAll",
                        "IsInherited": True,
                    }
                ],
            }
        ]
    }
    domains = {
        "data": [
            {
                "ObjectIdentifier": domain_sid,
                "Properties": {"name": "ce.local", "domain": "ce.local", "is_tier0": True},
                "ChildObjects": [{"GUID": ou_guid}, {"GUID": computer_sid}],
            }
        ]
    }
    ous = {
        "data": [
            {
                "ObjectIdentifier": ou_guid,
                "Properties": {
                    "name": "OU=CE,DC=ce,DC=local",
                    "domain": "ce.local",
                    "distinguishedname": "OU=CE,DC=ce,DC=local",
                },
                "ChildObjects": [{"GUID": computer_sid}],
            }
        ]
    }
    gpos = {
        "data": [
            {
                "ObjectIdentifier": gpo_guid,
                "Properties": {
                    "name": "CE Policy",
                    "domain": "ce.local",
                    "gpcpath": "\\\\ce.local\\sysvol\\Policies\\{CE}",
                },
                "Links": [{"GUID": ou_guid}],
            }
        ]
    }
    return {
        "users.json": json.dumps(users).encode(),
        "groups.json": json.dumps(groups).encode(),
        "computers.json": json.dumps(computers).encode(),
        "domains.json": json.dumps(domains).encode(),
        "ous.json": json.dumps(ous).encode(),
        "gpos.json": json.dumps(gpos).encode(),
    }


def test_bloodhound_ce_fixture_guid_inherited_and_has_session_direction(client, make_token, admin_engine) -> None:
    pid = _seed_project(admin_engine, name="AD CE Fixture")
    token = make_token("VA_LEAD", TENANT_A, [str(pid)])
    response = _upload(client, token, pid, _ce_fixture_files())
    assert response.status_code == 200, response.text
    graph = client.get(f"{API}/projects/{pid}/ad/summary?include_graph=true", headers=auth(token)).json()["graph"]
    edges = {(edge["source_object_id"], edge["target_object_id"], edge["edge_type"]): edge for edge in graph["edges"]}
    user_sid = "S-1-5-21-9000-9001-9002-1101"
    computer_sid = "S-1-5-21-9000-9001-9002-2101"
    domain_sid = "S-1-5-21-9000-9001-9002-500"
    gpo_guid = "{11111111-1111-4111-8111-111111111111}"
    ou_guid = "{22222222-2222-4222-8222-222222222222}"
    assert (computer_sid, user_sid, "HasSession") in edges
    assert (user_sid, computer_sid, "HasSession") not in edges
    assert (domain_sid, ou_guid, "Contains") in edges
    assert (ou_guid, computer_sid, "Contains") in edges
    assert (gpo_guid, ou_guid, "GpLink") in edges
    inherited = edges[(user_sid, computer_sid, "GenericAll")]["properties"]
    assert inherited.get("inherited") is True


def test_dcsync_requires_pair_or_broad_acl_and_bfs_stops_at_tier0() -> None:
    principals = [
        {"object_id": "u1", "kind": "USER", "name": "u1", "enabled": True, "properties": {}},
        {"object_id": "d1", "kind": "DOMAIN", "name": "corp.local", "is_tier0": True, "properties": {}},
        {"object_id": "a1", "kind": "USER", "name": "a1", "enabled": True, "is_tier0": True, "properties": {}},
        {"object_id": "c1", "kind": "COMPUTER", "name": "c1", "enabled": True, "properties": {}},
        {"object_id": "dc1", "kind": "COMPUTER", "name": "dc1", "enabled": True, "is_tier0": True, "properties": {"is_dc": True}},
    ]
    single = [{"source_object_id": "u1", "target_object_id": "d1", "edge_type": "GetChanges", "is_acl": True}]
    single_result = simulate_ad(principals, single)
    assert single_result["summary"]["paths_total"] == 0
    assert not any(item["rule_id"] == "AD-DCSYNC" for item in single_result["hygiene_findings"])
    pair = [
        {"source_object_id": "u1", "target_object_id": "d1", "edge_type": "GetChanges", "is_acl": True},
        {"source_object_id": "u1", "target_object_id": "d1", "edge_type": "GetChangesAll", "is_acl": True},
    ]
    pair_result = simulate_ad(principals, pair)
    assert any(path["target_object_id"] == "d1" for path in pair_result["paths"])
    assert any(item["rule_id"] == "AD-DCSYNC" for item in pair_result["hygiene_findings"])
    broad = [{"source_object_id": "u1", "target_object_id": "d1", "edge_type": "GenericAll", "is_acl": True}]
    broad_result = simulate_ad(principals, broad)
    assert any(path["target_object_id"] == "d1" for path in broad_result["paths"])
    assert any(item["rule_id"] == "AD-DCSYNC" for item in broad_result["hygiene_findings"])

    stop_relations = [
        {"source_object_id": "u1", "target_object_id": "a1", "edge_type": "ForceChangePassword", "is_acl": True},
        {"source_object_id": "a1", "target_object_id": "c1", "edge_type": "AdminTo", "is_acl": False},
        {"source_object_id": "c1", "target_object_id": "dc1", "edge_type": "CanRDP", "is_acl": False},
    ]
    stop_result = simulate_ad(principals, stop_relations)
    assert any(path["target_object_id"] == "a1" for path in stop_result["paths"])
    assert not any(path["target_object_id"] == "dc1" for path in stop_result["paths"])
    assert all(
        not any(node in {"a1"} for node in path["nodes"][:-1])
        for path in stop_result["paths"]
    )


def test_laps_blocks_only_computer_admin_to_and_pam_blocks_cross_tier() -> None:
    principals = [
        {"object_id": "u1", "kind": "USER", "name": "u1", "enabled": True, "properties": {}},
        {"object_id": "u2", "kind": "USER", "name": "u2", "enabled": True, "properties": {}},
        {"object_id": "u3", "kind": "USER", "name": "u3", "enabled": True, "properties": {}},
        {"object_id": "g1", "kind": "GROUP", "name": "g1", "enabled": True, "properties": {}},
        {"object_id": "c1", "kind": "COMPUTER", "name": "c1", "enabled": True, "properties": {"laps_enabled": False}},
        {"object_id": "c2", "kind": "COMPUTER", "name": "c2", "enabled": True, "properties": {"laps_enabled": False}},
        {"object_id": "dc1", "kind": "COMPUTER", "name": "dc1", "enabled": True, "is_tier0": True, "properties": {"is_dc": True}},
        {"object_id": "a1", "kind": "USER", "name": "a1", "enabled": True, "is_tier0": True, "properties": {}},
    ]
    relations = [
        {"source_object_id": "u1", "target_object_id": "g1", "edge_type": "GenericAll", "is_acl": True},
        {"source_object_id": "g1", "target_object_id": "c2", "edge_type": "AdminTo", "is_acl": False},
        {"source_object_id": "c2", "target_object_id": "dc1", "edge_type": "CanRDP", "is_acl": False},
        {"source_object_id": "u2", "target_object_id": "c1", "edge_type": "GenericAll", "is_acl": True},
        {"source_object_id": "c1", "target_object_id": "c2", "edge_type": "AdminTo", "is_acl": False},
        {"source_object_id": "u3", "target_object_id": "a1", "edge_type": "ForceChangePassword", "is_acl": True},
        {"source_object_id": "c1", "target_object_id": "a1", "edge_type": "HasSession", "is_acl": False},
    ]
    laps = simulate_ad(principals, relations, what_if_overrides={"LAPS": True})
    blocked = [path for path in laps["paths"] if path["status"] == "BLOCKED"]
    exploited = [path for path in laps["paths"] if path["status"] == "EXPLOITED"]
    assert blocked
    assert exploited
    assert all(path["blocked_by"] == ["LAPS"] for path in blocked)
    assert all(
        path["steps"][path["blocked_at_step"]]["source_object_id"] == "c1"
        and path["steps"][path["blocked_at_step"]]["target_object_id"] == "c2"
        for path in blocked
    )
    assert any(
        path["entry_object_id"] == "u1"
        and path["target_object_id"] == "dc1"
        and path["status"] == "EXPLOITED"
        for path in exploited
    )
    pam = simulate_ad(principals, relations, what_if_overrides={"PAM_TIERING": True})
    pam_blocked = [path for path in pam["paths"] if path["status"] == "BLOCKED"]
    assert pam_blocked
    assert all("PAM_TIERING" in path["blocked_by"] for path in pam_blocked)
    assert any(
        path["steps"][path["blocked_at_step"]]["edge_type"] == "ForceChangePassword"
        for path in pam_blocked
    )
    assert any(
        path["steps"][path["blocked_at_step"]]["edge_type"] == "HasSession"
        for path in pam_blocked
    )
