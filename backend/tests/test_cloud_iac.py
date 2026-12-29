from __future__ import annotations

import hashlib
import io
import json
import zipfile
from pathlib import Path

import pytest
from sqlalchemy import text

from app.engines.cloud_simulator import CLOUD_CONTROLS, detect_posture_findings, simulate_cloud, summarize_cloud
from app.ingestors.cloud_terraform import CloudIngestError, parse_cloud_files
from tests.conftest import auth
from tests.helpers import TENANT_A, TENANT_B, seed_asset, seed_project

API = "/api/v1"
FIXTURES = Path(__file__).resolve().parent / "fixtures" / "cloud"
PLAN = (FIXTURES / "terragoat_plan.json").read_bytes()
STATE = (FIXTURES / "terragoat_state.json").read_bytes()
BLIND_PLAN = (FIXTURES / "terragoat_plan_blind.json").read_bytes()
MANIFEST = json.loads((FIXTURES / "manifest.json").read_text(encoding="utf-8"))


def _zip_bytes(files: dict[str, bytes]) -> bytes:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) as archive:
        for name, data in files.items():
            archive.writestr(name, data)
    return buffer.getvalue()


def _upload(client, token, pid, files: dict[str, bytes], *, zip_name: str | None = None):
    if zip_name:
        return client.post(
            f"{API}/projects/{pid}/ingest/cloud",
            files={"files": (zip_name, _zip_bytes(files), "application/zip")},
            headers=auth(token),
        )
    multipart = [("files", (name, data, "application/json")) for name, data in files.items()]
    return client.post(f"{API}/projects/{pid}/ingest/cloud", files=multipart, headers=auth(token))


def _cloud_db_hash(engine, pid) -> str:
    with engine.connect() as conn:
        resources = conn.execute(
            text(
                "SELECT address, provider, resource_type, name, category, is_public, is_crown_jewel, properties::text, linked_asset_id "
                "FROM cloud_resources WHERE project_id = :p ORDER BY address"
            ),
            {"p": pid},
        ).all()
        relations = conn.execute(
            text(
                "SELECT source_address, target_address, edge_type, properties::text "
                "FROM cloud_relations WHERE project_id = :p ORDER BY source_address, target_address, edge_type"
            ),
            {"p": pid},
        ).all()
    blob = json.dumps({"resources": [list(row) for row in resources], "relations": [list(row) for row in relations]}, default=str, sort_keys=True)
    return hashlib.sha256(blob.encode("utf-8")).hexdigest()


def _canonical_summary(summary: dict) -> dict:
    return {
        "resources": {
            key: summary["resources"][key]
            for key in ("total", "by_provider", "by_category", "public", "crown_jewels", "synthetic")
        },
        "relations": summary["relations"],
        "posture_findings": {
            key: summary["posture_findings"][key] for key in ("total", "by_severity", "by_rule")
        },
        "attack_paths": summary["attack_paths"],
        "choke_points": sorted(
            [
                {
                    key: point.get(key)
                    for key in ("kind", "resource_category", "provider", "is_crown_jewel", "is_public", "edge_type", "path_count")
                }
                for point in summary["choke_points"]
            ],
            key=lambda item: json.dumps(item, sort_keys=True),
        ),
    }


def _canonical_simulation(sim: dict) -> dict:
    return {
        "summary": sim["summary"],
        "paths": sorted(
            [
                {
                    "length": path["length"],
                    "status": path["status"],
                    "blocked_at_step": path["blocked_at_step"],
                    "blocked_by": path["blocked_by"],
                    "detection_status": path["detection_status"],
                    "steps": [
                        (step["edge_type"], step["status"], step["blocked_by"], step["detected_by"])
                        for step in path["steps"]
                    ],
                }
                for path in sim["paths"]
            ],
            key=lambda item: json.dumps(item, sort_keys=True),
        ),
        "choke_points": sorted(
            [
                {
                    key: point.get(key)
                    for key in ("kind", "resource_category", "provider", "is_crown_jewel", "is_public", "edge_type", "path_count")
                }
                for point in sim["choke_points"]
            ],
            key=lambda item: json.dumps(item, sort_keys=True),
        ),
    }


def test_cloud_ingest_idempotent_bridge_summary_and_audit(client, make_token, admin_engine, container) -> None:
    pid = seed_project(admin_engine, TENANT_A, "Cloud Ingest")
    asset_id = seed_asset(
        admin_engine,
        TENANT_A,
        pid,
        "cloud-bucket",
        selectors={"hostnames": ["123456789012-acme-dev-data"]},
    )
    token = make_token("VA_LEAD", TENANT_A, [str(pid)])

    first = _upload(client, token, pid, {"terragoat_plan.json": PLAN})
    assert first.status_code == 200, first.text
    body = first.json()
    assert body["files"] == 1
    assert body["records"] == 123
    assert body["resources"]["created"] == 101
    assert body["resources"]["total"] == 101
    assert body["relations"]["created"] == 119
    assert body["relations"]["total"] == 119
    assert body["merged_companions"] == 22
    assert body["secret_fields"] == 26
    assert body["linked_assets"] == 1
    assert body["public"] == 12
    assert body["crown_jewels"] == 46
    assert body["by_provider"] == {"AWS": 53, "AZURE": 38, "GCP": 10}
    assert body["by_category"]["DATABASE"] == 26
    assert body["by_category"]["STORAGE"] == 14

    with admin_engine.connect() as conn:
        counts = conn.execute(
            text(
                "SELECT (SELECT count(*) FROM cloud_resources WHERE project_id = :p), "
                "(SELECT count(*) FROM cloud_relations WHERE project_id = :p)"
            ),
            {"p": pid},
        ).one()
        assert counts[0] == 102
        assert counts[1] == 119
        linked = conn.execute(
            text("SELECT linked_asset_id FROM cloud_resources WHERE project_id = :p AND address = 'aws_s3_bucket.data'"),
            {"p": pid},
        ).scalar()
        assert linked == asset_id
        raw_properties = "\n".join(
            row[0]
            for row in conn.execute(
                text("SELECT properties::text FROM cloud_resources WHERE project_id = :p"),
                {"p": pid},
            ).all()
        )
        for secret in ("Aa1234321Bb", "Aa12345678", "AdminPassword123!", "wJalrXUtnFEMI", "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"):
            assert secret not in raw_properties
        assert "_secret_fields" in raw_properties
        assert "_has_inline_secret" in raw_properties

    second = _upload(client, token, pid, {"terragoat_plan.json": PLAN})
    assert second.status_code == 200, second.text
    again = second.json()
    assert again["resources"]["created"] == 0
    assert again["resources"]["updated"] == 0
    assert again["resources"]["unchanged"] == 101
    assert again["relations"]["created"] == 0
    assert again["relations"]["updated"] == 0
    assert again["relations"]["unchanged"] == 119

    summary = client.get(f"{API}/projects/{pid}/cloud/summary", headers=auth(token))
    assert summary.status_code == 200, summary.text
    data = summary.json()
    assert data["resources"]["total"] == 101
    assert data["resources"]["by_provider"] == {"AWS": 53, "AZURE": 38, "GCP": 10}
    assert data["resources"]["public"] == 12
    assert data["resources"]["crown_jewels"] == 46
    assert data["resources"]["linked_assets"] == 1
    assert data["relations"]["total"] == 119
    assert data["posture_findings"]["total"] == 82
    assert data["posture_findings"]["by_rule"] == {
        "CLOUD-IAM-PRIVESC": 2,
        "CLOUD-IAM-WILDCARD": 3,
        "CLOUD-IMDSV1": 2,
        "CLOUD-INLINE-SECRET": 17,
        "CLOUD-NO-ENCRYPTION": 38,
        "CLOUD-NO-LOGGING": 13,
        "CLOUD-OPEN-SG-ADMIN": 2,
        "CLOUD-PUBLIC-DB": 4,
        "CLOUD-PUBLIC-STORAGE": 1,
    }
    assert data["attack_paths"]["total"] == 7
    assert data["attack_paths"]["entry_points"] == 1
    assert data["attack_paths"]["crown_jewel_targets"] == 46
    assert data["choke_points"]
    assert "graph" not in data

    graph_summary = client.get(f"{API}/projects/{pid}/cloud/summary?include_graph=true", headers=auth(token)).json()
    assert len(graph_summary["graph"]["nodes"]) == 102
    assert len(graph_summary["graph"]["edges"]) == 119

    audit_path = container.settings.audit_file_path
    events = [json.loads(line) for line in open(audit_path, encoding="utf-8") if line.strip()]
    ingested = [event for event in events if event["event"]["event_type"] == "cloud.ingested"]
    assert len(ingested) == 2
    assert ingested[-1]["event"]["metadata"]["resources_created"] == 0
    assert "payload" not in json.dumps(ingested[-1]["event"]["metadata"]).lower()


def test_cloud_zip_state_and_fuzz_return_422(client, make_token, admin_engine, monkeypatch) -> None:
    pid = seed_project(admin_engine, TENANT_A, "Cloud Fuzz")
    token = make_token("VA_LEAD", TENANT_A, [str(pid)])
    zipped = _upload(client, token, pid, {"terragoat_plan.json": PLAN}, zip_name="terragoat.zip")
    assert zipped.status_code == 200, zipped.text
    assert zipped.json()["resources"]["total"] == 101

    state_pid = seed_project(admin_engine, TENANT_A, "Cloud State")
    state_token = make_token("VA_LEAD", TENANT_A, [str(state_pid)])
    state_response = _upload(client, state_token, state_pid, {"terragoat_state.json": STATE})
    assert state_response.status_code == 200, state_response.text
    assert state_response.json()["resources"]["total"] == 101
    assert state_response.json()["relations"]["total"] == 119

    bad_payloads = [
        ("empty.json", b""),
        ("bad.json", b"{not-json"),
        ("missing-format.json", json.dumps({"planned_values": {"root_module": {"resources": []}}}).encode()),
        ("no-resources.json", json.dumps({"format_version": "1.2"}).encode()),
        (
            "bad-resource.json",
            json.dumps(
                {
                    "format_version": "1.2",
                    "planned_values": {
                        "root_module": {
                            "resources": [{"mode": "managed", "type": "aws_s3_bucket", "name": "x"}]
                        }
                    },
                }
            ).encode(),
        ),
        (
            "bad-values.json",
            json.dumps(
                {
                    "format_version": "1.2",
                    "planned_values": {
                        "root_module": {
                            "resources": [
                                {
                                    "address": "aws_s3_bucket.x",
                                    "mode": "managed",
                                    "type": "aws_s3_bucket",
                                    "name": "x",
                                    "values": ["not", "object"],
                                }
                            ]
                        }
                    },
                }
            ).encode(),
        ),
        (
            "data-only.json",
            json.dumps(
                {
                    "format_version": "1.2",
                    "planned_values": {
                        "root_module": {
                            "resources": [
                                {
                                    "address": "data.aws_caller_identity.current",
                                    "mode": "data",
                                    "type": "aws_caller_identity",
                                    "name": "current",
                                    "values": {},
                                }
                            ]
                        }
                    },
                }
            ).encode(),
        ),
        ("unknown-ext.txt", b"hello"),
    ]
    for name, data in bad_payloads:
        response = client.post(
            f"{API}/projects/{pid}/ingest/cloud",
            files={"files": (name, data, "application/octet-stream")},
            headers=auth(token),
        )
        assert response.status_code == 422, f"{name} -> {response.status_code} {response.text}"

    traversal = io.BytesIO()
    with zipfile.ZipFile(traversal, "w") as archive:
        archive.writestr("../evil.json", PLAN)
    response = client.post(
        f"{API}/projects/{pid}/ingest/cloud",
        files={"files": ("traversal.zip", traversal.getvalue(), "application/zip")},
        headers=auth(token),
    )
    assert response.status_code == 422

    no_json = io.BytesIO()
    with zipfile.ZipFile(no_json, "w") as archive:
        archive.writestr("readme.txt", "not json")
    response = client.post(
        f"{API}/projects/{pid}/ingest/cloud",
        files={"files": ("nojson.zip", no_json.getvalue(), "application/zip")},
        headers=auth(token),
    )
    assert response.status_code == 422

    monkeypatch.setattr("app.ingestors.cloud_terraform.MAX_CLOUD_JSON_BYTES", 1024)
    monkeypatch.setattr("app.ingestors.cloud_terraform.MAX_CLOUD_UNCOMPRESSED_BYTES", 1024)
    big = json.dumps(
        {
            "format_version": "1.2",
            "planned_values": {
                "root_module": {
                    "resources": [
                        {
                            "address": "aws_s3_bucket.big",
                            "mode": "managed",
                            "type": "aws_s3_bucket",
                            "name": "big",
                            "values": {"name": "x" * 2000},
                        }
                    ]
                }
            },
        }
    ).encode()
    response = client.post(
        f"{API}/projects/{pid}/ingest/cloud",
        files={"files": ("big.json", big, "application/json")},
        headers=auth(token),
    )
    assert response.status_code == 422


def test_cloud_rbac_and_cross_tenant(client, make_token, admin_engine) -> None:
    pid = seed_project(admin_engine, TENANT_A, "Cloud RBAC")
    other_pid = seed_project(admin_engine, TENANT_B, "Cloud RBAC Other")
    lead = make_token("VA_LEAD", TENANT_A, [str(pid)])
    engineer = make_token("VA_ENGINEER", TENANT_A, [str(pid)])
    dev = make_token("DEV_INFRA", TENANT_A, [str(pid)])
    admin = make_token("PLATFORM_ADMIN", TENANT_A, [str(pid)])
    other_lead = make_token("VA_LEAD", TENANT_B, [str(other_pid)])

    assert _upload(client, lead, pid, {"terragoat_plan.json": PLAN}).status_code == 200
    assert _upload(client, engineer, pid, {"terragoat_plan.json": PLAN}).status_code == 200
    assert _upload(client, dev, pid, {"terragoat_plan.json": PLAN}).status_code == 403
    assert _upload(client, admin, pid, {"terragoat_plan.json": PLAN}).status_code == 403

    assert client.get(f"{API}/projects/{pid}/cloud/summary", headers=auth(dev)).status_code == 200
    assert client.post(f"{API}/projects/{pid}/cloud/simulate", json={}, headers=auth(dev)).status_code == 200
    assert client.get(f"{API}/projects/{pid}/cloud/summary", headers=auth(admin)).status_code == 403
    assert client.post(f"{API}/projects/{pid}/cloud/simulate", json={}, headers=auth(admin)).status_code == 403
    assert client.get(f"{API}/projects/{pid}/cloud/summary", headers=auth(other_lead)).status_code in {403, 404}
    assert _upload(client, other_lead, pid, {"terragoat_plan.json": PLAN}).status_code in {403, 404}


def test_cloud_control_flip_and_no_db_mutation(client, make_token, admin_engine) -> None:
    pid = seed_project(admin_engine, TENANT_A, "Cloud Controls")
    token = make_token("VA_LEAD", TENANT_A, [str(pid)])
    assert _upload(client, token, pid, {"terragoat_plan.json": PLAN}).status_code == 200
    before = _cloud_db_hash(admin_engine, pid)

    expected = {
        "RESTRICT_PUBLIC_INGRESS": (6, 0),
        "BLOCK_PUBLIC_STORAGE": (1, 0),
        "LEAST_PRIVILEGE_IAM": (1, 0),
        "ENFORCE_IMDSV2": (1, 0),
        "PRIVATE_SUBNET_ISOLATION": (4, 0),
        "ENFORCE_ENCRYPTION": (1, 0),
        "CLOUD_SIEM_GUARDDUTY": (0, 7),
    }
    for control in CLOUD_CONTROLS:
        response = client.post(
            f"{API}/projects/{pid}/cloud/simulate",
            json={"what_if_overrides": {control: True}},
            headers=auth(token),
        )
        assert response.status_code == 200, f"{control}: {response.text}"
        summary = response.json()["summary"]
        assert summary["paths_total"] == 7
        assert summary["blocked"] == expected[control][0]
        assert summary["detected"] == expected[control][1]
        if control == "CLOUD_SIEM_GUARDDUTY":
            assert summary["blocked_by_control"] == {}
            assert all(path["status"] == "EXPLOITED" for path in response.json()["paths"])
            assert all(path["detection_status"] == "DETECTED" for path in response.json()["paths"])
        else:
            assert summary["blocked_by_control"] == {control: expected[control][0]}

    assert _cloud_db_hash(admin_engine, pid) == before
    unknown_control = client.post(
        f"{API}/projects/{pid}/cloud/simulate",
        json={"what_if_overrides": {"UNKNOWN_CONTROL": True}},
        headers=auth(token),
    )
    assert unknown_control.status_code == 422
    unknown_entry = client.post(
        f"{API}/projects/{pid}/cloud/simulate",
        json={"entry_addresses": ["does-not-exist"]},
        headers=auth(token),
    )
    assert unknown_entry.status_code == 422
    explicit_entry = client.post(
        f"{API}/projects/{pid}/cloud/simulate",
        json={"entry_addresses": ["INTERNET"]},
        headers=auth(token),
    )
    assert explicit_entry.status_code == 200
    assert explicit_entry.json()["entry_addresses"] == ["INTERNET"]


def test_cloud_blind_rename_structural_equivalence(client, make_token, admin_engine) -> None:
    normal_pid = seed_project(admin_engine, TENANT_A, "Cloud Normal")
    blind_pid = seed_project(admin_engine, TENANT_A, "Cloud Blind")
    normal_token = make_token("VA_LEAD", TENANT_A, [str(normal_pid)])
    blind_token = make_token("VA_LEAD", TENANT_A, [str(blind_pid)])
    assert _upload(client, normal_token, normal_pid, {"terragoat_plan.json": PLAN}).status_code == 200
    assert _upload(client, blind_token, blind_pid, {"terragoat_plan_blind.json": BLIND_PLAN}).status_code == 200

    normal_summary = client.get(f"{API}/projects/{normal_pid}/cloud/summary?include_graph=true", headers=auth(normal_token)).json()
    blind_summary = client.get(f"{API}/projects/{blind_pid}/cloud/summary?include_graph=true", headers=auth(blind_token)).json()
    assert _canonical_summary(normal_summary) == _canonical_summary(blind_summary)

    normal_sim = client.post(f"{API}/projects/{normal_pid}/cloud/simulate", json={}, headers=auth(normal_token)).json()
    blind_sim = client.post(f"{API}/projects/{blind_pid}/cloud/simulate", json={}, headers=auth(blind_token)).json()
    assert _canonical_simulation(normal_sim) == _canonical_simulation(blind_sim)

    for control in CLOUD_CONTROLS:
        normal_control = client.post(
            f"{API}/projects/{normal_pid}/cloud/simulate",
            json={"what_if_overrides": {control: True}},
            headers=auth(normal_token),
        ).json()
        blind_control = client.post(
            f"{API}/projects/{blind_pid}/cloud/simulate",
            json={"what_if_overrides": {control: True}},
            headers=auth(blind_token),
        ).json()
        assert _canonical_simulation(normal_control) == _canonical_simulation(blind_control)

    blind_text = json.dumps(blind_summary, ensure_ascii=False)
    leaked = [identifier for identifier in MANIFEST["identifiers"] if identifier in blind_text]
    assert leaked == []
    before = _cloud_db_hash(admin_engine, blind_pid)
    client.post(f"{API}/projects/{blind_pid}/cloud/simulate", json={"what_if_overrides": {"CLOUD_SIEM_GUARDDUTY": True}}, headers=auth(blind_token))
    assert _cloud_db_hash(admin_engine, blind_pid) == before


def test_cloud_parser_companion_merge_sanitizer_and_engine_units() -> None:
    plan = {
        "format_version": "1.2",
        "planned_values": {
            "root_module": {
                "resources": [
                    {
                        "address": "aws_s3_bucket.demo",
                        "mode": "managed",
                        "type": "aws_s3_bucket",
                        "name": "demo",
                        "values": {"bucket": "demo-bucket", "acl": "private"},
                    },
                    {
                        "address": "aws_s3_bucket.public_demo",
                        "mode": "managed",
                        "type": "aws_s3_bucket",
                        "name": "public_demo",
                        "values": {"bucket": "public-demo", "acl": "public-read"},
                    },
                    {
                        "address": "aws_s3_bucket_public_access_block.demo",
                        "mode": "managed",
                        "type": "aws_s3_bucket_public_access_block",
                        "name": "demo",
                        "values": {
                            "bucket": "${aws_s3_bucket.demo.id}",
                            "block_public_acls": False,
                            "block_public_policy": False,
                        },
                    },
                    {
                        "address": "aws_s3_bucket_server_side_encryption_configuration.demo",
                        "mode": "managed",
                        "type": "aws_s3_bucket_server_side_encryption_configuration",
                        "name": "demo",
                        "values": {"bucket": "${aws_s3_bucket.demo.id}", "rule": {"sse_algorithm": "AES256"}},
                    },
                    {
                        "address": "aws_security_group.demo",
                        "mode": "managed",
                        "type": "aws_security_group",
                        "name": "demo",
                        "values": {"name": "demo-sg"},
                    },
                    {
                        "address": "aws_security_group_rule.demo",
                        "mode": "managed",
                        "type": "aws_security_group_rule",
                        "name": "demo",
                        "values": {
                            "type": "ingress",
                            "from_port": 22,
                            "to_port": 22,
                            "protocol": "tcp",
                            "cidr_blocks": ["0.0.0.0/0"],
                            "security_group_id": "${aws_security_group.demo.id}",
                        },
                    },
                    {
                        "address": "aws_iam_role.demo",
                        "mode": "managed",
                        "type": "aws_iam_role",
                        "name": "demo",
                        "values": {"name": "demo-role", "assume_role_policy": "{}"},
                    },
                    {
                        "address": "aws_iam_role_policy_attachment.demo",
                        "mode": "managed",
                        "type": "aws_iam_role_policy_attachment",
                        "name": "demo",
                        "values": {
                            "role": "${aws_iam_role.demo.id}",
                            "policy_arn": "arn:aws:iam::aws:policy/ReadOnlyAccess",
                        },
                    },
                    {
                        "address": "aws_instance.demo",
                        "mode": "managed",
                        "type": "aws_instance",
                        "name": "demo",
                        "values": {
                            "name": "demo-instance",
                            "user_data": "export AWS_SECRET_ACCESS_KEY=super-secret-value",
                            "password": "plain-password",
                            "vpc_security_group_ids": ["${aws_security_group.demo.id}"],
                        },
                    },
                ]
            }
        },
    }
    graph = parse_cloud_files([("unit.json", json.dumps(plan).encode())])
    addresses = {resource.address for resource in graph.resources}
    assert "aws_s3_bucket_public_access_block.demo" not in addresses
    assert "aws_s3_bucket_server_side_encryption_configuration.demo" not in addresses
    assert "aws_security_group_rule.demo" not in addresses
    assert "aws_iam_role_policy_attachment.demo" not in addresses
    assert graph.merged_companions == 4
    bucket = next(resource for resource in graph.resources if resource.address == "aws_s3_bucket.demo")
    assert bucket.properties["public_access_block"]["block_public_acls"] is False
    assert bucket.properties["server_side_encryption_configuration"]["rule"]["sse_algorithm"] == "AES256"
    sg = next(resource for resource in graph.resources if resource.address == "aws_security_group.demo")
    assert sg.is_public is True
    assert sg.properties["ingress"][0]["from_port"] == 22
    instance = next(resource for resource in graph.resources if resource.address == "aws_instance.demo")
    assert instance.properties["user_data"] == "[REDACTED]"
    assert instance.properties["password"] == "[REDACTED]"
    assert instance.properties["_has_inline_secret"] is True
    assert "super-secret-value" not in json.dumps(instance.properties)
    assert "plain-password" not in json.dumps(instance.properties)
    assert "aws_security_group.demo" in instance.properties["_references"]

    resources = [
        {
            "address": resource.address,
            "provider": resource.provider,
            "resource_type": resource.resource_type,
            "name": resource.name,
            "category": resource.category,
            "is_public": resource.is_public,
            "is_crown_jewel": resource.is_crown_jewel,
            "properties": resource.properties,
        }
        for resource in graph.resources
    ]
    relations = [
        {
            "source_address": relation.source_address,
            "target_address": relation.target_address,
            "edge_type": relation.edge_type,
            "properties": relation.properties,
        }
        for relation in graph.relations
    ]
    findings = detect_posture_findings(resources, relations)
    assert {finding["rule_id"] for finding in findings} >= {
        "CLOUD-PUBLIC-STORAGE",
        "CLOUD-OPEN-SG-ADMIN",
        "CLOUD-NO-ENCRYPTION",
        "CLOUD-NO-LOGGING",
        "CLOUD-IMDSV1",
        "CLOUD-INLINE-SECRET",
    }
    with pytest.raises(ValueError):
        simulate_cloud(resources, relations, what_if_overrides={"NOT_A_CONTROL": True})
    with pytest.raises(ValueError):
        simulate_cloud(resources, relations, entry_addresses=["missing-entry"])

    terragoat_graph = parse_cloud_files([("terragoat_plan.json", PLAN)])
    terragoat_resources = [
        {
            "address": resource.address,
            "provider": resource.provider,
            "resource_type": resource.resource_type,
            "name": resource.name,
            "category": resource.category,
            "is_public": resource.is_public,
            "is_crown_jewel": resource.is_crown_jewel,
            "properties": resource.properties,
        }
        for resource in terragoat_graph.resources
    ]
    terragoat_relations = [
        {
            "source_address": relation.source_address,
            "target_address": relation.target_address,
            "edge_type": relation.edge_type,
            "properties": relation.properties,
        }
        for relation in terragoat_graph.relations
    ]
    summary = summarize_cloud(terragoat_resources, terragoat_relations)
    assert summary["posture_findings"]["by_rule"].keys() == {
        "CLOUD-IAM-PRIVESC",
        "CLOUD-IAM-WILDCARD",
        "CLOUD-IMDSV1",
        "CLOUD-INLINE-SECRET",
        "CLOUD-NO-ENCRYPTION",
        "CLOUD-NO-LOGGING",
        "CLOUD-OPEN-SG-ADMIN",
        "CLOUD-PUBLIC-DB",
        "CLOUD-PUBLIC-STORAGE",
    }
    assert summary["attack_paths"]["total"] == 7
    assert summary["attack_paths"]["shortest_length"] == 1
    assert summary["resources"]["synthetic"] == 1
    assert summary["resources"]["total"] == 101


def _plan_with(resources: list[dict]) -> bytes:
    return json.dumps(
        {
            "format_version": "1.2",
            "planned_values": {"root_module": {"resources": resources}},
        }
    ).encode()


def _tf_resource(address: str, resource_type: str, values: dict) -> dict:
    name = address.split(".", 1)[1]
    return {
        "address": address,
        "mode": "managed",
        "type": resource_type,
        "name": name,
        "values": values,
    }


def test_cloud_part_a_s3_public_acl_policy_and_public_access_block() -> None:
    public_policy = json.dumps(
        {
            "Version": "2012-10-17",
            "Statement": [
                {
                    "Effect": "Allow",
                    "Principal": "*",
                    "Action": "s3:GetObject",
                    "Resource": "arn:aws:s3:::example/*",
                }
            ],
        }
    )
    aws_star_policy = json.dumps(
        {
            "Version": "2012-10-17",
            "Statement": [
                {
                    "Effect": "Allow",
                    "Principal": {"AWS": "*"},
                    "Action": "s3:GetObject",
                    "Resource": "arn:aws:s3:::example/*",
                }
            ],
        }
    )
    plan = _plan_with(
        [
            _tf_resource("aws_s3_bucket.acl_public", "aws_s3_bucket", {"bucket": "acl-public", "acl": "private"}),
            _tf_resource(
                "aws_s3_bucket_acl.acl_public",
                "aws_s3_bucket_acl",
                {"bucket": "${aws_s3_bucket.acl_public.id}", "acl": "public-read"},
            ),
            _tf_resource("aws_s3_bucket.policy_public", "aws_s3_bucket", {"bucket": "policy-public"}),
            _tf_resource(
                "aws_s3_bucket_policy.policy_public",
                "aws_s3_bucket_policy",
                {"bucket": "${aws_s3_bucket.policy_public.id}", "policy": public_policy},
            ),
            _tf_resource("aws_s3_bucket.policy_aws_star", "aws_s3_bucket", {"bucket": "policy-aws-star"}),
            _tf_resource(
                "aws_s3_bucket_policy.policy_aws_star",
                "aws_s3_bucket_policy",
                {"bucket": "${aws_s3_bucket.policy_aws_star.id}", "policy": aws_star_policy},
            ),
            _tf_resource(
                "aws_s3_bucket.blocked_acl",
                "aws_s3_bucket",
                {"bucket": "blocked-acl", "acl": "public-read"},
            ),
            _tf_resource(
                "aws_s3_bucket_public_access_block.blocked_acl",
                "aws_s3_bucket_public_access_block",
                {
                    "bucket": "${aws_s3_bucket.blocked_acl.id}",
                    "block_public_acls": True,
                    "block_public_policy": True,
                    "ignore_public_acls": True,
                    "restrict_public_buckets": True,
                },
            ),
            _tf_resource("aws_s3_bucket.blocked_policy", "aws_s3_bucket", {"bucket": "blocked-policy"}),
            _tf_resource(
                "aws_s3_bucket_policy.blocked_policy",
                "aws_s3_bucket_policy",
                {"bucket": "${aws_s3_bucket.blocked_policy.id}", "policy": public_policy},
            ),
            _tf_resource(
                "aws_s3_bucket_public_access_block.blocked_policy",
                "aws_s3_bucket_public_access_block",
                {
                    "bucket": "${aws_s3_bucket.blocked_policy.id}",
                    "block_public_acls": True,
                    "block_public_policy": True,
                    "ignore_public_acls": True,
                    "restrict_public_buckets": True,
                },
            ),
            _tf_resource("aws_s3_bucket.partial_block", "aws_s3_bucket", {"bucket": "partial-block"}),
            _tf_resource(
                "aws_s3_bucket_policy.partial_block",
                "aws_s3_bucket_policy",
                {"bucket": "${aws_s3_bucket.partial_block.id}", "policy": public_policy},
            ),
            _tf_resource(
                "aws_s3_bucket_public_access_block.partial_block",
                "aws_s3_bucket_public_access_block",
                {
                    "bucket": "${aws_s3_bucket.partial_block.id}",
                    "block_public_acls": True,
                    "block_public_policy": True,
                    "ignore_public_acls": False,
                    "restrict_public_buckets": False,
                },
            ),
            _tf_resource("aws_s3_bucket.private_bucket", "aws_s3_bucket", {"bucket": "private", "acl": "private"}),
            _tf_resource("aws_s3_bucket_acl.orphan", "aws_s3_bucket_acl", {"bucket": "missing", "acl": "public-read"}),
            _tf_resource(
                "aws_s3_bucket_policy.orphan",
                "aws_s3_bucket_policy",
                {"bucket": "missing", "policy": public_policy},
            ),
        ]
    )
    graph = parse_cloud_files([("part-a-s3.json", plan)])
    by_address = {resource.address: resource for resource in graph.resources}
    assert by_address["aws_s3_bucket.acl_public"].is_public is True
    assert by_address["aws_s3_bucket.acl_public"].properties["bucket_acl"]["acl"] == "public-read"
    assert by_address["aws_s3_bucket.policy_public"].is_public is True
    assert by_address["aws_s3_bucket.policy_aws_star"].is_public is True
    assert by_address["aws_s3_bucket.blocked_acl"].is_public is False
    assert by_address["aws_s3_bucket.blocked_policy"].is_public is False
    assert by_address["aws_s3_bucket.partial_block"].is_public is True
    assert by_address["aws_s3_bucket.private_bucket"].is_public is False
    assert by_address["aws_s3_bucket_acl.orphan"].is_public is True
    assert by_address["aws_s3_bucket_policy.orphan"].is_public is True
    assert "aws_s3_bucket_acl.acl_public" not in by_address
    assert "aws_s3_bucket_policy.policy_public" not in by_address
    assert graph.merged_companions == 8


def test_cloud_part_a_logging_scope_encryption_scope_and_companion_merge() -> None:
    plan = _plan_with(
        [
            _tf_resource("aws_ebs_volume.disk", "aws_ebs_volume", {"size": 10}),
            _tf_resource("aws_ebs_snapshot.snap", "aws_ebs_snapshot", {"volume_id": "vol-1"}),
            _tf_resource("aws_s3_bucket_object.obj", "aws_s3_bucket_object", {"bucket": "b", "key": "k"}),
            _tf_resource("azurerm_managed_disk.disk", "azurerm_managed_disk", {"name": "disk"}),
            _tf_resource("google_compute_disk.disk", "google_compute_disk", {"name": "disk"}),
            _tf_resource("aws_s3_bucket.no_logging", "aws_s3_bucket", {"bucket": "no-logging"}),
            _tf_resource("aws_s3_bucket.with_logging", "aws_s3_bucket", {"bucket": "with-logging", "logging": {"target_bucket": "logs"}}),
            _tf_resource("aws_elb.no_logs", "aws_elb", {"name": "elb"}),
            _tf_resource("aws_elb.with_logs", "aws_elb", {"name": "elb-logs", "access_logs": {"enabled": True, "bucket": "logs"}}),
            _tf_resource("aws_vpc.no_flow", "aws_vpc", {"cidr_block": "10.0.0.0/16"}),
            _tf_resource("aws_vpc.with_flow", "aws_vpc", {"cidr_block": "10.1.0.0/16", "flow_logs": [{"traffic_type": "ALL"}]}),
            _tf_resource("aws_elasticsearch_domain.domain", "aws_elasticsearch_domain", {"domain_name": "es"}),
            _tf_resource(
                "aws_elasticsearch_domain_policy.domain",
                "aws_elasticsearch_domain_policy",
                {"domain_name": "${aws_elasticsearch_domain.domain.domain_name}", "access_policies": "{}"},
            ),
            _tf_resource("azurerm_sql_server.sql", "azurerm_sql_server", {"name": "sql"}),
            _tf_resource(
                "azurerm_mssql_server_security_alert_policy.sql",
                "azurerm_mssql_server_security_alert_policy",
                {"server_name": "${azurerm_sql_server.sql.name}", "state": "Enabled"},
            ),
            _tf_resource(
                "aws_elasticsearch_domain_policy.orphan",
                "aws_elasticsearch_domain_policy",
                {"domain_name": "missing", "access_policies": "{}"},
            ),
            _tf_resource(
                "azurerm_mssql_server_security_alert_policy.orphan",
                "azurerm_mssql_server_security_alert_policy",
                {"server_name": "missing", "state": "Enabled"},
            ),
        ]
    )
    graph = parse_cloud_files([("part-a-scope.json", plan)])
    by_address = {resource.address: resource for resource in graph.resources}
    assert "aws_elasticsearch_domain_policy.domain" not in by_address
    assert "azurerm_mssql_server_security_alert_policy.sql" not in by_address
    assert "aws_elasticsearch_domain_policy.orphan" in by_address
    assert "azurerm_mssql_server_security_alert_policy.orphan" in by_address
    assert graph.merged_companions == 2
    resources = [
        {
            "address": resource.address,
            "provider": resource.provider,
            "resource_type": resource.resource_type,
            "name": resource.name,
            "category": resource.category,
            "is_public": resource.is_public,
            "is_crown_jewel": resource.is_crown_jewel,
            "properties": resource.properties,
        }
        for resource in graph.resources
    ]
    relations = [
        {
            "source_address": relation.source_address,
            "target_address": relation.target_address,
            "edge_type": relation.edge_type,
            "properties": relation.properties,
        }
        for relation in graph.relations
    ]
    findings = detect_posture_findings(resources, relations)
    no_logging = {finding["resource_address"] for finding in findings if finding["rule_id"] == "CLOUD-NO-LOGGING"}
    assert no_logging == {
        "aws_s3_bucket.no_logging",
        "aws_elb.no_logs",
        "aws_vpc.no_flow",
    }
    no_encryption = {finding["resource_address"] for finding in findings if finding["rule_id"] == "CLOUD-NO-ENCRYPTION"}
    assert "aws_elasticsearch_domain_policy.orphan" not in no_encryption
    assert "azurerm_mssql_server_security_alert_policy.orphan" not in no_encryption
    assert "aws_elasticsearch_domain.domain" in no_encryption
    assert "azurerm_sql_server.sql" in no_encryption
