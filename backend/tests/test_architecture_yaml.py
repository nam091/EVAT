from __future__ import annotations

import json

import yaml
from sqlalchemy import func, select

from app.core.db import rls_session
from app.models import Asset
from tests.conftest import auth
from tests.helpers import TENANT_A, TENANT_B, seed_asset, seed_flow, seed_project

API = "/api/v1"


def _yaml_doc() -> str:
    return """version: "1"
assets:
  - asset_key: people-customer
    name: Khách hàng
    zone: EXTERNAL
    component_type: people_actor
    owner_team: Customer
    lifecycle: ACTIVE
    privilege_tier: STANDARD_USER
    actor_label: Khách hàng
    exposure_flags:
      has_mfa: true
    selectors: {}
  - asset_key: waf-edge
    zone: DMZ
    component_type: waf_proxy
    owner_team: Platform-Infra
    lifecycle: ACTIVE
    exposure_flags:
      is_public_ingress: true
      has_network_policy_ingress: false
    selectors: {}
  - asset_key: svc-payment-gw
    zone: APP
    component_type: service_api
    owner_team: Team-Payment
    lifecycle: ACTIVE
    exposure_flags:
      is_public_ingress: true
      has_network_policy_ingress: false
      runs_as_root_or_privileged: true
    selectors: {}
  - asset_key: db-core
    zone: DATA
    component_type: database
    owner_team: DBA-Core
    lifecycle: ACTIVE
    exposure_flags:
      has_network_policy_ingress: false
    selectors: {}
flows:
  - source: people-customer
    target: waf-edge
    protocol: https
    port: 443
    auth_mode: PUBLIC_AUTH_ENDPOINT
    data_classification: [PII]
    verified: false
  - source: waf-edge
    target: svc-payment-gw
    protocol: https
    port: 443
    auth_mode: JWT
    data_classification: [PII, FINANCIAL_TX]
    verified: true
  - source: svc-payment-gw
    target: db-core
    protocol: postgres-tls
    port: 5432
    auth_mode: MTLS
    data_classification: [PII, FINANCIAL_TX]
    verified: false
"""


def _import(client, token: str, pid, body: str | bytes | None = None, *, mode: str | None = None):
    url = f"{API}/projects/{pid}/architecture/import-yaml"
    if mode:
        url += f"?mode={mode}"
    raw = body if body is not None else _yaml_doc()
    if isinstance(raw, str):
        raw = raw.encode("utf-8")
    return client.post(url, content=raw, headers={**auth(token), "Content-Type": "application/yaml"})


def test_import_yaml_creates_assets_people_flows_and_clean_diagram(client, make_token, admin_engine) -> None:
    pid = seed_project(admin_engine, TENANT_A, "Architecture YAML Import")
    lead = make_token("VA_LEAD", TENANT_A, [str(pid)])

    resp = _import(client, lead, pid)
    assert resp.status_code == 200, resp.text
    body = resp.json()
    assert body["mode"] == "merge"
    assert body["assets_created"] == 4
    assert body["assets_updated"] == 0
    assert body["flows_created"] == 3
    assert body["flows_updated"] == 0
    assert body["assets_total"] == 4
    assert body["flows_total"] == 3
    xml = body["diagram_xml"]
    assert 'asset_key="people-customer"' in xml
    assert 'asset_key="waf-edge"' in xml
    assert 'flow_key="people-customer-&gt;waf-edge:https"' in xml
    assert "fontSize=15" in xml
    assert "align=center;verticalAlign=middle" in xml
    assert "spacingTop=2" in xml
    assert "spacingTop=0" in xml
    assert "size=10" in xml
    assert "font-size:15px" in xml
    assert "font-size:12.5px" in xml

    assets = {item["asset_key"]: item for item in client.get(f"{API}/projects/{pid}/assets", headers=auth(lead)).json()}
    assert set(assets) == {"people-customer", "waf-edge", "svc-payment-gw", "db-core"}
    people = assets["people-customer"]
    assert people["zone"] == "EXTERNAL"
    assert people["selectors"]["component_type"] == "people_actor"
    assert people["selectors"]["privilege_tier"] == "STANDARD_USER"
    assert people["selectors"]["actor_label"] == "Khách hàng"
    assert people["selectors"]["name"] == "Khách hàng"
    assert people["exposure_flags"] == {"has_mfa": True}
    assert people["selectors"]["_flag_sources"] == {"has_mfa": "MANUAL"}
    assert assets["waf-edge"]["selectors"]["_flag_sources"] == {
        "is_public_ingress": "MANUAL",
        "has_network_policy_ingress": "MANUAL",
    }
    assert assets["db-core"]["selectors"]["component_type"] == "database"

    flows = {item["flow_key"]: item for item in client.get(f"{API}/projects/{pid}/flows", headers=auth(lead)).json()}
    assert set(flows) == {
        "people-customer->waf-edge:https",
        "waf-edge->svc-payment-gw:https",
        "svc-payment-gw->db-core:postgres-tls",
    }
    assert flows["people-customer->waf-edge:https"]["crosses_trust_boundary"] is True
    assert flows["people-customer->waf-edge:https"]["data_class"] == ["PII"]
    assert flows["people-customer->waf-edge:https"]["auth_mode"] == "PUBLIC_AUTH_ENDPOINT"
    assert flows["waf-edge->svc-payment-gw:https"]["idempotency_implemented"] == "VERIFIED_TRUE"
    assert flows["waf-edge->svc-payment-gw:https"]["object_level_authz_verified"] == "VERIFIED_TRUE"
    assert flows["svc-payment-gw->db-core:postgres-tls"]["idempotency_implemented"] == "UNKNOWN"

    lint = client.post(f"{API}/projects/{pid}/diagrams/lint", json={"dfd_xml": xml}, headers=auth(lead))
    assert lint.status_code == 200, lint.text
    assert lint.json()["ok"] is True, lint.json()
    assert set(lint.json()["assets"]) == set(assets)
    assert set(lint.json()["flows"]) == set(flows)

    audit = client.get(f"{API}/audit/events", params={"project_id": str(pid)}, headers=auth(lead))
    assert audit.status_code == 200
    events = [event for event in audit.json()["events"] if event["event"]["event_type"] == "architecture.yaml_imported"]
    assert events
    metadata = events[0]["event"]["metadata"]
    assert metadata["mode"] == "merge"
    assert metadata["assets_created"] == 4
    assert metadata["flows_created"] == 3
    assert "raw_yaml" not in metadata
    assert "diagram_xml" not in metadata


def test_import_yaml_persists_append_only_diagram_versions_and_reloads_clean_xml(client, make_token, admin_engine) -> None:
    pid = seed_project(admin_engine, TENANT_A, "Architecture YAML Persist Diagram")
    lead = make_token("VA_LEAD", TENANT_A, [str(pid)])

    first = _import(client, lead, pid)
    assert first.status_code == 200, first.text
    first_body = first.json()
    assert first_body["diagram_version"] == 1
    assert first_body["diagram_id"]

    listed = client.get(f"{API}/projects/{pid}/diagrams", headers=auth(lead))
    assert listed.status_code == 200
    diagrams = listed.json()
    assert [item["version"] for item in diagrams] == [1]
    assert diagrams[0]["diagram_id"] == first_body["diagram_id"]
    detail = client.get(f"{API}/projects/{pid}/diagrams/{first_body['diagram_id']}", headers=auth(lead))
    assert detail.status_code == 200
    assert detail.json()["dfd_xml"] == first_body["diagram_xml"]

    second = _import(client, lead, pid)
    assert second.status_code == 200, second.text
    second_body = second.json()
    assert second_body["diagram_version"] == 2
    listed_again = client.get(f"{API}/projects/{pid}/diagrams", headers=auth(lead)).json()
    assert [item["version"] for item in listed_again] == [2, 1]
    latest = client.get(f"{API}/projects/{pid}/diagrams/{second_body['diagram_id']}", headers=auth(lead))
    assert latest.status_code == 200
    assert latest.json()["dfd_xml"] == second_body["diagram_xml"]

    audit = client.get(f"{API}/audit/events", params={"project_id": str(pid)}, headers=auth(lead))
    events = [event["event"] for event in audit.json()["events"] if event["event"]["event_type"] == "architecture.yaml_imported"]
    assert events
    assert events[0]["metadata"]["diagram_id"] == second_body["diagram_id"]
    assert events[0]["metadata"]["diagram_version"] == 2
    assert "diagram_xml" not in events[0]["metadata"]


def test_export_roundtrip_to_new_project_matches_assets_people_and_flows(client, make_token, admin_engine) -> None:
    source_pid = seed_project(admin_engine, TENANT_A, "Architecture Export Source")
    lead = make_token("VA_LEAD", TENANT_A, [str(source_pid)])
    assert _import(client, lead, source_pid).status_code == 200

    export = client.get(f"{API}/projects/{source_pid}/architecture/export-yaml", headers=auth(lead))
    assert export.status_code == 200, export.text
    assert "application/yaml" in export.headers["content-type"]
    assert "architecture.yaml" in export.headers["content-disposition"]
    exported_text = export.text
    assert "_flag_sources" not in exported_text
    assert "tenant_id" not in exported_text
    assert "sac_exploit_notes" not in exported_text
    exported = yaml.safe_load(exported_text)
    assert exported["version"] == "1"
    assert [item["asset_key"] for item in exported["assets"]] == [
        "db-core",
        "people-customer",
        "svc-payment-gw",
        "waf-edge",
    ]
    people = next(item for item in exported["assets"] if item["asset_key"] == "people-customer")
    assert people["component_type"] == "people_actor"
    assert people["privilege_tier"] == "STANDARD_USER"
    assert people["actor_label"] == "Khách hàng"
    assert people["exposure_flags"] == {"has_mfa": True}
    assert people["selectors"] == {}
    flows = {f"{item['source']}->{item['target']}:{item['protocol']}": item for item in exported["flows"]}
    assert flows["waf-edge->svc-payment-gw:https"]["port"] == 443
    assert flows["waf-edge->svc-payment-gw:https"]["verified"] is True
    assert flows["svc-payment-gw->db-core:postgres-tls"]["port"] == 5432
    assert flows["svc-payment-gw->db-core:postgres-tls"]["data_classification"] == ["PII", "FINANCIAL_TX"]

    target_pid = seed_project(admin_engine, TENANT_A, "Architecture Export Target")
    target_lead = make_token("VA_LEAD", TENANT_A, [str(target_pid)])
    imported = _import(client, target_lead, target_pid, exported_text)
    assert imported.status_code == 200, imported.text
    result = imported.json()
    assert result["assets_created"] == 4
    assert result["flows_created"] == 3

    source_assets = {a["asset_key"]: a for a in client.get(f"{API}/projects/{source_pid}/assets", headers=auth(lead)).json()}
    target_assets = {a["asset_key"]: a for a in client.get(f"{API}/projects/{target_pid}/assets", headers=auth(target_lead)).json()}
    assert set(target_assets) == set(source_assets)
    for key, source_asset in source_assets.items():
        target_asset = target_assets[key]
        assert target_asset["zone"] == source_asset["zone"]
        assert target_asset["owner_team"] == source_asset["owner_team"]
        assert target_asset["lifecycle_status"] == source_asset["lifecycle_status"]
        assert target_asset["exposure_flags"] == source_asset["exposure_flags"]
        assert target_asset["selectors"]["component_type"] == source_asset["selectors"]["component_type"]
        if key == "people-customer":
            assert target_asset["selectors"]["privilege_tier"] == source_asset["selectors"]["privilege_tier"]
            assert target_asset["selectors"]["actor_label"] == source_asset["selectors"]["actor_label"]

    source_flows = {f["flow_key"]: f for f in client.get(f"{API}/projects/{source_pid}/flows", headers=auth(lead)).json()}
    target_flows = {f["flow_key"]: f for f in client.get(f"{API}/projects/{target_pid}/flows", headers=auth(target_lead)).json()}
    assert set(target_flows) == set(source_flows)
    for key, source_flow in source_flows.items():
        target_flow = target_flows[key]
        assert target_flow["source_asset_key"] == source_flow["source_asset_key"]
        assert target_flow["target_asset_key"] == source_flow["target_asset_key"]
        assert target_flow["auth_mode"] == source_flow["auth_mode"]
        assert target_flow["data_class"] == source_flow["data_class"]
        assert target_flow["op_type"] == source_flow["op_type"]
        assert target_flow["crosses_trust_boundary"] == source_flow["crosses_trust_boundary"]
        assert target_flow["idempotency_implemented"] == source_flow["idempotency_implemented"]
    lint = client.post(f"{API}/projects/{target_pid}/diagrams/lint", json={"dfd_xml": result["diagram_xml"]}, headers=auth(target_lead))
    assert lint.status_code == 200 and lint.json()["ok"] is True


def test_import_merge_is_idempotent_and_replace_removes_extra_registry(client, make_token, admin_engine) -> None:
    pid = seed_project(admin_engine, TENANT_A, "Architecture Merge Replace")
    lead = make_token("VA_LEAD", TENANT_A, [str(pid)])
    first = _import(client, lead, pid)
    assert first.status_code == 200
    second = _import(client, lead, pid)
    assert second.status_code == 200, second.text
    body = second.json()
    assert body["assets_created"] == 0
    assert body["assets_updated"] == 4
    assert body["flows_created"] == 0
    assert body["flows_updated"] == 3
    assert body["assets_total"] == 4
    assert body["flows_total"] == 3

    extra_asset = client.post(
        f"{API}/projects/{pid}/assets",
        json={"asset_key": "legacy-extra", "owner_team": "Team-Legacy", "zone": "APP"},
        headers=auth(lead),
    )
    assert extra_asset.status_code == 201
    extra_flow = client.post(
        f"{API}/projects/{pid}/flows",
        json={
            "flow_key": "legacy-extra->db-core:https",
            "auth_mode": "JWT",
            "op_type": "READ_ONLY",
            "data_class": ["INTERNAL"],
            "crosses_trust_boundary": True,
        },
        headers=auth(lead),
    )
    assert extra_flow.status_code == 201
    merged = _import(client, lead, pid)
    assert merged.status_code == 200
    assert merged.json()["assets_total"] == 5
    assert merged.json()["flows_total"] == 4

    replaced = _import(client, lead, pid, mode="replace")
    assert replaced.status_code == 200, replaced.text
    assert replaced.json()["assets_total"] == 4
    assert replaced.json()["flows_total"] == 3
    assets = {a["asset_key"] for a in client.get(f"{API}/projects/{pid}/assets", headers=auth(lead)).json()}
    flows = {f["flow_key"] for f in client.get(f"{API}/projects/{pid}/flows", headers=auth(lead)).json()}
    assert "legacy-extra" not in assets
    assert "legacy-extra->db-core:https" not in flows


def test_import_validation_rejects_bad_zone_flow_endpoint_malicious_yaml_and_oversize(client, make_token, admin_engine) -> None:
    pid = seed_project(admin_engine, TENANT_A, "Architecture Validation")
    lead = make_token("VA_LEAD", TENANT_A, [str(pid)])

    bad_zone = _yaml_doc().replace("zone: DMZ", "zone: INTERNET")
    resp = _import(client, lead, pid, bad_zone)
    assert resp.status_code == 422
    assert "zone" in resp.text.lower()

    missing_flow = _yaml_doc().replace("target: db-core", "target: ghost-db")
    resp = _import(client, lead, pid, missing_flow)
    assert resp.status_code == 422
    assert "ghost-db" in resp.text

    malicious = 'version: "1"\nassets: !!python/object/apply:os.system ["echo pwn"]\nflows: []\n'
    resp = _import(client, lead, pid, malicious)
    assert resp.status_code == 422

    malformed = "version: \"1\"\nassets:\n  - asset_key: [unclosed\n"
    resp = _import(client, lead, pid, malformed)
    assert resp.status_code == 422

    duplicate_asset = _yaml_doc().replace("asset_key: db-core", "asset_key: waf-edge")
    resp = _import(client, lead, pid, duplicate_asset)
    assert resp.status_code == 422

    duplicate_key = _yaml_doc().replace("owner_team: DBA-Core", "owner_team: DBA-Core\n    owner_team: Other")
    resp = _import(client, lead, pid, duplicate_key)
    assert resp.status_code == 422

    bad_people = _yaml_doc().replace("component_type: service_api", "component_type: service_api\n    privilege_tier: OPERATOR")
    resp = _import(client, lead, pid, bad_people)
    assert resp.status_code == 422

    bad_component = _yaml_doc().replace("component_type: database", "component_type: mainframe")
    resp = _import(client, lead, pid, bad_component)
    assert resp.status_code == 422

    bad_auth = _yaml_doc().replace("auth_mode: MTLS", "auth_mode: BASIC")
    resp = _import(client, lead, pid, bad_auth)
    assert resp.status_code == 422

    bad_data_class = _yaml_doc().replace("data_classification: [PII]", "data_classification: [SECRET]")
    resp = _import(client, lead, pid, bad_data_class)
    assert resp.status_code == 422

    bad_flag_source = _yaml_doc().replace("has_mfa: true", "_flag_sources: true")
    resp = _import(client, lead, pid, bad_flag_source)
    assert resp.status_code == 422

    alias_bomb = (
        'version: "1"\nassets:\n  - &a\n    asset_key: "a"\n    zone: APP\n'
        "    component_type: service_api\n    owner_team: Team\n    selectors: &s {x: 1}\n"
    )
    for index in range(21):
        alias_bomb += (
            f'  - asset_key: "b{index}"\n    zone: APP\n    component_type: service_api\n'
            "    owner_team: Team\n    selectors: *s\n"
        )
    alias_bomb += "flows: []\n"
    resp = _import(client, lead, pid, alias_bomb)
    assert resp.status_code == 422

    oversize = b"version: \"1\"\nassets: []\nflows: []\n" + b"#" * (2 * 1024 * 1024 + 10)
    resp = _import(client, lead, pid, oversize)
    assert resp.status_code == 413

    empty = client.post(
        f"{API}/projects/{pid}/architecture/import-yaml",
        content=b"",
        headers={**auth(lead), "Content-Type": "application/yaml"},
    )
    assert empty.status_code == 422

    multipart_bad_ext = client.post(
        f"{API}/projects/{pid}/architecture/import-yaml",
        files={"file": ("architecture.txt", _yaml_doc().encode("utf-8"), "text/plain")},
        headers=auth(lead),
    )
    assert multipart_bad_ext.status_code == 422

    multipart_ok = client.post(
        f"{API}/projects/{pid}/architecture/import-yaml",
        files={"file": ("architecture.yaml", _yaml_doc().encode("utf-8"), "application/yaml")},
        data={"mode": "merge"},
        headers=auth(lead),
    )
    assert multipart_ok.status_code == 200, multipart_ok.text
    assert multipart_ok.json()["assets_total"] == 4


def test_import_rbac_rls_and_platform_admin_zero_rows(client, make_token, admin_engine) -> None:
    pid = seed_project(admin_engine, TENANT_A, "Architecture RBAC")
    other_pid = seed_project(admin_engine, TENANT_B, "Architecture Other Tenant")
    lead = make_token("VA_LEAD", TENANT_A, [str(pid)])
    engineer = make_token("VA_ENGINEER", TENANT_A, [str(pid)])
    dev = make_token("DEV_INFRA", TENANT_A, [str(pid)])
    admin = make_token("PLATFORM_ADMIN", TENANT_A, [])
    other_lead = make_token("VA_LEAD", TENANT_B, [str(other_pid)])

    assert _import(client, dev, pid).status_code == 403
    assert _import(client, admin, pid).status_code == 403
    assert _import(client, other_lead, pid).status_code == 404
    assert client.get(f"{API}/projects/{pid}/architecture/export-yaml", headers=auth(admin)).status_code == 403
    assert client.get(f"{API}/projects/{pid}/architecture/template-yaml", headers=auth(admin)).status_code == 403
    assert client.get(f"{API}/projects/{pid}/architecture/export-yaml", headers=auth(dev)).status_code == 200
    assert client.get(f"{API}/projects/{pid}/architecture/template-yaml", headers=auth(dev)).status_code == 200

    assert _import(client, engineer, pid).status_code == 200
    assert len(client.get(f"{API}/projects/{pid}/assets", headers=auth(lead)).json()) == 4
    assert client.get(f"{API}/projects/{other_pid}/assets", headers=auth(other_lead)).json() == []

    with rls_session(tenant_id=TENANT_A, role="PLATFORM_ADMIN", project_scope="*", subject="user-admin") as session:
        assert session.scalar(select(func.count()).select_from(Asset)) == 0


def test_template_yaml_contains_four_zones_people_and_flows_and_imports_cleanly(client, make_token, admin_engine) -> None:
    pid = seed_project(admin_engine, TENANT_A, "Architecture Template")
    lead = make_token("VA_LEAD", TENANT_A, [str(pid)])
    template = client.get(f"{API}/projects/{pid}/architecture/template-yaml", headers=auth(lead))
    assert template.status_code == 200
    assert "application/yaml" in template.headers["content-type"]
    assert "architecture-template.yaml" in template.headers["content-disposition"]
    parsed = yaml.safe_load(template.text)
    assert parsed["version"] == "1"
    assert {item["zone"] for item in parsed["assets"]} == {"EXTERNAL", "DMZ", "APP", "DATA"}
    assert any(item["component_type"] == "people_actor" for item in parsed["assets"])
    assert len(parsed["flows"]) >= 3

    imported = _import(client, lead, pid, template.text)
    assert imported.status_code == 200, imported.text
    body = imported.json()
    assert body["assets_created"] == 4
    assert body["flows_created"] == 3
    lint = client.post(f"{API}/projects/{pid}/diagrams/lint", json={"dfd_xml": body["diagram_xml"]}, headers=auth(lead))
    assert lint.status_code == 200 and lint.json()["ok"] is True
