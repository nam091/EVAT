from __future__ import annotations

import json
from uuid import uuid4

from app.adapters.ai_disabled import DisabledAiAdapter
from tests.conftest import auth
from tests.helpers import TENANT_A, link_finding_asset, seed_asset, seed_finding, seed_flow, seed_project
from tests.test_ai_gateway import MockAiProvider

API = "/api/v1"
SENTINEL = "SECRET-OWNER-XYZ-991"


def _seed_ai_project(admin_engine, *, ai_policy: str = "CLOUD_ZDR", glossary_terms: list[str] | None = None):
    pid = seed_project(admin_engine, TENANT_A, f"M4 AI Enrich {uuid4().hex[:8]}", ai_policy=ai_policy, glossary_terms=glossary_terms or [])
    seed_asset(
        admin_engine,
        TENANT_A,
        pid,
        "svc-a",
        owner_team=SENTINEL,
        zone="APP",
        selectors={"component_type": "service_api", "fqdn": "secret.example.local", "k8s_workload": SENTINEL},
        exposure_flags={"is_public_ingress": True},
    )
    seed_asset(admin_engine, TENANT_A, pid, "svc-b", owner_team="Team-Data", zone="DATA", selectors={"component_type": "database"})
    seed_flow(admin_engine, TENANT_A, pid, "svc-a->svc-b:https", source="svc-a", target="svc-b", auth_mode="JWT", op_type="WRITE", data_class=["PII"])
    return pid


def _items_payload() -> str:
    return json.dumps(
        {
            "items": [
                {
                    "target_id": "NODE_01",
                    "title": "Public API needs WAF review",
                    "severity": "High",
                    "evidence_flag": "exposure_flags.is_public_ingress=true",
                    "rationale": "The projected node exposes a public ingress flag.",
                    "recommendation": "Confirm WAF blocking and rate limiting.",
                }
            ]
        }
    )


def test_ai_enrich_requires_cloud_zdr_and_writer_role(client, container, admin_engine, make_token) -> None:
    disabled_pid = _seed_ai_project(admin_engine, ai_policy="DISABLED")
    lead = auth(make_token("VA_LEAD", TENANT_A, [str(disabled_pid)]))
    response = client.post(f"{API}/projects/{disabled_pid}/risks/ai-enrich", headers=lead)
    assert response.status_code == 403
    assert response.json()["detail"]["code"] == "ai_policy_disabled"

    pid = _seed_ai_project(admin_engine, ai_policy="CLOUD_ZDR")
    dev = auth(make_token("DEV_INFRA", TENANT_A, [str(pid)]))
    assert client.post(f"{API}/projects/{pid}/risks/ai-enrich", headers=dev).status_code == 403
    platform = auth(make_token("PLATFORM_ADMIN", TENANT_A, []))
    assert client.post(f"{API}/projects/{pid}/risks/ai-enrich", headers=platform).status_code == 403


def test_ai_enrich_is_grounded_zero_leak_and_pending_review(client, container, admin_engine, make_token) -> None:
    pid = _seed_ai_project(admin_engine, ai_policy="CLOUD_ZDR")
    token = make_token("VA_LEAD", TENANT_A, [str(pid)])
    mock = MockAiProvider(_items_payload())
    container.ai_provider = mock
    response = client.post(f"{API}/projects/{pid}/risks/ai-enrich", headers=auth(token))
    assert response.status_code == 200, response.text
    body = response.json()
    assert body["created"] == 1
    assert body["dropped"] == 0
    risk = body["risks"][0]
    assert risk["source_origin"] == "AI_ADVISORY"
    assert risk["review_status"] == "PENDING"
    assert risk["target_type"] == "NODE"
    assert risk["asset_key"] == "svc-a"
    assert risk["rule_id"].startswith("AI-RISK-")
    assert risk["condition_tree"] == {
        "op": "AND",
        "children": [{"type": "exposure_flag", "flag": "is_public_ingress", "value": True}],
    }
    serialized = json.dumps(body, ensure_ascii=False)
    assert SENTINEL not in serialized
    assert "secret.example.local" not in serialized
    assert SENTINEL not in json.dumps(mock.calls[0].user_payload, ensure_ascii=False)
    assert "secret.example.local" not in json.dumps(mock.calls[0].user_payload, ensure_ascii=False)
    assert mock.calls[0].user_payload["nodes"][0]["exposure_flags"]["is_public_ingress"] is True

    second = client.post(f"{API}/projects/{pid}/risks/ai-enrich", headers=auth(token))
    assert second.status_code == 200
    assert second.json()["created"] == 0
    assert second.json()["skipped"] == 1

    events = container.audit_sink.read_events(limit=200)
    enriched = [record for record in events if record["event"]["event_type"] == "risks.ai_enriched"]
    assert len(enriched) == 2
    assert SENTINEL not in json.dumps(enriched, ensure_ascii=False)
    assert "secret.example.local" not in json.dumps(enriched, ensure_ascii=False)


def test_ai_enrich_provider_disabled_guardrail_and_invalid_response(client, container, admin_engine, make_token) -> None:
    pid = _seed_ai_project(admin_engine, ai_policy="CLOUD_ZDR")
    token = make_token("VA_LEAD", TENANT_A, [str(pid)])
    container.ai_provider = DisabledAiAdapter()
    unavailable = client.post(f"{API}/projects/{pid}/risks/ai-enrich", headers=auth(token))
    assert unavailable.status_code == 503
    assert unavailable.json()["detail"]["code"] == "ai_provider_unavailable"

    container.ai_provider = MockAiProvider("not-json")
    invalid = client.post(f"{API}/projects/{pid}/risks/ai-enrich", headers=auth(token))
    assert invalid.status_code == 502
    assert invalid.json()["detail"]["code"] == "ai_invalid_response"

    guard_pid = _seed_ai_project(admin_engine, ai_policy="CLOUD_ZDR", glossary_terms=["APP"])
    container.ai_provider = MockAiProvider(_items_payload())
    guard = client.post(f"{API}/projects/{guard_pid}/risks/ai-enrich", headers=auth(make_token("VA_LEAD", TENANT_A, [str(guard_pid)])))
    assert guard.status_code == 422
    assert guard.json()["detail"]["code"] == "guardrail_violation"


def test_posture_check_api_returns_five_blocks_and_audits(client, container, admin_engine, make_token) -> None:
    pid = seed_project(admin_engine, TENANT_A, "M4 Posture API")
    ext_id = seed_asset(admin_engine, TENANT_A, pid, "ext-user", zone="EXTERNAL", selectors={"component_type": "external_user"}, exposure_flags={"is_public_ingress": False})
    ing_id = seed_asset(admin_engine, TENANT_A, pid, "ing-public", zone="DMZ", selectors={"component_type": "ingress_gateway"}, exposure_flags={"is_public_ingress": True, "has_network_policy_ingress": False})
    app_id = seed_asset(admin_engine, TENANT_A, pid, "svc-app", zone="APP", selectors={"component_type": "service_api"}, exposure_flags={"has_network_policy_ingress": False, "runs_as_root_or_privileged": True})
    db_id = seed_asset(admin_engine, TENANT_A, pid, "db-core", zone="DATA", selectors={"component_type": "database"}, exposure_flags={"has_network_policy_ingress": False})
    seed_flow(admin_engine, TENANT_A, pid, "ext-user->ing-public:https", source="ext-user", target="ing-public", auth_mode="JWT")
    seed_flow(admin_engine, TENANT_A, pid, "ing-public->svc-app:https", source="ing-public", target="svc-app", auth_mode="JWT")
    seed_flow(admin_engine, TENANT_A, pid, "svc-app->db-core:postgres-tls", source="svc-app", target="db-core", auth_mode="MTLS")
    finding_id = seed_finding(admin_engine, TENANT_A, pid, title="Ingress CVE", jira_tag="VA-CVE", severity="Critical", rule_id="CVE-2026-0001", target_key="ing-public")
    link_finding_asset(admin_engine, TENANT_A, pid, finding_id, ing_id)

    lead = auth(make_token("VA_LEAD", TENANT_A, [str(pid)]))
    engineer = auth(make_token("VA_ENGINEER", TENANT_A, [str(pid)]))
    dev = auth(make_token("DEV_INFRA", TENANT_A, [str(pid)]))
    platform = auth(make_token("PLATFORM_ADMIN", TENANT_A, []))
    for payload in (
        {
            "target_type": "NODE",
            "asset_id": str(ing_id),
            "rule_id": "MANUAL-ING",
            "title": "Public ingress CVE",
            "severity": "High",
            "condition_tree": {"op": "AND", "children": [{"type": "exposure_flag", "flag": "is_public_ingress", "value": True}, {"type": "finding_match", "jira_tag": "VA-CVE", "severities": ["Critical", "High"]}]},
            "required_privilege": "ANONYMOUS",
            "granted_privilege": "OPERATOR",
        },
        {
            "target_type": "NODE",
            "asset_id": str(app_id),
            "rule_id": "MANUAL-APP",
            "title": "APP no NetPol",
            "severity": "High",
            "condition_tree": {"op": "AND", "children": [{"type": "exposure_flag", "flag": "has_network_policy_ingress", "value": False}]},
            "required_privilege": "OPERATOR",
            "granted_privilege": "PRIVILEGED_ADMIN",
        },
    ):
        assert client.post(f"{API}/projects/{pid}/risks", json=payload, headers=lead).status_code == 201

    response = client.post(f"{API}/projects/{pid}/simulations/posture-check", headers=engineer)
    assert response.status_code == 200, response.text
    body = response.json()
    assert body["confidence"]["score"] >= 0
    assert len(body["toxic_combinations"]) == 4
    assert len(body["dynamic_playbooks"]) == 3
    assert body["blast_radius"]
    assert body["summary"]["total_checks"] == 7
    checks = {check["id"]: check for check in [*body["toxic_combinations"], *body["dynamic_playbooks"]]}
    assert checks["TC-04"]["status"] == "FAIL"
    assert checks["PB-01"]["status"] == "FAIL"
    assert checks["PB-01"]["replay_params"]["entry_asset_id"] == str(ext_id)
    assert checks["PB-01"]["replay_params"]["target_asset_id"] == str(db_id)
    assert body["choke_points"]

    assert client.post(f"{API}/projects/{pid}/simulations/posture-check", headers=dev).status_code == 200
    assert client.post(f"{API}/projects/{pid}/simulations/posture-check", headers=platform).status_code == 403
    events = [record["event"]["event_type"] for record in container.audit_sink.read_events(limit=300)]
    assert "posture.checked" in events


def test_risk_crud_validation_and_rbac(client, admin_engine, make_token) -> None:
    pid = seed_project(admin_engine, TENANT_A, "M4 Risk CRUD")
    seed_asset(admin_engine, TENANT_A, pid, "svc-a", zone="APP", selectors={"component_type": "service_api"})
    seed_asset(admin_engine, TENANT_A, pid, "svc-b", zone="DATA", selectors={"component_type": "database"})
    seed_flow(admin_engine, TENANT_A, pid, "svc-a->svc-b:https", source="svc-a", target="svc-b", auth_mode="JWT")
    assets = client.get(f"{API}/projects/{pid}/assets", headers=auth(make_token("VA_LEAD", TENANT_A, [str(pid)]))).json()
    by_key = {asset["asset_key"]: asset for asset in assets}
    lead = auth(make_token("VA_LEAD", TENANT_A, [str(pid)]))
    engineer = auth(make_token("VA_ENGINEER", TENANT_A, [str(pid)]))
    dev = auth(make_token("DEV_INFRA", TENANT_A, [str(pid)]))
    platform = auth(make_token("PLATFORM_ADMIN", TENANT_A, []))

    payload = {
        "target_type": "NODE",
        "asset_id": by_key["svc-a"]["asset_id"],
        "rule_id": "MANUAL-001",
        "title": "Rủi ro thủ công",
        "severity": "High",
        "condition_tree": {"op": "AND", "children": [{"type": "exposure_flag", "flag": "is_public_ingress", "value": True}]},
        "required_privilege": "ANONYMOUS",
        "granted_privilege": "OPERATOR",
    }
    created = client.post(f"{API}/projects/{pid}/risks", json=payload, headers=engineer)
    assert created.status_code == 201, created.text
    risk_id = created.json()["risk_id"]
    assert client.get(f"{API}/projects/{pid}/risks", headers=dev).status_code == 200
    assert client.post(f"{API}/projects/{pid}/risks", json=payload, headers=dev).status_code == 403
    assert client.patch(f"{API}/projects/{pid}/risks/{risk_id}", json={"review_status": "CONFIRMED"}, headers=dev).status_code == 403
    assert client.delete(f"{API}/projects/{pid}/risks/{risk_id}", headers=dev).status_code == 403
    assert client.get(f"{API}/projects/{pid}/risks", headers=platform).status_code == 403

    bad_target = dict(payload, target_type="FLOW", flow_id=None)
    assert client.post(f"{API}/projects/{pid}/risks", json=bad_target, headers=lead).status_code == 422
    bad_tree = dict(payload, rule_id="MANUAL-002", condition_tree={"op": "AND", "children": [{"type": "bogus"}]})
    assert client.post(f"{API}/projects/{pid}/risks", json=bad_tree, headers=lead).status_code == 422
    duplicate = client.post(f"{API}/projects/{pid}/risks", json=payload, headers=lead)
    assert duplicate.status_code == 409

    updated = client.patch(
        f"{API}/projects/{pid}/risks/{risk_id}",
        json={"review_status": "MITIGATED", "compensating_control": "WAF blocking"},
        headers=lead,
    )
    assert updated.status_code == 200
    assert updated.json()["review_status"] == "MITIGATED"
    assert updated.json()["compensating_control"] == "WAF blocking"
    assert client.delete(f"{API}/projects/{pid}/risks/{risk_id}", headers=lead).status_code == 204
    assert client.delete(f"{API}/projects/{pid}/risks/{risk_id}", headers=lead).status_code == 404
