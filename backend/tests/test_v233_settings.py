from __future__ import annotations

import httpx

from conftest import create_project, login, simple_nessus, upload


def test_ai_settings_defaults_and_role_permissions(client):
    lead = login(client, "lead")
    admin = login(client, "admin")
    engineer = login(client, "engineer")
    dev = login(client, "dev")

    default = client.get("/api/v1/settings/ai", headers=lead)
    assert default.status_code == 200
    ai = default.json()["ai"]
    assert ai["provider"] == "internal"
    assert ai["can_edit"] is True
    assert ai["api_key_configured"] is False
    assert ai["enable_ai_advisory"] is False
    assert "{component}" in ai["system_prompt"]
    assert ai["default_system_prompt"] == ai["system_prompt"]
    assert "internal" in ai["providers"]

    assert client.get("/api/v1/settings/ai", headers=admin).json()["ai"]["can_edit"] is True
    assert client.get("/api/v1/settings/ai", headers=dev).json()["ai"]["can_edit"] is False
    assert client.put("/api/v1/settings/ai", headers=dev, json={"provider": "ollama"}).status_code == 403
    denied = client.put("/api/v1/settings/ai", headers=engineer, json={"provider": "ollama"})
    assert denied.status_code == 403 and denied.json()["detail"]["code"] == "FORBIDDEN"
    assert client.get("/api/v1/settings/ai").status_code == 401


def test_ai_settings_update_persist_mask_key_and_audit(client):
    lead = login(client, "lead")
    admin = login(client, "admin")

    updated = client.put(
        "/api/v1/settings/ai",
        headers=lead,
        json={
            "provider": "ollama",
            "endpoint": "http://10.0.0.5:11434/v1/chat/completions",
            "model": "evat-internal",
            "api_key": "super-secret-key-123456",
            "timeout_seconds": 30,
            "temperature": 0.2,
            "max_tokens": 600,
            "system_prompt": "Prompt tùy chỉnh cho {component} — {category}",
            "enable_ai_advisory": True,
        },
    )
    assert updated.status_code == 200, updated.text
    assert "super-secret-key-123456" not in updated.text
    ai = updated.json()["ai"]
    assert ai["provider"] == "ollama"
    assert ai["endpoint"] == "http://10.0.0.5:11434/v1/chat/completions"
    assert ai["model"] == "evat-internal"
    assert ai["api_key_configured"] is True
    assert ai["timeout_seconds"] == 30
    assert ai["temperature"] == 0.2
    assert ai["max_tokens"] == 600
    assert ai["system_prompt"].startswith("Prompt tùy chỉnh")
    assert ai["enable_ai_advisory"] is True
    assert ai["ai_endpoint_configured"] is True

    fetched = client.get("/api/v1/settings/ai", headers=lead)
    assert "super-secret-key-123456" not in fetched.text
    assert fetched.json()["ai"]["model"] == "evat-internal"
    health = client.get("/api/v1/health").json()
    assert health["flags"]["enable_ai_advisory"] is True
    admin_settings = client.get("/api/v1/admin/settings", headers=admin).json()
    assert admin_settings["flags"]["enable_ai_advisory"] is True
    assert admin_settings["flags"]["ai_endpoint_configured"] is True

    logs = client.get("/api/v1/admin/audit-logs?action=settings.ai_updated", headers=admin)
    assert logs.status_code == 200
    entries = logs.json()["logs"]
    assert entries and entries[0]["detail"]["provider"] == "ollama"
    assert "api_key" in entries[0]["detail"]["changed"]
    assert "super-secret-key-123456" not in logs.text

    cleared = client.put("/api/v1/settings/ai", headers=lead, json={"clear_api_key": True, "enable_ai_advisory": False})
    assert cleared.status_code == 200
    assert cleared.json()["ai"]["api_key_configured"] is False
    assert cleared.json()["ai"]["enable_ai_advisory"] is False

    by_admin = client.put(
        "/api/v1/settings/ai",
        headers=admin,
        json={"provider": "zdr_gateway", "endpoint": "https://zdr.noibo.local/v1/chat", "reset_prompt": True},
    )
    assert by_admin.status_code == 200
    assert by_admin.json()["ai"]["provider"] == "zdr_gateway"
    assert by_admin.json()["ai"]["system_prompt"] == by_admin.json()["ai"]["default_system_prompt"]


def test_ai_settings_validation(client):
    lead = login(client, "lead")

    invalid_cases = [
        ({"provider": "unknown"}, "INVALID_AI_PROVIDER"),
        ({"endpoint": "ftp://internal/llm"}, "INVALID_AI_ENDPOINT"),
        ({"endpoint": "http://user:pass@internal/llm"}, "INVALID_AI_ENDPOINT"),
        ({"timeout_seconds": 0}, "INVALID_AI_TIMEOUT"),
        ({"temperature": 3}, "INVALID_AI_TEMPERATURE"),
        ({"max_tokens": 10}, "INVALID_AI_MAX_TOKENS"),
        ({"system_prompt": "   "}, "INVALID_AI_PROMPT"),
        ({"enable_ai_advisory": True}, "AI_ENDPOINT_REQUIRED"),
    ]
    for payload, code in invalid_cases:
        response = client.put("/api/v1/settings/ai", headers=lead, json=payload)
        assert response.status_code == 422, (payload, response.text)
        assert response.json()["detail"]["code"] == code

    # Validation failure must not persist partial changes.
    current = client.get("/api/v1/settings/ai", headers=lead).json()["ai"]
    assert current["provider"] == "internal"
    assert current["enable_ai_advisory"] is False


def test_ai_advisory_uses_saved_provider_and_prompt(client, monkeypatch):
    lead = login(client, "lead")
    pid = create_project(client, lead, name="AI Settings", code="AI-SET")
    nessus = simple_nessus(
        [
            {
                "ip": "10.30.0.5",
                "name": "mystery",
                "items": [
                    {
                        "attrs": {"port": "0", "protocol": "tcp", "severity": "2", "pluginID": "55555", "pluginFamily": "Misc"},
                        "plugin_name": "Odd banner detected",
                        "risk_factor": "Medium",
                    }
                ],
            }
        ]
    )
    assert upload(client, lead, pid, "nessus", "odd.nessus", nessus).status_code == 200
    matrix = client.get(f"/api/v1/projects/{pid}/stride", headers=lead).json()
    row = matrix["rows"][0]

    configured = client.put(
        "/api/v1/settings/ai",
        headers=lead,
        json={
            "provider": "openai_compatible",
            "endpoint": "http://10.0.0.9:8080/v1/chat/completions",
            "model": "evat-test-model",
            "api_key": "test-key-abc",
            "system_prompt": "SYSTEM {component}|{kind}|{trust_boundary}|{category}|{guided_prompts}|{evidence}",
            "enable_ai_advisory": True,
        },
    )
    assert configured.status_code == 200, configured.text

    captured: dict = {}

    class FakeResponse:
        def raise_for_status(self):
            return None

        def json(self):
            return {"choices": [{"message": {"content": "Gợi ý kiểm tra UNVERIFIED"}}]}

    def fake_post(url, **kwargs):
        captured["url"] = url
        captured.update(kwargs)
        return FakeResponse()

    monkeypatch.setattr(httpx, "post", fake_post)
    advisory = client.post(
        f"/api/v1/projects/{pid}/stride/advisory",
        headers=lead,
        json={"target_type": "NODE_CLUSTER", "target_key": row["target_key"], "stride_category": "S", "question": "Có log không?"},
    )
    assert advisory.status_code == 200, advisory.text
    body = advisory.json()
    assert body["advisory"] == "Gợi ý kiểm tra UNVERIFIED"
    assert body["verification_status"] == "UNVERIFIED"
    assert body["model"] == "evat-test-model"
    assert captured["url"] == "http://10.0.0.9:8080/v1/chat/completions"
    assert captured["headers"]["Authorization"] == "Bearer test-key-abc"
    payload = captured["json"]
    assert payload["model"] == "evat-test-model"
    assert payload["max_tokens"] == 400
    content = payload["messages"][0]["content"]
    assert content.startswith("SYSTEM ")
    assert "Hạng mục" not in content
    assert "S" in content and "Có log không?" in content
