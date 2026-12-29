from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
from pathlib import Path

import pytest
import yaml

ROOT_DIR = Path(__file__).resolve().parents[2]
COMPOSE_PATH = ROOT_DIR / "deploy" / "docker-compose.yml"
NGINX_CONF = ROOT_DIR / "frontend" / "nginx.conf"
PRECONFIG = ROOT_DIR / "deploy" / "drawio" / "PreConfig.js"
DRAWIO_TS = ROOT_DIR / "frontend" / "src" / "lib" / "drawio.ts"
INDEX_HTML = ROOT_DIR / "frontend" / "index.html"
REALM = ROOT_DIR / "deploy" / "keycloak-realm.json"
ROLES_INIT = ROOT_DIR / "deploy" / "postgres" / "init" / "01_roles.sh"

MANDATED_CSP = (
    "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; "
    "img-src 'self' data:; font-src 'self' data:; connect-src 'self'; frame-ancestors 'self';"
)
EMBED_PARAMS = "embed=1&proto=json&spin=1&noSaveBtn=1&libraries=1&offline=1&format=0"


@pytest.fixture(scope="module")
def compose() -> dict:
    return yaml.safe_load(COMPOSE_PATH.read_text(encoding="utf-8"))


def test_compose_has_required_services(compose: dict) -> None:
    services = compose["services"]
    for name in ("postgres", "backend", "frontend", "drawio-offline"):
        assert name in services, f"missing service {name}"


def test_drawio_offline_is_air_gapped(compose: dict) -> None:
    services = compose["services"]
    drawio = services["drawio-offline"]
    assert "ports" not in drawio, "drawio-offline must not publish any port"
    assert drawio["networks"] == ["drawio-internal"], "drawio-offline must attach ONLY to the internal network"
    networks = compose["networks"]
    assert networks["drawio-internal"].get("internal") is True
    assert networks["data"].get("internal") is True
    # No other service may share the drawio-internal network except the reverse proxy (frontend).
    sharers = [name for name, svc in services.items() if "drawio-internal" in (svc.get("networks") or [])]
    assert sorted(sharers) == ["drawio-offline", "frontend"]
    # Draw.io cloud integrations are disabled by mounting the hardened PreConfig/PostConfig.
    volumes = " ".join(drawio.get("volumes", []))
    assert "PreConfig.js:/usr/local/tomcat/webapps/draw/js/PreConfig.js" in volumes
    assert "PostConfig.js:/usr/local/tomcat/webapps/draw/js/PostConfig.js" in volumes


def test_nginx_sets_exact_csp_for_drawio_and_proxies_to_internal_container() -> None:
    conf = NGINX_CONF.read_text(encoding="utf-8")
    drawio_block = conf[conf.index("location /drawio/") :]
    drawio_block = drawio_block[: drawio_block.index("location / {")]
    assert f'add_header Content-Security-Policy "{MANDATED_CSP}" always;' in drawio_block
    assert "set $drawio_upstream http://drawio-offline:8080;" in drawio_block
    assert "rewrite ^/drawio/(.*)$ /$1 break;" in drawio_block
    assert "proxy_pass $drawio_upstream;" in drawio_block
    assert "proxy_hide_header Content-Security-Policy;" in drawio_block
    # App shell CSP: no inline scripts, no external connect-src.
    assert "script-src 'self'" in conf
    assert "connect-src 'self'" in conf
    assert "frame-src 'self'" in conf


def test_nginx_allows_large_background_va_jobs_without_buffering() -> None:
    conf = NGINX_CONF.read_text(encoding="utf-8")
    jobs_start = conf.index("location ~ ^/api/v1/projects/[^/]+/ingest/va/jobs")
    jobs_block = conf[jobs_start : conf.index("location /api/", jobs_start)]
    assert "client_max_body_size 1024m;" in jobs_block
    assert "proxy_request_buffering off;" in jobs_block
    assert "proxy_read_timeout 600s;" in jobs_block
    assert "proxy_send_timeout 600s;" in jobs_block
    assert "proxy_pass $backend_upstream;" in jobs_block
    # Existing general API route remains bounded at 100MB.
    api_block = conf[conf.index("location /api/") : conf.index("location = /drawio")]
    assert "client_max_body_size 100m;" in api_block


def test_drawio_preconfig_disables_cloud_and_ai_features() -> None:
    js = PRECONFIG.read_text(encoding="utf-8")
    for flag in (
        "enableWebFonts: false",
        "enableAi: false",
        "enableChatGpt: false",
        "enableAiClipboard: false",
        "enableRealtime: false",
        "enableServiceWorker: false",
        "enableCustomLibraries: false",
        "enableCustomGitLabUrl: false",
        "enableExportUrl: false",
    ):
        assert flag in js, f"PreConfig.js missing {flag}"
    assert "window.EXPORT_URL = null" in js
    assert "urlParams['offline'] = '1'" in js


def test_frontend_embed_params_and_strict_origin_check() -> None:
    ts = DRAWIO_TS.read_text(encoding="utf-8")
    assert f'DRAWIO_EMBED_PARAMS = "{EMBED_PARAMS}"' in ts
    assert "event.origin" in ts
    assert "isTrustedDrawioOrigin" in ts
    assert "return origin === expectedOrigin" in ts


def test_index_html_has_no_inline_script_for_csp_script_src_self() -> None:
    html = INDEX_HTML.read_text(encoding="utf-8")
    scripts = re.findall(r"<script[^>]*>(.*?)</script>", html, flags=re.DOTALL | re.IGNORECASE)
    assert scripts == [""], "index.html must not contain inline scripts (CSP script-src 'self')"
    assert 'src="/src/main.tsx"' in html
    assert "fonts.googleapis" not in html and "cdn." not in html


def test_keycloak_realm_defines_four_role_groups_and_audience_mappers() -> None:
    realm = json.loads(REALM.read_text(encoding="utf-8"))
    role_names = {r["name"] for r in realm["roles"]["realm"]}
    assert role_names == {"PLATFORM_ADMIN", "VA_LEAD", "VA_ENGINEER", "DEV_INFRA"}
    frontend = next(c for c in realm["clients"] if c["clientId"] == "sac-tm-frontend")
    assert frontend["publicClient"] is True
    assert frontend["directAccessGrantsEnabled"] is False
    assert frontend["attributes"]["pkce.code.challenge.method"] == "S256"
    mappers = {m["name"]: m for m in frontend["protocolMappers"]}
    assert mappers["audience-sac-tm-backend"]["config"]["included.client.audience"] == "sac-tm-backend"
    assert mappers["tenant-id-claim"]["config"]["claim.name"] == "tenant_id"
    assert mappers["project-ids-claim"]["config"]["claim.name"] == "project_ids"
    assert any(c["clientId"] == "sac-tm-backend" and c.get("bearerOnly") for c in realm["clients"])
    users = {u["username"]: u for u in realm["users"]}
    assert set(users) == {"va-lead", "va-engineer", "dev-infra", "sac-admin"}
    assert {u["realmRoles"][0] for u in users.values()} == role_names


def test_postgres_init_creates_least_privilege_roles() -> None:
    script = ROLES_INIT.read_text(encoding="utf-8")
    assert "CREATE ROLE sac_owner" in script and "NOSUPERUSER" in script and "NOBYPASSRLS" in script
    assert "CREATE ROLE sac_app_user" in script and "NOBYPASSRLS" in script
    assert "ALTER SCHEMA public OWNER TO sac_owner" in script
    assert "REVOKE CREATE ON SCHEMA public FROM PUBLIC" in script


@pytest.mark.skipif(shutil.which("docker") is None, reason="docker CLI not available")
def test_docker_compose_config_is_valid() -> None:
    env = {
        **os.environ,
        "SAC_KMS_LOCAL_KEK_B64": "MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY=",
    }
    result = subprocess.run(
        ["docker", "compose", "-f", str(COMPOSE_PATH), "config", "--quiet"],
        capture_output=True,
        text=True,
        env=env,
        timeout=60,
    )
    assert result.returncode == 0, result.stderr
