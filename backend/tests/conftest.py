from __future__ import annotations

import io
import os
import sys
import tempfile
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SAMPLES = ROOT / "samples"

os.environ.setdefault("EVAT_DATABASE_URL", "postgresql+psycopg2://evat_app:evat_app_pwd@127.0.0.1:55432/evat_test")
os.environ.setdefault("EVAT_MIGRATION_DATABASE_URL", "postgresql+psycopg2://evat_owner:evat_owner_pwd@127.0.0.1:55432/evat_test")
os.environ.setdefault("EVAT_AUTO_MIGRATE", "false")
os.environ.setdefault("EVAT_SEED_DEMO_USERS", "true")
os.environ.setdefault("EVAT_JWT_SECRET", "evat-test-secret")
os.environ.setdefault("EVAT_EVIDENCE_DIR", str(Path(tempfile.gettempdir()) / "evat-test-evidences"))

BACKEND_DIR = ROOT / "backend"
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

import pytest  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402
from sqlalchemy import text  # noqa: E402

from app.core.db import OwnerSessionLocal, reset_engines  # noqa: E402
from app.main import app, run_migrations, seed_demo_users  # noqa: E402

ALL_TABLES = (
    "tenants",
    "users",
    "app_settings",
    "projects",
    "ingest_batches",
    "graph_nodes",
    "graph_edges",
    "findings",
    "finding_verifications",
    "stride_assessments",
    "assessment_snapshots",
    "audit_logs",
    "evidence_attachments",
    "knowledge_overrides",
)


def truncate_all() -> None:
    session = OwnerSessionLocal()
    try:
        session.execute(text(f"TRUNCATE {', '.join(ALL_TABLES)} RESTART IDENTITY CASCADE"))
        session.commit()
    finally:
        session.close()


@pytest.fixture(scope="session", autouse=True)
def migrated_database():
    reset_engines()
    run_migrations()
    yield


@pytest.fixture(scope="session")
def client():
    with TestClient(app) as test_client:
        yield test_client


@pytest.fixture(autouse=True)
def clean_database(client):
    truncate_all()
    seed_demo_users()
    yield


def login(client: TestClient, username: str, password: str = "Evat@2026") -> dict[str, str]:
    response = client.post("/api/v1/auth/login", json={"username": username, "password": password})
    assert response.status_code == 200, response.text
    return {"Authorization": f"Bearer {response.json()['access_token']}"}


def create_project(client: TestClient, headers: dict[str, str], name: str = "Dự án kiểm thử", code: str | None = None, **extra) -> str:
    payload = {"name": name, **extra}
    if code:
        payload["code"] = code
    response = client.post("/api/v1/projects", headers=headers, json=payload)
    assert response.status_code == 201, response.text
    return response.json()["id"]


def upload(
    client: TestClient,
    headers: dict[str, str],
    project_id: str,
    kind: str,
    filename: str,
    data: bytes,
    source_mode: str | None = None,
):
    files = {"file": (filename, data)}
    form = {"source_mode": source_mode} if source_mode is not None else None
    return client.post(f"/api/v1/projects/{project_id}/ingest/{kind}", headers=headers, files=files, data=form)


def sample_bytes(relative: str) -> bytes:
    return (SAMPLES / relative).read_bytes()


def ingest_full_sample(client: TestClient, headers: dict[str, str], project_id: str) -> None:
    for kind, relative in (
        ("network", "network/enterprise-network.yaml"),
        ("nessus", "nessus/scan.nessus"),
        ("k8s", "k8s/live_snapshot.json"),
        ("ad", "ad/bloodhound.json"),
    ):
        response = upload(client, headers, project_id, kind, Path(relative).name, sample_bytes(relative))
        assert response.status_code == 200, f"{kind}: {response.text}"


def make_zip(entries: dict[str, bytes]) -> bytes:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) as archive:
        for name, payload in entries.items():
            archive.writestr(name, payload)
    return buffer.getvalue()


def simple_nessus(hosts: list[dict]) -> bytes:
    parts = ['<?xml version="1.0" encoding="UTF-8"?><NessusClientData_v2><Report name="t">']
    for host in hosts:
        parts.append(f'<ReportHost name="{host.get("fqdn") or host.get("ip") or host["name"]}"><HostProperties>')
        if host.get("ip"):
            parts.append(f'<tag name="host-ip">{host["ip"]}</tag>')
        if host.get("fqdn"):
            parts.append(f'<tag name="host-fqdn">{host["fqdn"]}</tag>')
        if host.get("name"):
            parts.append(f'<tag name="hostname">{host["name"]}</tag>')
        parts.append("</HostProperties>")
        for item in host.get("items", []):
            attrs = " ".join(f'{k}="{v}"' for k, v in item.get("attrs", {}).items())
            parts.append(f"<ReportItem {attrs}>")
            for key in ("plugin_name", "description", "solution", "risk_factor", "cvss3_base_score", "cvss3_vector", "plugin_family"):
                if key in item:
                    parts.append(f"<{key}>{item[key]}</{key}>")
            for cve in item.get("cves", []):
                parts.append(f"<cve>{cve}</cve>")
            for cwe in item.get("cwes", []):
                parts.append(f"<cwe>{cwe}</cwe>")
            parts.append("</ReportItem>")
        parts.append("</ReportHost>")
    parts.append("</Report></NessusClientData_v2>")
    return "".join(parts).encode("utf-8")


def simple_k8s_yaml(namespace: str = "ns1", name: str = "web", replicas: int = 1) -> bytes:
    return f"""
apiVersion: apps/v1
kind: Deployment
metadata:
  name: {name}
  namespace: {namespace}
  labels:
    app: {name}
spec:
  replicas: {replicas}
  selector:
    matchLabels:
      app: {name}
  template:
    metadata:
      labels:
        app: {name}
        app.kubernetes.io/component: web
    spec:
      containers:
        - name: app
          image: example/app:1.0.0
          resources:
            limits:
              cpu: 100m
              memory: 128Mi
          securityContext:
            runAsNonRoot: true
            allowPrivilegeEscalation: false
            readOnlyRootFilesystem: true
""".encode("utf-8")
