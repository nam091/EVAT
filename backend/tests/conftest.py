from __future__ import annotations

import base64
import json
import os
import time
from pathlib import Path
from typing import Any, Callable, Iterable
from uuid import UUID, uuid4

import pytest
from sqlalchemy import create_engine, text
from sqlalchemy.engine import URL, make_url

BACKEND_DIR = Path(__file__).resolve().parents[1]
ROOT_DIR = BACKEND_DIR.parent

TEST_DB_NAME = "sac_tm_test"
ADMIN_DSN = os.environ.get(
    "SAC_TEST_ADMIN_DSN",
    "postgresql+psycopg2://postgres:postgres_dev_pwd@127.0.0.1:55432/postgres",
)
OWNER_PWD = "sac_owner_test_pwd"
APP_PWD = "sac_app_test_pwd"
TEST_KEK_B64 = base64.b64encode(bytes(range(32))).decode("ascii")
TEST_ISSUER = "https://sso.test.local/realms/sac-tm"
TEST_AUDIENCE = "sac-tm-backend"
TEST_KID = "test-key-1"

_admin_url = make_url(ADMIN_DSN)


def dsn(user: str, password: str, database: str) -> str:
    return URL.create(
        "postgresql+psycopg2",
        username=user,
        password=password,
        host=_admin_url.host,
        port=_admin_url.port,
        database=database,
    ).render_as_string(hide_password=False)


APP_DSN = dsn("sac_app_user", APP_PWD, TEST_DB_NAME)
OWNER_DSN = dsn("sac_owner", OWNER_PWD, TEST_DB_NAME)
SUPER_DSN = dsn(_admin_url.username, _admin_url.password or "", TEST_DB_NAME)

# Environment must be configured before any app module reads Settings.
os.environ.update(
    {
        "SAC_APP_ENV": "test",
        "SAC_DATABASE_URL": APP_DSN,
        "SAC_MIGRATION_DATABASE_URL": OWNER_DSN,
        "SAC_KEYCLOAK_ISSUER": TEST_ISSUER,
        "SAC_KEYCLOAK_AUDIENCE": TEST_AUDIENCE,
        "SAC_KMS_PROVIDER": "local",
        "SAC_KMS_LOCAL_KEK_B64": TEST_KEK_B64,
        "SAC_KMS_LOCAL_KEY_ID": "sac-tm-test-kek-v1",
        "SAC_AUDIT_SINK": "file",
        "SAC_AUDIT_FILE_PATH": "/tmp/sac_tm_test_audit.jsonl",
        "SAC_INGEST_TMP_DIR": "/tmp/sac_tm_test_ingest",
        "SAC_AI_PROVIDER": "disabled",
        "SAC_DRAWIO_PUBLIC_PATH": "/drawio/",
    }
)


@pytest.fixture(scope="session", autouse=True)
def database() -> Iterable[None]:
    admin = create_engine(ADMIN_DSN, isolation_level="AUTOCOMMIT")
    with admin.connect() as conn:
        for role, pwd in (("sac_owner", OWNER_PWD), ("sac_app_user", APP_PWD)):
            exists = conn.execute(text("SELECT 1 FROM pg_roles WHERE rolname = :r"), {"r": role}).scalar()
            if not exists:
                conn.exec_driver_sql(
                    f"CREATE ROLE {role} LOGIN PASSWORD '{pwd}' NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS"
                )
            else:
                conn.exec_driver_sql(
                    f"ALTER ROLE {role} WITH LOGIN PASSWORD '{pwd}' NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS"
                )
        conn.execute(
            text("SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE datname = :d AND pid <> pg_backend_pid()"),
            {"d": TEST_DB_NAME},
        )
        conn.exec_driver_sql(f'DROP DATABASE IF EXISTS "{TEST_DB_NAME}"')
        conn.exec_driver_sql(f'CREATE DATABASE "{TEST_DB_NAME}" OWNER sac_owner')
    admin.dispose()

    bootstrap = create_engine(SUPER_DSN, isolation_level="AUTOCOMMIT")
    with bootstrap.connect() as conn:
        conn.exec_driver_sql("ALTER SCHEMA public OWNER TO sac_owner")
        conn.exec_driver_sql("GRANT USAGE ON SCHEMA public TO sac_app_user")
        conn.exec_driver_sql("REVOKE CREATE ON SCHEMA public FROM PUBLIC")
    bootstrap.dispose()

    from alembic import command
    from alembic.config import Config

    cfg = Config(str(BACKEND_DIR / "alembic.ini"))
    cfg.set_main_option("script_location", str(BACKEND_DIR / "alembic"))
    cfg.set_main_option("sqlalchemy.url", OWNER_DSN)
    command.upgrade(cfg, "head")
    yield


@pytest.fixture(scope="session")
def rsa_keys() -> dict[str, Any]:
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    from jwt.algorithms import RSAAlgorithm

    private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    private_pem = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )
    public_key = private_key.public_key()
    jwk = json.loads(RSAAlgorithm.to_jwk(public_key))
    jwk.update({"kid": TEST_KID, "use": "sig", "alg": "RS256"})
    return {"private_pem": private_pem, "public_key": public_key, "jwks": {"keys": [jwk]}}


@pytest.fixture(scope="session")
def other_rsa_keys() -> dict[str, Any]:
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import rsa

    private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    return {
        "private_pem": private_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption(),
        )
    }


@pytest.fixture(autouse=True)
def clean_db(database: Iterable[None]) -> Iterable[None]:
    engine = create_engine(SUPER_DSN)
    with engine.begin() as conn:
        conn.exec_driver_sql("ALTER TABLE assessment_snapshots DISABLE TRIGGER USER")
        conn.exec_driver_sql("ALTER TABLE diagrams DISABLE TRIGGER USER")
        conn.exec_driver_sql(
            "TRUNCATE TABLE finding_verifications, net_links, net_nodes, cloud_relations, cloud_resources, ad_relations, ad_principals, ingest_jobs, finding_affected_assets, assessment_snapshots, assumptions, findings, "
            "diagrams, flows, assets, projects RESTART IDENTITY CASCADE"
        )
        conn.exec_driver_sql("ALTER TABLE assessment_snapshots ENABLE TRIGGER USER")
        conn.exec_driver_sql("ALTER TABLE diagrams ENABLE TRIGGER USER")
    engine.dispose()
    yield


@pytest.fixture
def admin_engine() -> Iterable[Any]:
    engine = create_engine(SUPER_DSN)
    yield engine
    engine.dispose()


@pytest.fixture
def owner_engine() -> Iterable[Any]:
    engine = create_engine(OWNER_DSN)
    yield engine
    engine.dispose()


@pytest.fixture
def app_engine() -> Iterable[Any]:
    engine = create_engine(APP_DSN)
    yield engine
    engine.dispose()


@pytest.fixture
def container(tmp_path: Path, rsa_keys: dict[str, Any]) -> Iterable[Any]:
    from app.core.config import get_settings
    from app.core.container import build_container, set_container
    from app.core.security import KeycloakJwtVerifier

    settings = get_settings().model_copy(update={"audit_file_path": str(tmp_path / "audit.jsonl")})
    verifier = KeycloakJwtVerifier(
        issuer=TEST_ISSUER,
        audience=TEST_AUDIENCE,
        jwks_fetcher=lambda url: rsa_keys["jwks"],
    )
    built = build_container(settings, verifier=verifier)
    set_container(built)
    yield built
    set_container(None)


@pytest.fixture
def client(container: Any) -> Iterable[Any]:
    from fastapi.testclient import TestClient

    from app.main import app

    with TestClient(app) as test_client:
        yield test_client


@pytest.fixture
def make_token(rsa_keys: dict[str, Any]) -> Callable[..., str]:
    import jwt

    def _make_token(
        role: str | None,
        tenant_id: str = "tenant-a",
        project_ids: Iterable[str] = (),
        *,
        roles: Iterable[str] | None = None,
        subject: str | None = None,
        username: str | None = None,
        exp_delta: int = 3600,
        issuer: str = TEST_ISSUER,
        audience: str = TEST_AUDIENCE,
        kid: str = TEST_KID,
        private_pem: bytes | None = None,
        extra: dict[str, Any] | None = None,
    ) -> str:
        now = int(time.time())
        role_list = list(roles) if roles is not None else ([role] if role else [])
        label = (role or "anonymous").lower()
        claims: dict[str, Any] = {
            "iss": issuer,
            "aud": audience,
            "sub": subject or f"user-{label}",
            "iat": now,
            "exp": now + exp_delta,
            "preferred_username": username or label,
            "email": f"{label}@example.local",
            "tenant_id": tenant_id,
            "project_ids": [str(p) for p in project_ids],
            "realm_access": {"roles": role_list},
        }
        if extra:
            claims.update(extra)
        return jwt.encode(
            claims,
            private_pem or rsa_keys["private_pem"],
            algorithm="RS256",
            headers={"kid": kid},
        )

    return _make_token


def auth(token: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {token}"}
