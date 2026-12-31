from __future__ import annotations

from functools import lru_cache
from pathlib import Path

from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="EVAT_", env_file=".env", extra="ignore")

    app_name: str = "EVAT — Evidence-based Vulnerability Assessment & Threat modeling"
    app_version: str = "2.3.3"
    app_env: str = "development"
    api_prefix: str = "/api/v1"
    auto_migrate: bool = True

    database_url: str = "postgresql+psycopg2://evat_app:evat_app_pwd@127.0.0.1:55432/evat"
    migration_database_url: str = "postgresql+psycopg2://evat_owner:evat_owner_pwd@127.0.0.1:55432/evat"

    jwt_secret: str = "evat-dev-jwt-secret-change-me-in-production"
    jwt_algorithm: str = "HS256"
    access_token_ttl_minutes: int = 720

    seed_demo_users: bool = True
    demo_password: str = "Evat@2026"
    demo_tenant_name: str = "EVAT Demo"
    demo_tenant_slug: str = "evat-demo"

    cors_origins: str = "http://localhost:5173,http://127.0.0.1:5173,http://localhost:8090,http://127.0.0.1:8090"

    serve_frontend: bool = False
    frontend_dist: str = ""

    enable_cloud_iac: bool = False
    enable_ai_advisory: bool = False
    ai_endpoint: str = ""
    ai_api_key: str = ""
    ai_model: str = ""
    ai_timeout_seconds: float = 20.0

    evidence_dir: str = "/data/evidences"
    max_evidence_bytes: int = 10 * 1024 * 1024

    max_upload_bytes: int = 50 * 1024 * 1024
    max_zip_uncompressed_bytes: int = 100 * 1024 * 1024
    max_zip_entries: int = 500
    max_zip_compression_ratio: int = 100

    @property
    def cors_origin_list(self) -> list[str]:
        return [o.strip() for o in self.cors_origins.split(",") if o.strip()]

    @property
    def resolved_frontend_dist(self) -> Path:
        if self.frontend_dist:
            return Path(self.frontend_dist).resolve()
        return Path(__file__).resolve().parents[3] / "frontend" / "dist"


@lru_cache
def get_settings() -> Settings:
    return Settings()
