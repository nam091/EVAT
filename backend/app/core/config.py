from __future__ import annotations

import hashlib
from functools import lru_cache

from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="SAC_", env_file=".env", extra="ignore")

    app_name: str = "SAC Threat Modeling & VA Platform"
    app_env: str = "development"
    api_prefix: str = "/api/v1"
    enable_cloud_iac: bool = False

    database_url: str = "postgresql+psycopg2://sac_app_user:sac_app_dev_pwd@127.0.0.1:55432/sac_tm"
    migration_database_url: str = "postgresql+psycopg2://sac_owner:sac_owner_dev_pwd@127.0.0.1:55432/sac_tm"

    keycloak_issuer: str = "http://localhost:18081/realms/sac-tm"
    keycloak_audience: str = "sac-tm-backend"
    keycloak_jwks_url: str | None = None
    keycloak_jwks_cache_ttl_seconds: int = 300
    keycloak_leeway_seconds: int = 30

    kms_provider: str = "local"
    kms_local_kek_b64: str = ""
    kms_local_key_id: str = "sac-tm-dev-kek-v1"
    vault_addr: str = "http://vault:8200"
    vault_token: str = ""
    vault_transit_key: str = "sac-tm-kek"
    vault_transit_derived: bool = True
    vault_timeout_seconds: float = 5.0

    audit_sink: str = "file"
    audit_file_path: str = "./var/audit/audit.jsonl"
    audit_hec_url: str = ""
    audit_hec_token: str = ""
    audit_hec_index: str = "sac_tm_audit"
    audit_hec_verify_tls: bool = True

    ingest_tmp_dir: str = "/tmp/sac_va_ingest"

    drawio_public_path: str = "/drawio/"
    drawio_expected_origin: str | None = None
    cors_origins: str = "http://localhost:5173,http://localhost:18080"

    ai_provider: str = "disabled"
    ai_endpoint: str = ""
    ai_api_key: str = ""
    ai_model: str = ""
    ai_zdr_enabled: bool = False
    ai_timeout_seconds: float = 30.0
    ai_confirm_token_secret: str = ""
    ai_confirm_token_ttl_seconds: int = 600
    ai_max_proposals: int = 50

    jira_base_url: str = ""
    jira_email: str = ""
    jira_api_token: str = ""
    jira_project_key: str = "SAC"
    jira_webhook_secret: str = ""
    jira_webhook_tenant_secrets: str = ""

    @property
    def ai_confirm_secret(self) -> str:
        if self.ai_confirm_token_secret:
            return self.ai_confirm_token_secret
        if self.kms_local_kek_b64:
            return hashlib.sha256(("sac-ai-confirm-token:" + self.kms_local_kek_b64).encode("utf-8")).hexdigest()
        return "sac-ai-dev-confirm-secret"

    @property
    def cors_origin_list(self) -> list[str]:
        return [o.strip() for o in self.cors_origins.split(",") if o.strip()]


@lru_cache
def get_settings() -> Settings:
    return Settings()
