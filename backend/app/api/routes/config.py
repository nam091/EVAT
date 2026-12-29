from __future__ import annotations

from fastapi import APIRouter

from app.core.container import get_container
from app.core.rbac import READ_ROLES, WRITE_ROLES

router = APIRouter(tags=["config"])

APP_VERSION = "v4.6.0"


def _capabilities() -> dict:
    settings = get_container().settings
    return {
        "version": APP_VERSION,
        "air_gapped": True,
        "features": {
            "enable_cloud_iac": bool(settings.enable_cloud_iac),
            "evidence_verification": True,
            "residual_risk_engine": True,
            "three_layer_reports": True,
        },
        "enable_cloud_iac": bool(settings.enable_cloud_iac),
        "rbac_roles": sorted(role.value for role in (READ_ROLES | WRITE_ROLES)),
    }


@router.get("/config")
def get_config() -> dict:
    return _capabilities()


@router.get("/capabilities")
def get_capabilities() -> dict:
    return _capabilities()
