from __future__ import annotations

from fastapi import APIRouter

from app.api.routes import (
    ad,
    admin,
    ai,
    architecture_yaml,
    assets,
    audit,
    auth,
    cloud,
    config,
    diagrams,
    findings,
    flows,
    health,
    ingestion,
    network,
    jira_webhook,
    projects,
    reports,
    risks,
    simulations,
    snapshots,
    verifications,
)

api_router = APIRouter()
api_router.include_router(health.router)
api_router.include_router(auth.router)
api_router.include_router(config.router)
api_router.include_router(admin.router)
api_router.include_router(projects.router)
api_router.include_router(assets.router)
api_router.include_router(architecture_yaml.router)
api_router.include_router(flows.router)
api_router.include_router(diagrams.router)
api_router.include_router(findings.router)
api_router.include_router(snapshots.router)
api_router.include_router(audit.router)
api_router.include_router(ingestion.router)
api_router.include_router(ad.router)
api_router.include_router(cloud.router)
api_router.include_router(network.router)
api_router.include_router(verifications.router)
api_router.include_router(jira_webhook.router)
api_router.include_router(ai.router)
api_router.include_router(reports.router)
api_router.include_router(risks.router)
api_router.include_router(simulations.router)
