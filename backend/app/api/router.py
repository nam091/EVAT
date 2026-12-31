from __future__ import annotations

from fastapi import APIRouter

from app.api.routes import (
    admin,
    architecture,
    auth,
    bundles,
    evidences,
    exports,
    graph,
    health,
    knowledge,
    overview,
    projects,
    settings,
    stride,
    tcvn,
    verifications,
    what_if,
)

api_router = APIRouter()
api_router.include_router(health.router)
api_router.include_router(auth.router)
api_router.include_router(projects.router)
api_router.include_router(bundles.router)
api_router.include_router(graph.router)
api_router.include_router(verifications.router)
api_router.include_router(stride.router)
api_router.include_router(overview.router)
api_router.include_router(exports.router)
api_router.include_router(exports.retest_router)
api_router.include_router(tcvn.router)
api_router.include_router(what_if.router)
api_router.include_router(evidences.router)
api_router.include_router(knowledge.router)
api_router.include_router(settings.router)
api_router.include_router(admin.router)
api_router.include_router(architecture.router)
