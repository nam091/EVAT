from __future__ import annotations

from fastapi import APIRouter

from app.api.routes import admin, auth, graph, health, overview, projects, stride, verifications

api_router = APIRouter()
api_router.include_router(health.router)
api_router.include_router(auth.router)
api_router.include_router(projects.router)
api_router.include_router(graph.router)
api_router.include_router(verifications.router)
api_router.include_router(stride.router)
api_router.include_router(overview.router)
api_router.include_router(admin.router)
