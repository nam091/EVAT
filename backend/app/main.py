from __future__ import annotations

import logging

from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from sqlalchemy.exc import DBAPIError, IntegrityError

from app.api.router import api_router
from app.core.config import get_settings

logger = logging.getLogger("sac.api")


def create_app() -> FastAPI:
    settings = get_settings()
    app = FastAPI(
        title=settings.app_name,
        version="4.1.0",
        docs_url="/docs" if settings.app_env != "production" else None,
        redoc_url=None,
        openapi_url="/openapi.json" if settings.app_env != "production" else None,
    )
    app.add_middleware(
        CORSMiddleware,
        allow_origins=settings.cors_origin_list,
        allow_credentials=False,
        allow_methods=["GET", "POST", "PATCH", "PUT", "DELETE", "OPTIONS"],
        allow_headers=["Authorization", "Content-Type"],
    )

    @app.exception_handler(DBAPIError)
    async def handle_dbapi_error(request: Request, exc: DBAPIError) -> JSONResponse:
        pgcode = getattr(getattr(exc, "orig", None), "pgcode", None)
        if pgcode == "42501":
            return JSONResponse(
                status_code=403,
                content={"detail": "Blocked by database row-level security policy"},
            )
        if isinstance(exc, IntegrityError):
            return JSONResponse(status_code=422, content={"detail": "Database constraint violation"})
        logger.exception("Unhandled database error on %s %s", request.method, request.url.path)
        return JSONResponse(status_code=500, content={"detail": "Database error"})

    app.include_router(api_router, prefix=settings.api_prefix)
    return app


app = create_app()
