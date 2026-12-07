# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Francisco Javier Castro Jiménez
# Developed as part of the Final Degree Project (TFE), Bachelor's Degree in
# Computer Engineering, Universidad Internacional de La Rioja (UNIR).
"""FastAPI application: health, the routes of design D10 and generic error responses.

Request validation errors give the field and the reason only, never the
submitted value (design D10). Every ``/api`` route needs a session except the
public list, and protected responses are never cached (add-admin-authentication
D4).

An internal error is logged with its type, its category and the route only:
never the exception's text, the database driver's message (PostgreSQL's
``DETAIL`` holds key values) or a traceback, any of which could hold an
end-host address (add-host-location D10). A database that cannot be reached
answers 503; any other failure answers a generic 500. Unexpected exceptions
are contained in a middleware, so Starlette does not raise them again and the
HTTP server does not log their traceback either.
"""

from __future__ import annotations

import logging
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from sqlalchemy.exc import DBAPIError, OperationalError

from netscanner.api.common import Services, problems_response
from netscanner.api.routes import router
from netscanner.auth import passwords
from netscanner.auth.guard import PUBLIC_ROUTES
from netscanner.auth.service import AuthService
from netscanner.core.config import Settings
from netscanner.core.db import DATABASE_ERROR, classify_db_error, create_engine, ping
from netscanner.credential_store import CredentialService
from netscanner.scope import DiscoveryCeilings
from netscanner.store.service import Store

log = logging.getLogger("netscanner.api")

HEALTH_OK = {"status": "ok", "database": "ok"}
HEALTH_DEGRADED = {"status": "degraded", "database": "unavailable"}


def create_app(settings: Settings) -> FastAPI:
    @asynccontextmanager
    async def lifespan(app: FastAPI) -> AsyncIterator[None]:
        app.state.engine = create_engine(settings)
        app.state.database_ok = None  # unknown until the first check
        app.state.services = Services(
            store=Store.from_settings(app.state.engine, settings),
            credentials=CredentialService(app.state.engine, settings.secret_key.get_secret_value()),
            ceilings=DiscoveryCeilings.from_settings(settings),
            settings=settings,
        )
        app.state.auth = AuthService(app.state.engine, settings)
        # Made before the first login, so no login pays for it (design D5).
        passwords.dummy_hash()
        try:
            yield
        finally:
            await app.state.engine.dispose()

    app = FastAPI(
        title="NetScanner API",
        lifespan=lifespan,
        docs_url=None,
        redoc_url=None,
        openapi_url=None,
    )

    @app.get("/api/health")
    async def health(request: Request) -> JSONResponse:
        state = request.app.state
        try:
            await ping(state.engine, settings.db_connect_timeout)
        except Exception as exc:
            if state.database_ok is not False:
                log.warning("database unavailable (%s)", classify_db_error(exc))
            state.database_ok = False
            return JSONResponse(HEALTH_DEGRADED, status_code=503)
        if state.database_ok is False:
            log.info("database available again")
        state.database_ok = True
        return JSONResponse(HEALTH_OK)

    app.include_router(router)

    @app.middleware("http")
    async def contain_errors(request: Request, call_next):
        try:
            return await call_next(request)
        except Exception as exc:
            log.error(
                "unhandled error in %s %s (%s, internal error)",
                request.method,
                request.url.path,
                type(exc).__name__,
            )
            return JSONResponse({"detail": "Internal server error"}, status_code=500)

    @app.middleware("http")
    async def no_store(request: Request, call_next):
        response = await call_next(request)
        path = request.url.path
        if (path == "/api" or path.startswith("/api/")) and (
            request.method,
            path,
        ) not in PUBLIC_ROUTES:
            response.headers["Cache-Control"] = "no-store"
        return response

    @app.exception_handler(RequestValidationError)
    async def invalid_request(request: Request, exc: RequestValidationError) -> JSONResponse:
        problems = []
        for error in exc.errors():
            location = [str(p) for p in error.get("loc", ())]
            if location and location[0] in ("body", "query", "path"):
                location = location[1:]
            problems.append((".".join(location) or "request", str(error.get("msg", "invalid"))))
        return problems_response(problems)

    @app.exception_handler(OperationalError)
    @app.exception_handler(DBAPIError)
    @app.exception_handler(OSError)
    async def database_failure(request: Request, exc: Exception) -> JSONResponse:
        category = classify_db_error(exc)
        if category == DATABASE_ERROR:
            # The database answered and refused the statement: not an outage.
            log.error(
                "request %s %s failed: %s (%s)",
                request.method,
                request.url.path,
                type(exc).__name__,
                category,
            )
            return JSONResponse({"detail": "Internal server error"}, status_code=500)
        log.warning(
            "request %s %s failed: database unavailable (%s)",
            request.method,
            request.url.path,
            category,
        )
        return JSONResponse({"detail": "Service unavailable"}, status_code=503)

    return app
