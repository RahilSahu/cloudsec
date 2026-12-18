"""FastAPI application factory."""
from __future__ import annotations

import logging
from contextlib import asynccontextmanager

from fastapi import FastAPI, Request
from fastapi.middleware.trustedhost import TrustedHostMiddleware
from fastapi.responses import JSONResponse
from sqlalchemy import func, select

from ..config import get_settings
from ..db import SessionLocal, create_all
from ..security.redact import install_log_redaction

log = logging.getLogger(__name__)

CSP = ("default-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'")


def bootstrap_admin() -> None:
    """Create the first tenant and admin from env vars when the database has no users."""
    s = get_settings()
    if not (s.bootstrap_admin_email and s.bootstrap_admin_password):
        return
    from ..models import Tenant, User
    from ..security.passwords import hash_password
    db = SessionLocal()
    try:
        if db.execute(select(func.count(User.id))).scalar():
            return
        if len(s.bootstrap_admin_password) < 12:
            log.error("CLOUDSEC_BOOTSTRAP_ADMIN_PASSWORD must be at least 12 characters; admin not created")
            return
        t = Tenant(name=s.report_company_name or "Default")
        db.add(t)
        db.flush()
        db.add(User(tenant_id=t.id, email=s.bootstrap_admin_email.lower(), full_name="Administrator",
                    password_hash=hash_password(s.bootstrap_admin_password), role="admin"))
        db.commit()
        log.warning("Created bootstrap admin %s; unset CLOUDSEC_BOOTSTRAP_ADMIN_PASSWORD now", s.bootstrap_admin_email)
    finally:
        db.close()


@asynccontextmanager
async def lifespan(_app: FastAPI):
    create_all()
    bootstrap_admin()
    yield


def create_app() -> FastAPI:
    s = get_settings()
    install_log_redaction()
    app = FastAPI(title="CloudSec API", version="1.0.0", lifespan=lifespan,
                  docs_url=None if s.is_production else "/api/docs", redoc_url=None,
                  openapi_url=None if s.is_production else "/api/openapi.json")

    @app.middleware("http")
    async def guard(request: Request, call_next):
        cl = request.headers.get("content-length")
        if cl and (not cl.isdigit() or int(cl) > s.max_body_bytes):
            return JSONResponse({"detail": "Request body too large."}, status_code=413)
        if request.method in ("POST", "PUT", "PATCH") and "chunked" in request.headers.get("transfer-encoding", ""):
            return JSONResponse({"detail": "Chunked request bodies are not accepted."}, status_code=411)
        resp = await call_next(request)
        h = resp.headers
        h.setdefault("Content-Security-Policy", CSP)
        h["X-Content-Type-Options"] = "nosniff"
        h["X-Frame-Options"] = "DENY"
        h["Referrer-Policy"] = "no-referrer"
        h["Cross-Origin-Opener-Policy"] = "same-origin"
        h["Cross-Origin-Resource-Policy"] = "same-origin"
        h["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
        h.setdefault("Cache-Control", "no-store")
        if s.is_production:
            h["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
        return resp

    if s.trusted_hosts:
        app.add_middleware(TrustedHostMiddleware, allowed_hosts=[x.strip() for x in s.trusted_hosts.split(",") if x.strip()])

    @app.exception_handler(Exception)
    async def unhandled(request: Request, exc: Exception):  # never leak stack traces or secrets
        log.exception("unhandled error on %s %s", request.method, request.url.path)
        return JSONResponse({"detail": "Internal error."}, status_code=500)

    from .routes_auth import router as auth_router, users_router
    from .routes_cloud import router as cloud_router
    from .routes_discovery import router as discovery_router
    from .routes_work import router as work_router
    for r in (auth_router, users_router, cloud_router, discovery_router, work_router):
        app.include_router(r)
    try:
        from .routes_reports import router as reports_router
        app.include_router(reports_router)
    except ImportError:
        pass
    try:
        from .routes_ai import router as ai_router
        app.include_router(ai_router)
    except ImportError:
        pass

    @app.get("/api/health")
    def health() -> dict:
        return {"status": "ok"}


    return app


app = create_app()
