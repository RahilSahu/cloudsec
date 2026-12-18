"""Request-scoped dependencies: database, authentication, CSRF, RBAC, rate limits.

Session model
-------------
* ``cloudsec_session`` cookie: random 256-bit token, HttpOnly, SameSite=Strict,
  Secure (configurable for local http). Only its SHA-256 is stored.
* ``cloudsec_csrf`` cookie: readable by the console, echoed in ``X-CSRF-Token`` on
  every state-changing request. The server compares it to a hash bound to the
  session (double submit + SameSite=Strict).
* A session created for a user with MFA enabled is "half open" until the TOTP
  step succeeds; only the MFA routes accept it.

Every tenant-owned query goes through ``owned()`` so a valid id from another
tenant reads as 404, never 403 (no existence oracle).
"""
from __future__ import annotations

import hmac
import threading
import time
from collections import defaultdict, deque
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Iterator

from fastapi import Depends, HTTPException, Request
from sqlalchemy import select
from sqlalchemy.orm import Session

from ..config import get_settings
from ..db import SessionLocal
from ..models import User, UserSession
from ..security.passwords import token_hash

SESSION_COOKIE = "cloudsec_session"
CSRF_COOKIE = "cloudsec_csrf"
CSRF_HEADER = "x-csrf-token"
ROLES = {"viewer": 0, "assessor": 1, "admin": 2}
SAFE_METHODS = {"GET", "HEAD", "OPTIONS"}


def get_db() -> Iterator[Session]:
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


def client_ip(request: Request) -> str:
    # Behind the bundled reverse proxy the socket peer is the proxy; it sets
    # X-Real-IP. The header is honoured only when CLOUDSEC_TRUST_PROXY_HEADERS is
    # on, because a client that reaches the API directly could otherwise forge
    # it to dodge per-IP rate limits and pollute the audit trail.
    peer = request.client.host if request.client else ""
    if get_settings().trust_proxy_headers:
        ip = request.headers.get("x-real-ip", "").split(",")[0].strip()
        return ip or peer
    return peer


# ------------------------------------------------------------ rate limiting
class SlidingWindow:
    """In-process sliding-window limiter. For several API replicas put the
    limiter in the reverse proxy or swap this for a Redis implementation."""

    def __init__(self) -> None:
        self.hits: dict[str, deque] = defaultdict(deque)
        self.lock = threading.Lock()

    def allow(self, key: str, limit: int, window: float = 60.0) -> bool:
        now = time.monotonic()
        with self.lock:
            q = self.hits[key]
            while q and q[0] <= now - window:
                q.popleft()
            if len(q) >= limit:
                return False
            q.append(now)
            if len(self.hits) > 50_000:      # bound memory under key-spraying
                for k in list(self.hits)[:10_000]:
                    if not self.hits[k]:
                        del self.hits[k]
            return True

    def reset(self) -> None:
        with self.lock:
            self.hits.clear()


limiter = SlidingWindow()


def rate_limit(request: Request, bucket: str, limit: int) -> None:
    if not limiter.allow(f"{bucket}:{client_ip(request)}", limit):
        raise HTTPException(429, "Too many requests; slow down and try again shortly.")


# ------------------------------------------------------------ authentication
@dataclass
class Principal:
    user: User
    session: UserSession

    @property
    def tenant_id(self) -> str:
        return self.user.tenant_id

    @property
    def id(self) -> str:
        return self.user.id

    @property
    def role(self) -> str:
        return self.user.role


def _load_session(request: Request, db: Session) -> tuple[User, UserSession]:
    tok = request.cookies.get(SESSION_COOKIE, "")
    if not tok or len(tok) > 200:
        raise HTTPException(401, "Not signed in.")
    sess = db.execute(select(UserSession).where(UserSession.token_hash == token_hash(tok))).scalar_one_or_none()
    now = datetime.now(timezone.utc)
    if sess is None or sess.revoked:
        raise HTTPException(401, "Session expired; sign in again.")
    exp = sess.expires_at if sess.expires_at.tzinfo else sess.expires_at.replace(tzinfo=timezone.utc)
    if exp <= now:
        raise HTTPException(401, "Session expired; sign in again.")
    user = db.get(User, sess.user_id)
    if user is None or not user.is_active:
        raise HTTPException(401, "Account disabled.")
    if request.method not in SAFE_METHODS:
        sent = request.headers.get(CSRF_HEADER, "")
        if not sent or not hmac.compare_digest(token_hash(sent), sess.csrf_hash):
            raise HTTPException(403, "Missing or invalid CSRF token.")
    if not limiter.allow(f"api:{sess.id}", get_settings().api_rate_per_minute):
        raise HTTPException(429, "Too many requests; slow down and try again shortly.")
    return user, sess


def half_session(request: Request, db: Session = Depends(get_db)) -> Principal:
    """Signed in, MFA possibly still pending (only for MFA/logout routes)."""
    user, sess = _load_session(request, db)
    return Principal(user, sess)


def current(request: Request, db: Session = Depends(get_db)) -> Principal:
    user, sess = _load_session(request, db)
    if user.mfa_enabled and not sess.mfa_passed:
        raise HTTPException(401, "Multi-factor verification required.")
    if get_settings().mfa_required and not user.mfa_enabled and not request.url.path.startswith("/api/auth/"):
        raise HTTPException(403, "Multi-factor authentication must be set up before using the platform.")
    return Principal(user, sess)


def require(role: str):
    need = ROLES[role]

    def dep(p: Principal = Depends(current)) -> Principal:
        if ROLES.get(p.role, -1) < need:
            raise HTTPException(403, "Your role does not allow this action.")
        return p
    return dep


viewer = require("viewer")
assessor = require("assessor")
admin = require("admin")


def owned(db: Session, model: Any, obj_id: str, tenant_id: str) -> Any:
    """Fetch a tenant-owned row or 404 (also for rows of other tenants)."""
    if not obj_id or len(obj_id) > 64:
        raise HTTPException(404, "Not found.")
    row = db.get(model, obj_id)
    if row is None or getattr(row, "tenant_id", None) != tenant_id:
        raise HTTPException(404, "Not found.")
    return row
