"""Sign-in, MFA, sessions and user administration."""
from __future__ import annotations

from datetime import datetime, timedelta, timezone

from fastapi import APIRouter, Depends, HTTPException, Request, Response
from pydantic import BaseModel, EmailStr, Field
from sqlalchemy import select
from sqlalchemy.orm import Session

from ..config import get_settings
from ..core.audit import audit
from ..core.credentials import destroy_credentials, store_credentials
from ..models import Secret, User, UserSession, as_dict
from ..security import vault
from ..security.passwords import (DUMMY_HASH, hash_password, new_token, new_totp_secret, token_hash,
                                  totp_uri, verify_password, verify_totp)
from .deps import (CSRF_COOKIE, SESSION_COOKIE, Principal, admin, client_ip, current, get_db, half_session,
                   rate_limit)

router = APIRouter(prefix="/api/auth", tags=["auth"])
users_router = APIRouter(prefix="/api/users", tags=["users"])


class LoginIn(BaseModel):
    # Plain text on purpose: a stored account must always be able to sign in,
    # even if stricter address validation is added later. Lookup is exact.
    email: str = Field(min_length=3, max_length=320)
    password: str = Field(min_length=1, max_length=512)


class CodeIn(BaseModel):
    code: str = Field(min_length=6, max_length=8, pattern=r"^\d+$")


class PasswordChangeIn(BaseModel):
    current_password: str = Field(max_length=512)
    new_password: str = Field(min_length=12, max_length=512)


class DisableMfaIn(BaseModel):
    password: str = Field(max_length=512)
    code: str = Field(min_length=6, max_length=8, pattern=r"^\d+$")


def user_out(u: User) -> dict:
    return as_dict(u, exclude={"password_hash", "mfa_secret_id", "failed_logins", "locked_until"})


def _set_cookies(resp: Response, token: str, csrf: str, max_age: int) -> None:
    secure = get_settings().cookie_secure
    resp.set_cookie(SESSION_COOKIE, token, max_age=max_age, httponly=True, secure=secure, samesite="strict", path="/")
    resp.set_cookie(CSRF_COOKIE, csrf, max_age=max_age, httponly=False, secure=secure, samesite="strict", path="/")


def _totp_seed(db: Session, u: User) -> str | None:
    if not u.mfa_secret_id:
        return None
    sec = db.get(Secret, u.mfa_secret_id)
    if sec is None or sec.destroyed_at is not None:
        return None
    vals = vault.unseal(u.tenant_id, sec.id, vault.SealedSecret(sec.backend, sec.key_version, sec.wrapped_dek,
                                                                sec.nonce, sec.ciphertext))
    return vals.get("totp")


@router.post("/login")
def login(body: LoginIn, request: Request, response: Response, db: Session = Depends(get_db)) -> dict:
    s = get_settings()
    rate_limit(request, "login", s.login_rate_per_minute)
    email = body.email.strip().lower()
    u = db.execute(select(User).where(User.email == email)).scalar_one_or_none()
    now = datetime.now(timezone.utc)
    generic = HTTPException(401, "Email or password is incorrect.")
    if u is None:
        verify_password(body.password, DUMMY_HASH)     # equalise timing
        raise generic
    locked = u.locked_until and (u.locked_until if u.locked_until.tzinfo else
                                 u.locked_until.replace(tzinfo=timezone.utc)) > now
    if locked or not u.is_active:
        verify_password(body.password, DUMMY_HASH)
        audit(db, u.tenant_id, "auth.login_blocked", user_id=u.id, ip=client_ip(request),
              detail={"reason": "locked" if locked else "disabled"})
        db.commit()
        raise generic
    if not verify_password(body.password, u.password_hash):
        u.failed_logins += 1
        if u.failed_logins >= s.lockout_threshold:
            u.locked_until = now + timedelta(minutes=s.lockout_minutes)
            u.failed_logins = 0
        audit(db, u.tenant_id, "auth.login_failed", user_id=u.id, ip=client_ip(request))
        db.commit()
        raise generic
    u.failed_logins, u.locked_until = 0, None
    token, csrf = new_token(), new_token()
    ttl = s.session_ttl_minutes * 60
    db.add(UserSession(user_id=u.id, token_hash=token_hash(token), csrf_hash=token_hash(csrf),
                       expires_at=now + timedelta(seconds=ttl), mfa_passed=not u.mfa_enabled,
                       ip=client_ip(request)))
    audit(db, u.tenant_id, "auth.login", user_id=u.id, ip=client_ip(request))
    db.commit()
    _set_cookies(response, token, csrf, ttl)
    return {"mfa_required": u.mfa_enabled, "mfa_setup_required": s.mfa_required and not u.mfa_enabled,
            "user": user_out(u)}


@router.post("/mfa/verify")
def mfa_verify(body: CodeIn, request: Request, p: Principal = Depends(half_session), db: Session = Depends(get_db)) -> dict:
    rate_limit(request, "mfa", 10)
    seed = _totp_seed(db, p.user) if p.user.mfa_enabled else None
    if not seed or not verify_totp(seed, body.code):
        audit(db, p.tenant_id, "auth.mfa_failed", user_id=p.id, ip=client_ip(request))
        db.commit()
        raise HTTPException(401, "That code is not valid.")
    sess = db.get(UserSession, p.session.id)
    sess.mfa_passed = True
    audit(db, p.tenant_id, "auth.mfa_passed", user_id=p.id, ip=client_ip(request))
    db.commit()
    return {"ok": True}


@router.post("/mfa/setup")
def mfa_setup(request: Request, p: Principal = Depends(half_session), db: Session = Depends(get_db)) -> dict:
    if p.user.mfa_enabled:
        raise HTTPException(409, "MFA is already enabled; disable it first to enrol a new device.")
    u = db.get(User, p.id)
    destroy_credentials(db, u.mfa_secret_id)
    seed = new_totp_secret()
    sec = store_credentials(db, u.tenant_id, {"totp": seed})
    u.mfa_secret_id = sec.id
    audit(db, u.tenant_id, "auth.mfa_enrol_started", user_id=u.id, ip=client_ip(request))
    db.commit()
    # The seed is shown once so it can be added to an authenticator app.
    return {"otpauth_uri": totp_uri(seed, u.email), "secret": seed}


@router.post("/mfa/enable")
def mfa_enable(body: CodeIn, request: Request, p: Principal = Depends(half_session), db: Session = Depends(get_db)) -> dict:
    rate_limit(request, "mfa", 10)
    u = db.get(User, p.id)
    seed = _totp_seed(db, u)
    if u.mfa_enabled or not seed or not verify_totp(seed, body.code):
        raise HTTPException(400, "That code is not valid for the pending enrolment.")
    u.mfa_enabled = True
    sess = db.get(UserSession, p.session.id)
    sess.mfa_passed = True
    audit(db, u.tenant_id, "auth.mfa_enabled", user_id=u.id, ip=client_ip(request))
    db.commit()
    return {"ok": True}


@router.post("/mfa/disable")
def mfa_disable(body: DisableMfaIn, request: Request, p: Principal = Depends(current), db: Session = Depends(get_db)) -> dict:
    rate_limit(request, "mfa", 10)
    u = db.get(User, p.id)
    seed = _totp_seed(db, u)
    if get_settings().mfa_required:
        raise HTTPException(400, "MFA is required on this deployment and cannot be turned off.")
    if not verify_password(body.password, u.password_hash) or not seed or not verify_totp(seed, body.code):
        raise HTTPException(401, "Password or code is not valid.")
    destroy_credentials(db, u.mfa_secret_id)
    u.mfa_enabled, u.mfa_secret_id = False, None
    audit(db, u.tenant_id, "auth.mfa_disabled", user_id=u.id, ip=client_ip(request))
    db.commit()
    return {"ok": True}


@router.post("/logout")
def logout(response: Response, p: Principal = Depends(half_session), db: Session = Depends(get_db)) -> dict:
    sess = db.get(UserSession, p.session.id)
    sess.revoked = True
    audit(db, p.tenant_id, "auth.logout", user_id=p.id)
    db.commit()
    response.delete_cookie(SESSION_COOKIE, path="/")
    response.delete_cookie(CSRF_COOKIE, path="/")
    return {"ok": True}


@router.get("/me")
def me(p: Principal = Depends(half_session)) -> dict:
    return {"user": user_out(p.user), "mfa_pending": p.user.mfa_enabled and not p.session.mfa_passed,
            "mfa_setup_required": get_settings().mfa_required and not p.user.mfa_enabled}


@router.post("/password")
def change_password(body: PasswordChangeIn, request: Request, p: Principal = Depends(current),
                    db: Session = Depends(get_db)) -> dict:
    rate_limit(request, "password", 5)
    u = db.get(User, p.id)
    if not verify_password(body.current_password, u.password_hash):
        raise HTTPException(401, "Current password is not correct.")
    u.password_hash = hash_password(body.new_password)
    # sign out every other session of this user
    for s in db.execute(select(UserSession).where(UserSession.user_id == u.id, UserSession.id != p.session.id)).scalars():
        s.revoked = True
    audit(db, u.tenant_id, "auth.password_changed", user_id=u.id, ip=client_ip(request))
    db.commit()
    return {"ok": True}


# --------------------------------------------------------------- users (admin)
class UserIn(BaseModel):
    email: EmailStr
    full_name: str = Field(default="", max_length=200)
    role: str = Field(pattern="^(admin|assessor|viewer)$")
    password: str = Field(min_length=12, max_length=512)


class UserPatch(BaseModel):
    role: str | None = Field(default=None, pattern="^(admin|assessor|viewer)$")
    is_active: bool | None = None
    full_name: str | None = Field(default=None, max_length=200)


@users_router.get("")
def list_users(p: Principal = Depends(admin), db: Session = Depends(get_db)) -> list[dict]:
    rows = db.execute(select(User).where(User.tenant_id == p.tenant_id).order_by(User.created_at)).scalars()
    return [user_out(u) for u in rows]


@users_router.post("", status_code=201)
def create_user(body: UserIn, p: Principal = Depends(admin), db: Session = Depends(get_db)) -> dict:
    email = body.email.strip().lower()
    if db.execute(select(User).where(User.email == email)).scalar_one_or_none():
        raise HTTPException(409, "A user with that email already exists.")
    u = User(tenant_id=p.tenant_id, email=email, full_name=body.full_name, role=body.role,
             password_hash=hash_password(body.password))
    db.add(u)
    db.flush()
    audit(db, p.tenant_id, "user.created", user_id=p.id, target_type="user", target_id=u.id,
          detail={"role": body.role})
    db.commit()
    return user_out(u)


@users_router.patch("/{user_id}")
def update_user(user_id: str, body: UserPatch, p: Principal = Depends(admin), db: Session = Depends(get_db)) -> dict:
    from .deps import owned
    u = owned(db, User, user_id, p.tenant_id)
    if u.id == p.id and (body.role not in (None, "admin") or body.is_active is False):
        raise HTTPException(400, "You cannot demote or disable your own account.")
    changes = body.model_dump(exclude_none=True)
    for k, v in changes.items():
        setattr(u, k, v)
    if body.is_active is False or body.role is not None:
        for s in db.execute(select(UserSession).where(UserSession.user_id == u.id)).scalars():
            s.revoked = True
    audit(db, p.tenant_id, "user.updated", user_id=p.id, target_type="user", target_id=u.id, detail=changes)
    db.commit()
    return user_out(u)
