"""Providers, authorisation scopes and cloud accounts.

Credential flow: the console sends the auth form once over TLS; the values are
used to authenticate and verify the identity, then sealed in the vault. No
route ever returns them, and the response carries masked hints only.
"""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel, Field, field_validator
from sqlalchemy import select
from sqlalchemy.orm import Session

from ..core.audit import audit
from ..core.credentials import destroy_credentials, open_credentials, store_credentials
from ..core.plugin import AuthError
from ..core.registry import get_provider, registry
from ..core.scope import is_active, validate_targets
from ..models import Assessment, CloudAccount, Discovery, Scope, as_dict, utcnow
from ..security.redact import redact_text
from .deps import Principal, assessor, client_ip, get_db, owned, rate_limit, viewer

router = APIRouter(prefix="/api", tags=["cloud"])
MAX_SCOPE_DAYS = 366


# ------------------------------------------------------------------ providers
@router.get("/providers")
def providers(p: Principal = Depends(viewer)) -> list[dict]:
    return [pl.describe() for pl in sorted(registry().values(), key=lambda x: (x.tier, x.name))]


@router.get("/providers/{pid}")
def provider(pid: str, p: Principal = Depends(viewer)) -> dict:
    try:
        return get_provider(pid).describe()
    except KeyError:
        raise HTTPException(404, "Unknown provider.") from None


@router.get("/providers/{pid}/permissions")
def permission_template(pid: str, modules: str = "", p: Principal = Depends(viewer)) -> dict:
    """The least-privilege, read-only identity the operator should create
    *before* entering any credential (shown in the wizard)."""
    try:
        pl = get_provider(pid)
    except KeyError:
        raise HTTPException(404, "Unknown provider.") from None
    known = {m.id for m in pl.modules()}
    mids = [m for m in modules.split(",") if m] or [m.id for m in pl.modules() if not m.opt_in]
    bad = [m for m in mids if m not in known]
    if bad:
        raise HTTPException(400, f"Unknown module(s): {', '.join(bad)}")
    return {"provider": pid, "modules": mids, "template": pl.permission_template(mids)}


# --------------------------------------------------------------------- scopes
class ScopeIn(BaseModel):
    name: str = Field(min_length=3, max_length=200)
    providers: list[str] = Field(min_length=1, max_length=20)
    targets: list[dict] = Field(min_length=1, max_length=500)
    exclusions: list[dict] = Field(default_factory=list, max_length=500)
    attestation: str = Field(min_length=20, max_length=5000)
    confirm_authorized: bool
    expires_at: datetime
    discovery_id: str | None = None
    allow_anonymous_verification: bool = False
    allow_data_inspection: bool = False
    allow_active_external: bool = False

    @field_validator("providers")
    @classmethod
    def _providers(cls, v: list[str]) -> list[str]:
        reg = registry()
        for pid in v:
            if pid not in reg and pid != "external":
                raise ValueError(f"unknown provider {pid}")
        return sorted(set(v))


def scope_out(s: Scope) -> dict:
    d = as_dict(s)
    d["active"] = is_active(s)
    return d


@router.get("/scopes")
def list_scopes(p: Principal = Depends(viewer), db: Session = Depends(get_db)) -> list[dict]:
    rows = db.execute(select(Scope).where(Scope.tenant_id == p.tenant_id).order_by(Scope.authorized_at.desc())).scalars()
    return [scope_out(s) for s in rows]


@router.get("/scopes/{sid}")
def get_scope(sid: str, p: Principal = Depends(viewer), db: Session = Depends(get_db)) -> dict:
    return scope_out(owned(db, Scope, sid, p.tenant_id))


@router.post("/scopes", status_code=201)
def create_scope(body: ScopeIn, request: Request, p: Principal = Depends(assessor), db: Session = Depends(get_db)) -> dict:
    if not body.confirm_authorized:
        raise HTTPException(400, "Confirm that you are authorised to assess every target in this scope.")
    exp = body.expires_at if body.expires_at.tzinfo else body.expires_at.replace(tzinfo=timezone.utc)
    now = datetime.now(timezone.utc)
    if exp <= now or exp > now + timedelta(days=MAX_SCOPE_DAYS):
        raise HTTPException(400, f"The scope must expire in the future and within {MAX_SCOPE_DAYS} days.")
    try:
        targets = validate_targets(body.targets)
        exclusions = validate_targets(body.exclusions)
    except ValueError as exc:
        raise HTTPException(400, str(exc)) from None
    for t in targets:
        if t.get("provider") and t["provider"] not in body.providers:
            raise HTTPException(400, f"Target provider '{t['provider']}' is not among the scope's providers.")
    if body.discovery_id:
        owned(db, Discovery, body.discovery_id, p.tenant_id)
    s = Scope(tenant_id=p.tenant_id, name=body.name, providers=body.providers, targets=targets,
              exclusions=exclusions, attestation=body.attestation, authorized_by=p.id, expires_at=exp,
              discovery_id=body.discovery_id, allow_active_external=body.allow_active_external,
              allow_anonymous_verification=body.allow_anonymous_verification,
              allow_data_inspection=body.allow_data_inspection)
    db.add(s)
    db.flush()
    audit(db, p.tenant_id, "scope.created", user_id=p.id, target_type="scope", target_id=s.id, ip=client_ip(request),
          detail={"providers": body.providers, "targets": len(targets), "expires_at": exp.isoformat(),
                  "anonymous_verification": body.allow_anonymous_verification,
                  "data_inspection": body.allow_data_inspection, "active_external": body.allow_active_external})
    db.commit()
    return scope_out(s)


@router.post("/scopes/{sid}/revoke")
def revoke_scope(sid: str, request: Request, p: Principal = Depends(assessor), db: Session = Depends(get_db)) -> dict:
    s = owned(db, Scope, sid, p.tenant_id)
    s.status = "revoked"
    n = 0
    for a in db.execute(select(Assessment).where(Assessment.scope_id == s.id,
                                                 Assessment.status.in_(("queued", "running")))).scalars():
        a.cancel_requested = True
        n += 1
    audit(db, p.tenant_id, "scope.revoked", user_id=p.id, target_type="scope", target_id=s.id, ip=client_ip(request),
          detail={"assessments_cancelled": n})
    db.commit()
    return scope_out(s)


# ------------------------------------------------------------------- accounts
class AccountIn(BaseModel):
    provider: str = Field(max_length=40)
    name: str = Field(min_length=1, max_length=200)
    auth_method: str = Field(max_length=40)
    values: dict[str, Any]
    modules: list[str] = Field(default_factory=list, max_length=40)


def account_out(a: CloudAccount) -> dict:
    return as_dict(a, exclude={"secret_id"})


def _check_values(pl, method_id: str, values: dict) -> dict:
    methods = {m.id: m for m in pl.auth_methods()}
    m = methods.get(method_id)
    if m is None:
        raise HTTPException(400, "Unknown authentication method for this provider.")
    if not m.available:
        raise HTTPException(400, f"'{m.label}' needs host-side setup and is not available on this deployment.")
    allowed = {f.name: f for f in m.fields}
    clean: dict[str, str] = {}
    for k, v in values.items():
        if k not in allowed:
            raise HTTPException(400, f"Unexpected field '{k}'.")
        if v is None or v == "":
            continue
        if not isinstance(v, str) or len(v) > 20000:
            raise HTTPException(400, f"Field '{k}' must be text (max 20000 characters).")
        clean[k] = v
    missing = [f.label for f in m.fields if f.required and f.name not in clean]
    if missing:
        raise HTTPException(400, "Missing: " + ", ".join(missing))
    return clean


def _verify(pl, method_id: str, values: dict, modules: list[str]) -> tuple[Any, dict]:
    try:
        sess = pl.connect(method_id, values)
    except AuthError as exc:
        raise HTTPException(400, f"Authentication failed: {redact_text(str(exc))}") from None
    try:
        ident = pl.verify(sess)
        try:
            perms = pl.check_permissions(sess, modules) if modules else {}
        except Exception as exc:  # noqa: BLE001
            perms = {"_error": {"status": "unknown", "detail": f"permission probe failed ({type(exc).__name__})"}}
        return ident, perms
    except AuthError as exc:
        raise HTTPException(400, f"Authentication failed: {redact_text(str(exc))}") from None
    finally:
        sess.close()


@router.get("/accounts")
def list_accounts(provider: str | None = None, p: Principal = Depends(viewer), db: Session = Depends(get_db)) -> list[dict]:
    q = select(CloudAccount).where(CloudAccount.tenant_id == p.tenant_id)
    if provider:
        q = q.where(CloudAccount.provider == provider)
    return [account_out(a) for a in db.execute(q.order_by(CloudAccount.created_at.desc())).scalars()]


@router.get("/accounts/{aid}")
def get_account(aid: str, p: Principal = Depends(viewer), db: Session = Depends(get_db)) -> dict:
    return account_out(owned(db, CloudAccount, aid, p.tenant_id))


@router.post("/accounts", status_code=201)
def connect_account(body: AccountIn, request: Request, p: Principal = Depends(assessor),
                    db: Session = Depends(get_db)) -> dict:
    rate_limit(request, "connect", 20)
    try:
        pl = get_provider(body.provider)
    except KeyError:
        raise HTTPException(400, "Unknown provider.") from None
    if pl.status == "planned":
        raise HTTPException(400, f"{pl.name} is not implemented yet; no connection is possible.")
    values = _check_values(pl, body.auth_method, body.values)
    known = {m.id for m in pl.modules()}
    if any(m not in known for m in body.modules):
        raise HTTPException(400, "Unknown module requested.")
    ident, perms = _verify(pl, body.auth_method, values, body.modules)
    sec = store_credentials(db, p.tenant_id, values)
    acct = CloudAccount(tenant_id=p.tenant_id, provider=pl.id, name=body.name, auth_method=body.auth_method,
                        account_ref=ident.account_ref, masked=pl.mask_hints(body.auth_method, values),
                        secret_id=sec.id, created_by=p.id, status="verified", verified_at=utcnow(),
                        identity={"principal": ident.principal, "details": ident.details, "warnings": ident.warnings},
                        permission_check=perms)
    values = {}  # noqa: F841
    db.add(acct)
    db.flush()
    audit(db, p.tenant_id, "account.connected", user_id=p.id, target_type="cloud_account", target_id=acct.id,
          ip=client_ip(request), detail={"provider": pl.id, "account_ref": ident.account_ref,
                                         "auth_method": body.auth_method})
    db.commit()
    return account_out(acct)


@router.post("/accounts/{aid}/verify")
def reverify_account(aid: str, request: Request, modules: str = "", p: Principal = Depends(assessor),
                     db: Session = Depends(get_db)) -> dict:
    rate_limit(request, "connect", 20)
    acct = owned(db, CloudAccount, aid, p.tenant_id)
    if acct.status == "revoked":
        raise HTTPException(400, "Credentials were revoked; connect the account again.")
    pl = get_provider(acct.provider)
    try:
        values = open_credentials(db, acct, purpose="verify", actor=p.id)
    except PermissionError as exc:
        raise HTTPException(400, str(exc)) from None
    mids = [m for m in modules.split(",") if m] or [m.id for m in pl.modules() if not m.opt_in and m.status == "implemented"]
    try:
        ident, perms = _verify(pl, acct.auth_method, values, mids)
    except HTTPException as exc:
        acct.status = "failed"
        audit(db, p.tenant_id, "account.verify_failed", user_id=p.id, target_type="cloud_account", target_id=acct.id)
        db.commit()
        raise exc
    if ident.account_ref != acct.account_ref:
        acct.status = "failed"
        audit(db, p.tenant_id, "account.identity_mismatch", user_id=p.id, target_type="cloud_account",
              target_id=acct.id, detail={"expected": acct.account_ref, "got": ident.account_ref})
        db.commit()
        raise HTTPException(409, "These credentials now resolve to a different account; connect it as a new account.")
    acct.status, acct.verified_at, acct.permission_check = "verified", utcnow(), perms
    acct.identity = {"principal": ident.principal, "details": ident.details, "warnings": ident.warnings}
    audit(db, p.tenant_id, "account.verified", user_id=p.id, target_type="cloud_account", target_id=acct.id)
    db.commit()
    return account_out(acct)


@router.post("/accounts/{aid}/revoke")
def revoke_account(aid: str, request: Request, p: Principal = Depends(assessor), db: Session = Depends(get_db)) -> dict:
    """Disconnect immediately: crypto-shred the stored credential and stop
    queued/running assessments. The provider-side key should also be deleted
    by the operator; the response says so."""
    acct = owned(db, CloudAccount, aid, p.tenant_id)
    destroy_credentials(db, acct.secret_id)
    acct.status, acct.revoked_at, acct.secret_id = "revoked", utcnow(), None
    n = 0
    for a in db.execute(select(Assessment).where(Assessment.account_id == acct.id,
                                                 Assessment.status.in_(("queued", "running")))).scalars():
        a.cancel_requested = True
        n += 1
    audit(db, p.tenant_id, "account.revoked", user_id=p.id, target_type="cloud_account", target_id=acct.id,
          ip=client_ip(request), detail={"assessments_cancelled": n})
    db.commit()
    out = account_out(acct)
    out["next_step"] = ("The stored credential has been destroyed. Also delete or disable the key, secret or role "
                        "trust in the cloud provider's console so it cannot be used anywhere else.")
    return out
