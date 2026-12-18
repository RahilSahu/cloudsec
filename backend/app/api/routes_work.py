"""Assessments, findings, assets, dashboard and the audit log."""
from __future__ import annotations

import re

from collections import Counter as Tally
from datetime import datetime, timedelta, timezone

from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel, Field
from sqlalchemy import func, or_, select
from sqlalchemy.orm import Session

from ..core.audit import audit
from ..core.findings import ACTIVE, STATUSES, _hist, change_status
from ..core.registry import get_provider
from ..core.scope import covers_account, host_in_scope, is_active
from ..core.scoring import posture_score
from ..models import (Assessment, AssessmentEvent, Asset, AuditEvent, CheckRun, CloudAccount, Finding,
                      FindingHistory, Scope, as_dict)
from ..workers.tasks import dispatch
from .deps import Principal, admin, assessor, client_ip, get_db, owned, viewer

router = APIRouter(prefix="/api", tags=["work"])
OPTION_KEYS = {"inspection_key_limit", "org_domains", "access_key_max_age_days", "regions"}


# ---------------------------------------------------------------- assessments
class AssessmentIn(BaseModel):
    scope_id: str = Field(max_length=64)
    account_id: str = Field(max_length=64)
    modules: list[str] = Field(min_length=1, max_length=40)
    options: dict = Field(default_factory=dict)


class BatchIn(BaseModel):
    scope_id: str = Field(max_length=64)
    items: list[dict] = Field(min_length=1, max_length=25)     # [{account_id, modules}]
    options: dict = Field(default_factory=dict)


class ExternalIn(BaseModel):
    scope_id: str = Field(max_length=64)
    hosts: list[str] = Field(min_length=1, max_length=50)
    active: bool = False


def _clean_options(opts: dict) -> dict:
    out: dict = {}
    for k, v in (opts or {}).items():
        if k not in OPTION_KEYS:
            raise HTTPException(400, f"Unknown option '{k}'.")
        if k == "org_domains":
            if not isinstance(v, list) or len(v) > 20 or not all(isinstance(x, str) and len(x) < 254 for x in v):
                raise HTTPException(400, "org_domains must be a list of domain names.")
            out[k] = [x.lower().strip() for x in v]
        elif k == "regions":
            if not isinstance(v, list) or len(v) > 60 or not all(
                    isinstance(x, str) and re.fullmatch(r"[a-z]{2}(-gov|-iso[a-z]*)?-[a-z]+-\d", x.strip()) for x in v):
                raise HTTPException(400, "regions must be a list of region names such as ap-south-1.")
            out[k] = sorted({x.strip() for x in v})
        else:
            try:
                n = int(v)
            except (TypeError, ValueError):
                raise HTTPException(400, f"{k} must be a number.") from None
            out[k] = max(1, min(n, 100_000 if k == "inspection_key_limit" else 3650))
    return out


def _create_one(db: Session, p: Principal, scope: Scope, account_id: str, modules: list[str], options: dict) -> Assessment:
    acct = owned(db, CloudAccount, account_id, p.tenant_id)
    if acct.status != "verified":
        raise HTTPException(400, f"Account '{acct.name}' is {acct.status}; verify it first.")
    if not covers_account(scope, acct.provider, acct.account_ref):
        raise HTTPException(400, f"The scope does not authorise {acct.provider} account {acct.account_ref}.")
    pl = get_provider(acct.provider)
    known = {m.id: m for m in pl.modules()}
    for mid in modules:
        m = known.get(mid)
        if m is None:
            raise HTTPException(400, f"Unknown module '{mid}' for {pl.name}.")
        if m.status != "implemented":
            raise HTTPException(400, f"Module '{m.name}' is planned, not implemented; it cannot be run.")
        if m.opt_in == "anonymous_verification" and not scope.allow_anonymous_verification:
            raise HTTPException(400, f"'{m.name}' needs anonymous verification to be allowed in the scope.")
        if m.opt_in == "data_inspection" and not scope.allow_data_inspection:
            raise HTTPException(400, f"'{m.name}' needs data inspection to be allowed in the scope.")
    if all(known[m].opt_in for m in modules):
        raise HTTPException(400, "Select at least one assessment module; opt-in modules only extend another module.")
    a = Assessment(tenant_id=p.tenant_id, scope_id=scope.id, account_id=acct.id, kind="cloud", provider=acct.provider,
                   modules=list(dict.fromkeys(modules)), options=options, created_by=p.id)
    db.add(a)
    db.flush()
    return a


def _active_scope(db: Session, p: Principal, scope_id: str) -> Scope:
    scope = owned(db, Scope, scope_id, p.tenant_id)
    if not is_active(scope):
        raise HTTPException(400, "This authorisation scope is revoked or expired.")
    return scope


@router.post("/assessments", status_code=201)
def create_assessment(body: AssessmentIn, request: Request, p: Principal = Depends(assessor),
                      db: Session = Depends(get_db)) -> dict:
    scope = _active_scope(db, p, body.scope_id)
    a = _create_one(db, p, scope, body.account_id, body.modules, _clean_options(body.options))
    audit(db, p.tenant_id, "assessment.created", user_id=p.id, target_type="assessment", target_id=a.id,
          ip=client_ip(request), detail={"provider": a.provider, "modules": a.modules, "scope": scope.id})
    db.commit()
    dispatch("assessment", a.id)
    return as_dict(a)


@router.post("/assessments/batch", status_code=201)
def create_batch(body: BatchIn, request: Request, p: Principal = Depends(assessor), db: Session = Depends(get_db)) -> list[dict]:
    """Multi-cloud assessment: one run per selected account, same scope."""
    scope = _active_scope(db, p, body.scope_id)
    opts = _clean_options(body.options)
    created = []
    for it in body.items:
        if not isinstance(it, dict) or not isinstance(it.get("modules"), list):
            raise HTTPException(400, "Each item needs account_id and modules.")
        created.append(_create_one(db, p, scope, str(it.get("account_id", "")), [str(m) for m in it["modules"]], opts))
    for a in created:
        audit(db, p.tenant_id, "assessment.created", user_id=p.id, target_type="assessment", target_id=a.id,
              ip=client_ip(request), detail={"provider": a.provider, "modules": a.modules, "scope": scope.id})
    db.commit()
    for a in created:
        dispatch("assessment", a.id)
    return [as_dict(a) for a in created]


@router.post("/assessments/external", status_code=201)
def create_external(body: ExternalIn, request: Request, p: Principal = Depends(assessor), db: Session = Depends(get_db)) -> dict:
    scope = _active_scope(db, p, body.scope_id)
    hosts = sorted({h.strip().lower().rstrip(".") for h in body.hosts if h.strip()})
    outside = [h for h in hosts if not host_in_scope(scope, h)]
    if outside:
        raise HTTPException(400, "Not in the authorisation scope: " + ", ".join(outside[:10]))
    if body.active and not scope.allow_active_external:
        raise HTTPException(400, "Active external checks are not allowed by this scope.")
    a = Assessment(tenant_id=p.tenant_id, scope_id=scope.id, kind="external", provider="external",
                   modules=["external_passive"] + (["external_active"] if body.active else []),
                   options={"hosts": hosts}, created_by=p.id)
    db.add(a)
    db.flush()
    audit(db, p.tenant_id, "assessment.created", user_id=p.id, target_type="assessment", target_id=a.id,
          ip=client_ip(request), detail={"kind": "external", "hosts": hosts, "active": body.active})
    db.commit()
    dispatch("external", a.id)
    return as_dict(a)


@router.get("/assessments")
def list_assessments(status: str | None = None, provider: str | None = None, limit: int = 100,
                     p: Principal = Depends(viewer), db: Session = Depends(get_db)) -> list[dict]:
    q = select(Assessment).where(Assessment.tenant_id == p.tenant_id)
    if status:
        q = q.where(Assessment.status == status)
    if provider:
        q = q.where(Assessment.provider == provider)
    rows = db.execute(q.order_by(Assessment.created_at.desc()).limit(max(1, min(limit, 500)))).scalars()
    return [as_dict(a) for a in rows]


@router.get("/assessments/{aid}")
def get_assessment(aid: str, p: Principal = Depends(viewer), db: Session = Depends(get_db)) -> dict:
    a = owned(db, Assessment, aid, p.tenant_id)
    out = as_dict(a)
    cov = db.execute(select(CheckRun.outcome, func.count()).where(CheckRun.assessment_id == a.id)
                     .group_by(CheckRun.outcome)).all()
    out["coverage"] = {k: v for k, v in cov}
    out["findings_by_severity"] = dict(db.execute(
        select(Finding.severity, func.count()).where(Finding.tenant_id == p.tenant_id,
                                                     Finding.last_assessment_id == a.id)
        .group_by(Finding.severity)).all())
    return out


@router.get("/assessments/{aid}/events")
def assessment_events(aid: str, after: int = 0, p: Principal = Depends(viewer), db: Session = Depends(get_db)) -> list[dict]:
    a = owned(db, Assessment, aid, p.tenant_id)
    rows = db.execute(select(AssessmentEvent).where(AssessmentEvent.assessment_id == a.id, AssessmentEvent.id > after)
                      .order_by(AssessmentEvent.id).limit(500)).scalars()
    return [as_dict(e) for e in rows]


@router.get("/assessments/{aid}/coverage")
def assessment_coverage(aid: str, outcome: str | None = None, p: Principal = Depends(viewer),
                        db: Session = Depends(get_db)) -> list[dict]:
    a = owned(db, Assessment, aid, p.tenant_id)
    q = select(CheckRun).where(CheckRun.assessment_id == a.id)
    if outcome:
        q = q.where(CheckRun.outcome == outcome)
    return [as_dict(c) for c in db.execute(q.order_by(CheckRun.id).limit(5000)).scalars()]


@router.post("/assessments/{aid}/cancel")
def cancel_assessment(aid: str, request: Request, p: Principal = Depends(assessor), db: Session = Depends(get_db)) -> dict:
    a = owned(db, Assessment, aid, p.tenant_id)
    if a.status not in ("queued", "running"):
        raise HTTPException(400, f"Assessment is already {a.status}.")
    a.cancel_requested = True
    if a.status == "queued":
        a.status = "cancelled"
    audit(db, p.tenant_id, "assessment.cancel_requested", user_id=p.id, target_type="assessment", target_id=a.id,
          ip=client_ip(request))
    db.commit()
    return as_dict(a)


# ------------------------------------------------------------------- findings
class FindingPatch(BaseModel):
    status: str | None = None
    note: str = Field(default="", max_length=4000)
    owner: str | None = Field(default=None, max_length=200)
    due_date: datetime | None = None


class CommentIn(BaseModel):
    note: str = Field(min_length=1, max_length=4000)


def _finding_q(p: Principal, status, severity, provider, account_id, check_id, assessment_id, q):
    s = select(Finding).where(Finding.tenant_id == p.tenant_id)
    if status == "active":
        s = s.where(Finding.status.in_(ACTIVE))
    elif status:
        s = s.where(Finding.status.in_(status.split(",")))
    if severity:
        s = s.where(Finding.severity.in_(severity.split(",")))
    if provider:
        s = s.where(Finding.provider == provider)
    if account_id:
        s = s.where(Finding.account_id == account_id)
    if check_id:
        s = s.where(Finding.check_id == check_id)
    if assessment_id:
        s = s.where(Finding.last_assessment_id == assessment_id)
    if q:
        like = f"%{q[:100].replace('%', '').replace('_', '')}%"
        s = s.where(or_(Finding.title.ilike(like), Finding.resource_id.ilike(like), Finding.ref.ilike(like)))
    return s


@router.get("/findings")
def list_findings(status: str | None = None, severity: str | None = None, provider: str | None = None,
                  account_id: str | None = None, check_id: str | None = None, assessment_id: str | None = None,
                  q: str | None = None, offset: int = 0, limit: int = 100, p: Principal = Depends(viewer),
                  db: Session = Depends(get_db)) -> dict:
    s = _finding_q(p, status, severity, provider, account_id, check_id, assessment_id, q)
    total = db.execute(select(func.count()).select_from(s.subquery())).scalar()
    rows = db.execute(s.order_by(Finding.risk_score.desc(), Finding.last_seen.desc())
                      .offset(max(0, offset)).limit(max(1, min(limit, 500)))).scalars()
    keep = ("id", "ref", "title", "check_id", "provider", "account_ref", "resource_id", "resource_type", "region",
            "severity", "validation", "status", "risk_score", "cvss_score", "first_seen", "last_seen", "owner",
            "due_date", "occurrences", "category")
    return {"total": total, "items": [{k: v for k, v in as_dict(f).items() if k in keep} for f in rows]}


@router.get("/findings/{fid}")
def get_finding(fid: str, p: Principal = Depends(viewer), db: Session = Depends(get_db)) -> dict:
    f = owned(db, Finding, fid, p.tenant_id)
    out = as_dict(f, exclude={"fingerprint"})
    out["history"] = [as_dict(h) for h in f.history]
    return out


@router.patch("/findings/{fid}")
def update_finding(fid: str, body: FindingPatch, request: Request, p: Principal = Depends(assessor),
                   db: Session = Depends(get_db)) -> dict:
    f = owned(db, Finding, fid, p.tenant_id)
    detail: dict = {}
    if body.status is not None:
        if body.status not in STATUSES:
            raise HTTPException(400, "Unknown status.")
        frm = f.status
        try:
            change_status(db, f, body.status, p.id, body.note)
        except ValueError as exc:
            raise HTTPException(400, str(exc)) from None
        detail["status"] = [frm, f.status]
    if body.owner is not None:
        f.owner = body.owner
        detail["owner"] = body.owner
    if body.due_date is not None:
        f.due_date = body.due_date
        detail["due_date"] = body.due_date.isoformat()
    if not detail:
        raise HTTPException(400, "Nothing to change.")
    audit(db, p.tenant_id, "finding.updated", user_id=p.id, target_type="finding", target_id=f.id,
          ip=client_ip(request), detail=detail)
    db.commit()
    return get_finding(fid, p, db)


@router.post("/findings/{fid}/comments", status_code=201)
def comment_finding(fid: str, body: CommentIn, p: Principal = Depends(assessor), db: Session = Depends(get_db)) -> dict:
    f = owned(db, Finding, fid, p.tenant_id)
    _hist(db, f, "comment", note=body.note, actor=p.id)
    db.commit()
    return {"ok": True}


# --------------------------------------------------------------------- assets
@router.get("/assets")
def list_assets(provider: str | None = None, exposure: str | None = None, account_id: str | None = None,
                q: str | None = None, offset: int = 0, limit: int = 200, p: Principal = Depends(viewer),
                db: Session = Depends(get_db)) -> dict:
    s = select(Asset).where(Asset.tenant_id == p.tenant_id)
    if provider:
        s = s.where(Asset.provider == provider)
    if exposure:
        s = s.where(Asset.exposure == exposure)
    if account_id:
        s = s.where(Asset.account_id == account_id)
    if q:
        s = s.where(Asset.name.ilike(f"%{q[:100].replace('%', '').replace('_', '')}%"))
    total = db.execute(select(func.count()).select_from(s.subquery())).scalar()
    rows = db.execute(s.order_by(Asset.last_seen.desc()).offset(max(0, offset)).limit(max(1, min(limit, 1000)))).scalars()
    return {"total": total, "items": [as_dict(a) for a in rows]}


# ------------------------------------------------------------------ dashboard
@router.get("/dashboard")
def dashboard(p: Principal = Depends(viewer), db: Session = Depends(get_db)) -> dict:
    """Everything here is counted from stored scan results; with no scans the
    numbers are zero and the posture score is null, never a placeholder."""
    t = p.tenant_id
    active = db.execute(select(Finding.severity, Finding.provider, Finding.account_id, Finding.validation)
                        .where(Finding.tenant_id == t, Finding.status.in_(ACTIVE))).all()
    by_sev = Tally(r[0] for r in active)
    by_provider: dict[str, dict] = {}
    for sev, prov, _, _ in active:
        by_provider.setdefault(prov, Tally())[sev] += 1
    status_counts = dict(db.execute(select(Finding.status, func.count()).where(Finding.tenant_id == t)
                                    .group_by(Finding.status)).all())
    accounts = db.execute(select(CloudAccount).where(CloudAccount.tenant_id == t)).scalars().all()
    asset_counts = dict(db.execute(select(Asset.account_id, func.count()).where(Asset.tenant_id == t,
                                                                               Asset.last_assessed.is_not(None))
                                   .group_by(Asset.account_id)).all())
    per_account = []
    for a in accounts:
        sev = Tally(r[0] for r in active if r[2] == a.id)
        per_account.append({"id": a.id, "name": a.name, "provider": a.provider, "account_ref": a.account_ref,
                            "status": a.status, "open": dict(sev), "assessed_resources": asset_counts.get(a.id, 0),
                            "posture_score": posture_score(dict(sev), asset_counts.get(a.id, 0))})
    public_assets = db.execute(select(func.count()).select_from(Asset).where(Asset.tenant_id == t,
                                                                            Asset.exposure == "public")).scalar()
    total_assets = db.execute(select(func.count()).select_from(Asset).where(Asset.tenant_id == t)).scalar()
    since = datetime.now(timezone.utc) - timedelta(days=30)
    hist = db.execute(select(FindingHistory.ts, FindingHistory.event, FindingHistory.to_status)
                      .join(Finding, Finding.id == FindingHistory.finding_id)
                      .where(Finding.tenant_id == t, FindingHistory.ts >= since)).all()
    trend: dict[str, dict] = {}
    for ts, ev, to in hist:
        day = ts.date().isoformat()
        d = trend.setdefault(day, {"opened": 0, "fixed": 0, "reopened": 0})
        if ev == "created":
            d["opened"] += 1
        elif ev == "status" and to in ("fixed", "reopened"):
            d[to] += 1
    top = db.execute(select(Finding).where(Finding.tenant_id == t, Finding.status.in_(ACTIVE))
                     .order_by(Finding.risk_score.desc()).limit(10)).scalars()
    recent = db.execute(select(Assessment).where(Assessment.tenant_id == t)
                        .order_by(Assessment.created_at.desc()).limit(8)).scalars()
    total_resources = sum(asset_counts.values())
    return {
        "open_by_severity": dict(by_sev), "open_total": len(active),
        "confirmed_open": sum(1 for r in active if r[3] == "confirmed"),
        "by_provider": {k: dict(v) for k, v in by_provider.items()}, "status_counts": status_counts,
        "accounts": per_account, "assets_total": total_assets, "public_assets": public_assets,
        "posture_score": posture_score(dict(by_sev), total_resources),
        "trend": dict(sorted(trend.items())),
        "top_risks": [{k: v for k, v in as_dict(f).items() if k in ("id", "ref", "title", "severity", "provider",
                                                                       "resource_id", "risk_score", "validation")}
                      for f in top],
        "recent_assessments": [as_dict(a) for a in recent],
        "has_data": total_assets > 0 or bool(status_counts),
    }


# ------------------------------------------------------------------ audit log
@router.get("/audit")
def audit_log(action: str | None = None, limit: int = 200, p: Principal = Depends(admin),
              db: Session = Depends(get_db)) -> list[dict]:
    q = select(AuditEvent).where(AuditEvent.tenant_id == p.tenant_id)
    if action:
        q = q.where(AuditEvent.action.like(f"{action.replace('%', '')}%"))
    return [as_dict(e) for e in db.execute(q.order_by(AuditEvent.created_at.desc()).limit(max(1, min(limit, 1000)))).scalars()]
