"""Assessment engine: runs one cloud assessment end to end.

Order of operations (each step can stop the run):
  1. scope is active and names this provider + this account          (authorisation)
  2. account credentials are verified and not revoked
  3. credentials are unsealed (audited) and a session is opened
  4. the caller identity is re-checked: it must still resolve to the account
     the scope authorises -- stops a swapped key from widening the scope
  5. modules run one by one; opt-in modules need both the scope flag and the
     per-assessment option
  6. results are persisted after each module; findings are de-duplicated and
     closed only where a check actually ran and passed
The run's status says exactly what happened: ``completed``,
``completed_with_errors``, ``failed`` or ``cancelled``.
"""
from __future__ import annotations

import logging
import threading
import traceback

from sqlalchemy import select
from sqlalchemy.orm import Session

from ..config import get_settings
from ..db import SessionLocal
from ..models import Assessment, AssessmentEvent, Asset, CheckRun, CloudAccount, Scope, utcnow
from ..security.redact import redact_text
from .audit import audit
from .credentials import open_credentials
from .findings import close_unobserved, fingerprint, upsert_asset, upsert_finding
from .plugin import AuthError, CancelledError, ScanContext
from .registry import get_provider
from .scope import covers_account, is_active, resource_filter

log = logging.getLogger(__name__)

OPT_IN_FLAG = {"anonymous_verification": "allow_anonymous_verification",
               "data_inspection": "allow_data_inspection",
               "active_external": "allow_active_external"}


class _Emitter:
    def __init__(self, assessment_id: str):
        self.aid = assessment_id
        self.lock = threading.Lock()

    def __call__(self, level: str, msg: str) -> None:
        msg = redact_text(str(msg))[:2000]
        with self.lock:
            db = SessionLocal()
            try:
                db.add(AssessmentEvent(assessment_id=self.aid, level=level, message=msg))
                db.commit()
            finally:
                db.close()


def _cancelled_fn(aid: str):
    def f() -> bool:
        db = SessionLocal()
        try:
            return bool(db.execute(select(Assessment.cancel_requested).where(Assessment.id == aid)).scalar())
        finally:
            db.close()
    return f


def _fail(db: Session, a: Assessment, emit, msg: str, status: str = "failed") -> None:
    a.status, a.error, a.finished_at = status, msg, utcnow()
    db.commit()
    emit("error" if status == "failed" else "warning", msg)


def run_assessment(assessment_id: str, *, session_factory=None) -> str:
    """Run synchronously; returns the final status. Safe to call from a worker."""
    db = SessionLocal()
    emit = _Emitter(assessment_id)
    try:
        a = db.get(Assessment, assessment_id)
        if a is None:
            return "missing"
        if a.status not in ("queued",):
            return a.status
        a.status, a.started_at = "running", utcnow()
        a.progress = {"module": "", "done": 0, "total": len(a.modules)}
        db.commit()
        scope = db.get(Scope, a.scope_id)
        acct = db.get(CloudAccount, a.account_id) if a.account_id else None
        if scope is None or scope.tenant_id != a.tenant_id or not is_active(scope):
            _fail(db, a, emit, "Authorisation scope is missing, revoked or expired; nothing was assessed.")
            return a.status
        if acct is None or acct.tenant_id != a.tenant_id:
            _fail(db, a, emit, "Cloud account not found; nothing was assessed.")
            return a.status
        if acct.status != "verified":
            _fail(db, a, emit, f"Cloud account is '{acct.status}', not verified; nothing was assessed.")
            return a.status
        if not covers_account(scope, acct.provider, acct.account_ref):
            _fail(db, a, emit, "The authorisation scope does not include this cloud account; nothing was assessed.")
            return a.status
        plugin = get_provider(acct.provider)
        known = {m.id: m for m in plugin.modules()}
        options = dict(a.options or {})
        flags = {"allow_anonymous_verification": scope.allow_anonymous_verification,
                 "allow_data_inspection": scope.allow_data_inspection,
                 "allow_active_external": scope.allow_active_external}
        to_run = []
        for mid in a.modules:
            m = known.get(mid)
            if m is None:
                emit("warning", f"Unknown module '{mid}' skipped")
                continue
            if m.opt_in:
                if not flags.get(OPT_IN_FLAG[m.opt_in]):
                    emit("warning", f"Module '{m.name}' needs '{m.opt_in}' to be allowed in the scope; skipped")
                    continue
                options[m.opt_in] = True
                continue
            if m.status != "implemented":
                emit("warning", f"Module '{m.name}' is not implemented yet; skipped (no results claimed)")
                continue
            to_run.append(m)
        if not to_run:
            _fail(db, a, emit, "No runnable modules were selected; nothing was assessed.")
            return a.status

        try:
            values = open_credentials(db, acct, purpose=f"assessment:{a.id}")
            db.commit()
        except Exception as exc:  # noqa: BLE001
            _fail(db, a, emit, f"Credentials unavailable: {redact_text(str(exc))}")
            return a.status
        try:
            session = (session_factory or plugin.connect)(acct.auth_method, values)
        except AuthError as exc:
            _fail(db, a, emit, f"Authentication failed: {redact_text(str(exc))}")
            return a.status
        finally:
            values = None  # noqa: F841  drop plaintext reference early
        try:
            ident = plugin.verify(session)
        except AuthError as exc:
            session.close()
            _fail(db, a, emit, f"Authentication failed: {redact_text(str(exc))}")
            return a.status
        if ident.account_ref != acct.account_ref:
            session.close()
            audit(db, a.tenant_id, "assessment.identity_mismatch", target_type="assessment", target_id=a.id,
                  detail={"expected": acct.account_ref, "got": ident.account_ref})
            _fail(db, a, emit, "Credentials now resolve to a different account than the one authorised; stopped.")
            return a.status
        emit("info", f"Authenticated to {plugin.name} account {acct.account_ref} as {ident.principal}")
        for w in ident.warnings:
            emit("warning", w)

        s = get_settings()
        ctx = ScanContext(assessment_id=a.id, account_ref=acct.account_ref, options=options, scope_flags=flags,
                          resource_filter=resource_filter(scope, acct.provider), rate=s.scan_api_rate_per_sec,
                          max_concurrency=s.scan_max_concurrency, emit=emit, is_cancelled=_cancelled_fn(a.id))
        observed: set[str] = set()
        evaluated: set[tuple[str, str]] = set()
        errored: set[tuple[str, str]] = set()
        stats = {"modules_ok": 0, "modules_failed": 0, "resources": 0, "findings": 0, "new_findings": 0,
                 "checks_passed": 0, "checks_errored": 0, "closed": 0}
        status = "completed"
        try:
            for i, m in enumerate(to_run):
                a.progress = {"module": m.id, "done": i, "total": len(to_run)}
                db.commit()
                emit("info", f"Module started: {m.name}")
                ok = True
                try:
                    plugin.run_module(session, m.id, ctx)
                except CancelledError:
                    raise
                except NotImplementedError:
                    ok = False
                    emit("warning", f"Module '{m.name}' is not implemented for this provider; skipped")
                except AuthError as exc:
                    ok = False
                    emit("error", f"Module '{m.name}' lost authentication: {redact_text(str(exc))}")
                except Exception as exc:  # noqa: BLE001
                    ok = False
                    log.warning("module %s failed: %s", m.id, redact_text(traceback.format_exc()))
                    emit("error", f"Module '{m.name}' failed: {type(exc).__name__}: {redact_text(str(exc))[:300]}")
                _persist(db, a, acct, ctx, observed, evaluated, errored, stats)
                stats["modules_ok" if ok else "modules_failed"] += 1
                emit("info", f"Module finished: {m.name}")
        except CancelledError:
            _persist(db, a, acct, ctx, observed, evaluated, errored, stats)
            status = "cancelled"
            emit("warning", "Assessment cancelled by user; partial results kept, nothing auto-closed")
        finally:
            session.close()

        if status != "cancelled":
            stats["closed"] = close_unobserved(db, a.tenant_id, acct.provider, acct.account_ref, a.id,
                                               observed, evaluated - errored)
            if stats["modules_ok"] == 0:
                status = "failed"
                a.error = "Every selected module failed; see the event log."
            elif stats["modules_failed"] or stats["checks_errored"]:
                status = "completed_with_errors"
        a.stats, a.status, a.finished_at = stats, status, utcnow()
        a.progress = {"module": "", "done": len(to_run), "total": len(to_run)}
        audit(db, a.tenant_id, "assessment.finished", target_type="assessment", target_id=a.id,
              detail={"status": status, **stats})
        db.commit()
        emit("info", f"Assessment {status}: {stats['findings']} finding(s) observed, {stats['new_findings']} new, "
                     f"{stats['closed']} closed as fixed, {stats['checks_errored']} check error(s)")
        return status
    except Exception as exc:  # noqa: BLE001
        db.rollback()
        a = db.get(Assessment, assessment_id)
        if a is not None:
            _fail(db, a, emit, f"Internal error: {type(exc).__name__}")
        log.error("assessment %s crashed: %s", assessment_id, redact_text(traceback.format_exc()))
        return "failed"
    finally:
        db.close()


def _persist(db: Session, a: Assessment, acct: CloudAccount, ctx: ScanContext, observed: set, evaluated: set,
             errored: set, stats: dict) -> None:
    assets, findings, coverage = ctx.drain()
    by_rid = {}
    for rec in assets:
        by_rid[rec.resource_id] = upsert_asset(db, a.tenant_id, acct.provider, acct.id, acct.account_ref, rec)
    stats["resources"] += len(assets)
    for d in findings:
        fp = fingerprint(a.tenant_id, acct.provider, acct.account_ref, d)
        if fp in observed:
            continue
        observed.add(fp)
        evaluated.add((d.check_id, d.resource_id))
        asset = by_rid.get(d.resource_id)
        if asset is None:
            asset = db.execute(select(Asset).where(Asset.tenant_id == a.tenant_id, Asset.provider == acct.provider,
                                                   Asset.resource_id == d.resource_id)).scalar_one_or_none()
        _, new = upsert_finding(db, a.tenant_id, acct.provider, acct.id, acct.account_ref, d, a.id, asset)
        stats["findings"] += 1
        stats["new_findings"] += int(new)
    for check_id, rid, outcome, msg in coverage:
        db.add(CheckRun(assessment_id=a.id, check_id=check_id, resource_id=rid[:500], outcome=outcome,
                        message=redact_text(msg)[:1000]))
        if outcome == "pass":
            evaluated.add((check_id, rid))
            stats["checks_passed"] += 1
        elif outcome == "error":
            errored.add((check_id, rid))
            stats["checks_errored"] += 1
    db.commit()
