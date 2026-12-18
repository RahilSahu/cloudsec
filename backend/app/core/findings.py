"""Finding persistence: fingerprinting, deduplication, history and status.

Status model (spec section 13)::

    open -> acknowledged -> in_progress -> fixed
    fixed -> reopened            (scanner observes it again)
    * -> retest_required         (assessor marks a fix for verification)
    retest_required -> fixed     (next scan evaluates the check and it passes)
    retest_required -> reopened  (next scan observes it again)
    * -> accepted_risk | false_positive   (preserved across scans)

The scanner only closes a finding when the same check *ran* on the same
resource in a later assessment and did not produce it. A check that errored
or was skipped never closes anything.
"""
from __future__ import annotations

import hashlib
from dataclasses import asdict

from sqlalchemy import select
from sqlalchemy.orm import Session

from ..models import Asset, Counter, Finding, FindingHistory, utcnow
from .plugin import AssetRecord, FindingDraft
from .scoring import cvss31_base, risk_score

STATUSES = ["open", "acknowledged", "in_progress", "fixed", "retest_required", "reopened",
            "accepted_risk", "false_positive"]
ACTIVE = {"open", "acknowledged", "in_progress", "reopened", "retest_required"}
SUPPRESSED = {"accepted_risk", "false_positive"}
MANUAL_TRANSITIONS = {
    "open": {"acknowledged", "in_progress", "accepted_risk", "false_positive", "fixed", "retest_required"},
    "acknowledged": {"in_progress", "accepted_risk", "false_positive", "fixed", "retest_required", "open"},
    "in_progress": {"retest_required", "fixed", "accepted_risk", "false_positive", "acknowledged"},
    "reopened": {"acknowledged", "in_progress", "accepted_risk", "false_positive", "retest_required", "fixed"},
    "retest_required": {"in_progress", "reopened", "fixed"},
    "fixed": {"reopened", "retest_required"},
    "accepted_risk": {"open"},
    "false_positive": {"open"},
}


def fingerprint(tenant_id: str, provider: str, account_ref: str, d: FindingDraft) -> str:
    raw = "|".join([tenant_id, provider, account_ref, d.check_id, d.resource_id, d.dedup_extra])
    return hashlib.sha256(raw.encode()).hexdigest()


def next_ref(db: Session, tenant_id: str, name: str = "finding", prefix: str = "CVF") -> str:
    c = db.execute(select(Counter).where(Counter.tenant_id == tenant_id, Counter.name == name)
                   .with_for_update()).scalar_one_or_none()
    if c is None:
        c = Counter(tenant_id=tenant_id, name=name, value=0)
        db.add(c)
    c.value += 1
    db.flush()
    return f"{prefix}-{c.value:06d}"


def upsert_asset(db: Session, tenant_id: str, provider: str, account_id: str | None, account_ref: str,
                 a: AssetRecord, source: str = "cloud") -> Asset:
    row = db.execute(select(Asset).where(Asset.tenant_id == tenant_id, Asset.provider == provider,
                                         Asset.resource_id == a.resource_id)).scalar_one_or_none()
    now = utcnow()
    if row is None:
        row = Asset(tenant_id=tenant_id, provider=provider, account_id=account_id, account_ref=account_ref,
                    resource_type=a.resource_type, resource_id=a.resource_id, name=a.name, region=a.region,
                    exposure=a.exposure, attributes=a.attributes, source=source, first_seen=now)
        db.add(row)
    row.name, row.region, row.exposure, row.attributes = a.name, a.region, a.exposure, a.attributes
    row.last_seen = now
    row.last_assessed = now
    db.flush()
    return row


def _hist(db: Session, f: Finding, event: str, *, frm: str = "", to: str = "", note: str = "",
          assessment_id: str | None = None, actor: str = "system") -> None:
    db.add(FindingHistory(finding_id=f.id, event=event, from_status=frm, to_status=to, note=note,
                          assessment_id=assessment_id, actor=actor))


def upsert_finding(db: Session, tenant_id: str, provider: str, account_id: str | None, account_ref: str,
                   d: FindingDraft, assessment_id: str, asset: Asset | None) -> tuple[Finding, bool]:
    fp = fingerprint(tenant_id, provider, account_ref, d)
    row = db.execute(select(Finding).where(Finding.tenant_id == tenant_id, Finding.fingerprint == fp)
                     ).scalar_one_or_none()
    cvss = cvss31_base(d.cvss_vector) if d.cvss_vector else None
    exposure = asset.exposure if asset else "unknown"
    desc = d.description
    # Readers know resources by name (a Name tag, an alias), not by an id or ARN.
    if asset is not None and asset.name and asset.name not in desc \
            and asset.name != d.resource_id.rsplit("/", 1)[-1].rsplit(":", 1)[-1]:
        desc = f"{desc} Resource name: {asset.name}." if desc else f"Resource name: {asset.name}."
    fields = dict(check_id=d.check_id, category=d.category, title=d.title, provider=provider,
                  account_id=account_id, account_ref=account_ref, asset_id=asset.id if asset else None,
                  resource_id=d.resource_id, resource_type=d.resource_type, region=d.region,
                  severity=d.severity.value, validation=d.validation.value, cvss_vector=d.cvss_vector,
                  cvss_score=cvss, cwe=d.cwe, description=desc, technical_details=d.technical_details,
                  impact=d.impact, reproduction=d.reproduction, evidence=d.evidence,
                  affected_config=d.affected_config, remediation=d.remediation, references=d.references,
                  risk_score=risk_score(d.severity.value, d.validation.value, exposure, cvss))
    now = utcnow()
    if row is None:
        row = Finding(tenant_id=tenant_id, fingerprint=fp, ref=next_ref(db, tenant_id), status="open",
                      first_seen=now, last_seen=now, first_assessment_id=assessment_id,
                      last_assessment_id=assessment_id, occurrences=1, **fields)
        db.add(row)
        db.flush()
        _hist(db, row, "created", to="open", assessment_id=assessment_id)
        return row, True
    for k, v in fields.items():
        setattr(row, k, v)
    row.last_seen = now
    row.occurrences += 1
    row.last_assessment_id = assessment_id
    if row.status in ("fixed", "retest_required"):
        prev = row.status
        row.status, row.fixed_at = "reopened", None
        _hist(db, row, "status", frm=prev, to="reopened", note="observed again by scanner", assessment_id=assessment_id)
    else:
        _hist(db, row, "observed", assessment_id=assessment_id)
    return row, False


def close_unobserved(db: Session, tenant_id: str, provider: str, account_ref: str, assessment_id: str,
                     observed: set[str], evaluated: set[tuple[str, str]]) -> int:
    """Mark findings fixed when their check evaluated the resource this run without reproducing them."""
    rows = db.execute(select(Finding).where(Finding.tenant_id == tenant_id, Finding.provider == provider,
                                            Finding.account_ref == account_ref)).scalars().all()
    closed = 0
    now = utcnow()
    for f in rows:
        if f.fingerprint in observed or (f.check_id, f.resource_id) not in evaluated:
            continue
        if f.status in ACTIVE:
            prev = f.status
            f.status, f.fixed_at = "fixed", now
            _hist(db, f, "status", frm=prev, to="fixed", assessment_id=assessment_id,
                  note="check ran and the condition was not observed")
            closed += 1
        elif f.status in SUPPRESSED:
            _hist(db, f, "not_observed", assessment_id=assessment_id,
                  note="condition no longer observed; status left as set by assessor")
    return closed


def change_status(db: Session, f: Finding, to: str, actor: str, note: str = "") -> None:
    if to not in STATUSES:
        raise ValueError("unknown status")
    if to == f.status:
        return
    if to not in MANUAL_TRANSITIONS.get(f.status, set()):
        raise ValueError(f"cannot move a finding from {f.status} to {to}")
    if to in SUPPRESSED and not note.strip():
        raise ValueError("a justification note is required for accepted risk / false positive")
    prev = f.status
    f.status = to
    f.fixed_at = utcnow() if to == "fixed" else None
    _hist(db, f, "status", frm=prev, to=to, note=note[:4000], actor=actor)


def draft_dict(d: FindingDraft) -> dict:
    x = asdict(d)
    x["severity"], x["validation"] = d.severity.value, d.validation.value
    return x
