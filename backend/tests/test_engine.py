"""End-to-end assessment runs through the scan engine and database, using moto."""
import json
from datetime import timedelta

import boto3
import pytest
from moto import mock_aws
from sqlalchemy import select

from app import db as dbmod
from app.core.credentials import destroy_credentials, open_credentials, store_credentials
from app.core.engine import run_assessment
from app.core.findings import change_status
from app.models import (Assessment, AssessmentEvent, AuditEvent, CheckRun, CloudAccount, Finding, FindingHistory,
                        Scope, Tenant, utcnow)

KEYS = {"access_key_id": "AKIAIOSFODNN7EXAMPLE", "secret_access_key": "SECRETVALUE-DO-NOT-LEAK", "region": "us-east-1"}


@pytest.fixture()
def world():
    dbmod.init_engine()
    dbmod.create_all()
    with dbmod.session_scope() as db:
        t = Tenant(name="Acme")
        db.add(t)
        db.flush()
        sec = store_credentials(db, t.id, KEYS)
        acct = CloudAccount(tenant_id=t.id, provider="aws", name="prod", auth_method="access_keys",
                            account_ref="123456789012", secret_id=sec.id, status="verified", created_by="u1")
        scope = Scope(tenant_id=t.id, name="prod s3", providers=["aws"], attestation="I am authorised",
                      authorized_by="u1",
                      targets=[{"type": "cloud_account", "provider": "aws", "value": "123456789012"}])
        db.add_all([acct, scope])
        db.flush()
        ids = {"tenant": t.id, "account": acct.id, "scope": scope.id, "secret": sec.id}
    return ids


def new_assessment(w, modules=("s3",), **kw):
    with dbmod.session_scope() as db:
        a = Assessment(tenant_id=w["tenant"], scope_id=kw.get("scope", w["scope"]), account_id=w["account"],
                       kind="cloud", provider="aws", modules=list(modules), options=kw.get("options", {}),
                       created_by="u1")
        db.add(a)
        db.flush()
        return a.id


def s3_setup():
    s3 = boto3.client("s3", region_name="us-east-1")
    s3.create_bucket(Bucket="open-bkt")
    s3.put_bucket_policy(Bucket="open-bkt", Policy=json.dumps({"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Principal": "*", "Action": "s3:GetObject", "Resource": "arn:aws:s3:::open-bkt/*"}]}))
    return s3


def findings(w, check=None):
    with dbmod.session_scope() as db:
        q = select(Finding).where(Finding.tenant_id == w["tenant"])
        if check:
            q = q.where(Finding.check_id == check)
        return [dict(id=f.id, ref=f.ref, check=f.check_id, status=f.status, occ=f.occurrences, rid=f.resource_id)
                for f in db.execute(q).scalars()]


@mock_aws
def test_full_run_persists_and_audits(world):
    s3_setup()
    aid = new_assessment(world)
    st = run_assessment(aid)
    assert st in ("completed", "completed_with_errors")
    fs = findings(world)
    assert fs and all(f["ref"].startswith("CVF-") for f in fs)
    assert any(f["check"] == "AWS-S3-004" for f in fs)
    with dbmod.session_scope() as db:
        assert db.execute(select(CheckRun).where(CheckRun.assessment_id == aid)).first()
        acc = db.execute(select(AuditEvent).where(AuditEvent.action == "credential.access")).scalars().all()
        assert len(acc) == 1 and acc[0].target_id == world["account"]
        msgs = " ".join(e.message for e in db.execute(select(AssessmentEvent)).scalars())
        dump = json.dumps([a.detail for a in db.execute(select(AuditEvent)).scalars()], default=str)
        for leak in ("SECRETVALUE-DO-NOT-LEAK", "AKIAIOSFODNN7EXAMPLE"):
            assert leak not in msgs and leak not in dump


@mock_aws
def test_dedup_fix_and_reopen(world):
    s3 = s3_setup()
    run_assessment(new_assessment(world))
    first = {f["id"]: f for f in findings(world)}
    run_assessment(new_assessment(world))
    second = findings(world)
    assert {f["id"] for f in second} == set(first), "a repeat run must not create duplicates"
    assert all(f["occ"] == 2 for f in second if f["status"] == "open")

    s3.delete_bucket_policy(Bucket="open-bkt")
    run_assessment(new_assessment(world))
    pub = findings(world, "AWS-S3-004")
    assert pub and all(f["status"] == "fixed" for f in pub)

    s3.put_bucket_policy(Bucket="open-bkt", Policy=json.dumps({"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Principal": "*", "Action": "s3:GetObject", "Resource": "arn:aws:s3:::open-bkt/*"}]}))
    run_assessment(new_assessment(world))
    pub = findings(world, "AWS-S3-004")
    assert len(pub) == 1 and pub[0]["status"] == "reopened"
    with dbmod.session_scope() as db:
        hist = db.execute(select(FindingHistory).where(FindingHistory.finding_id == pub[0]["id"])
                          .order_by(FindingHistory.id)).scalars().all()
        ev = [(h.event, h.to_status) for h in hist]
    assert ev[0][0] == "created"
    assert [t for e, t in ev if e == "status"] == ["fixed", "reopened"]


@mock_aws
def test_suppressed_finding_stays_suppressed(world):
    s3_setup()
    run_assessment(new_assessment(world))
    fid = findings(world, "AWS-S3-004")[0]["id"]
    with dbmod.session_scope() as db:
        f = db.get(Finding, fid)
        with pytest.raises(ValueError):
            change_status(db, f, "accepted_risk", "u1", "")      # a reason is required
        change_status(db, f, "accepted_risk", "u1", "Public website assets by design")
    run_assessment(new_assessment(world))
    assert findings(world, "AWS-S3-004")[0]["status"] == "accepted_risk"


@mock_aws
def test_account_outside_scope_is_refused(world):
    s3_setup()
    with dbmod.session_scope() as db:
        s = db.get(Scope, world["scope"])
        s.targets = [{"type": "cloud_account", "provider": "aws", "value": "999999999999"}]
    aid = new_assessment(world)
    assert run_assessment(aid) == "failed"
    assert findings(world) == []


@mock_aws
@pytest.mark.parametrize("change", ["revoked", "expired"])
def test_inactive_scope_is_refused(world, change):
    with dbmod.session_scope() as db:
        s = db.get(Scope, world["scope"])
        if change == "revoked":
            s.status = "revoked"
        else:
            s.expires_at = utcnow() - timedelta(minutes=1)
    assert run_assessment(new_assessment(world)) == "failed"


@mock_aws
def test_identity_mismatch_stops(world):
    with dbmod.session_scope() as db:
        a = db.get(CloudAccount, world["account"])
        a.account_ref = "999999999999"
        s = db.get(Scope, world["scope"])
        s.targets = [{"type": "cloud_account", "provider": "aws", "value": "999999999999"}]
    assert run_assessment(new_assessment(world)) == "failed"
    with dbmod.session_scope() as db:
        assert db.execute(select(AuditEvent).where(AuditEvent.action == "assessment.identity_mismatch")).first()
    assert findings(world) == []


@mock_aws
def test_revoked_credentials_are_unusable(world):
    with dbmod.session_scope() as db:
        a = db.get(CloudAccount, world["account"])
        destroy_credentials(db, a.secret_id)
    assert run_assessment(new_assessment(world)) == "failed"


@mock_aws
def test_opt_in_module_needs_scope_flag(world):
    s3_setup()
    aid = new_assessment(world, modules=("s3", "s3_anonymous_verification"))
    run_assessment(aid)
    with dbmod.session_scope() as db:
        msgs = [e.message for e in db.execute(select(AssessmentEvent).where(AssessmentEvent.assessment_id == aid)).scalars()]
        assert not db.execute(select(CheckRun).where(CheckRun.check_id == "anon.verify")).first()
    assert any("needs 'anonymous_verification'" in m for m in msgs)


@mock_aws
def test_planned_module_never_claims_results(world, monkeypatch):
    # every AWS module is implemented now, so register a planned one for this test
    from app.core.plugin import ModuleSpec
    from app.providers.aws import plugin as awsplug
    monkeypatch.setattr(awsplug, "MODULES", awsplug.MODULES + [ModuleSpec("future", "Future", "", [], status="planned")])
    aid = new_assessment(world, modules=("future",))
    assert run_assessment(aid) == "failed"


@mock_aws
def test_cancel_keeps_partial_and_closes_nothing(world, monkeypatch):
    s3 = s3_setup()
    run_assessment(new_assessment(world))
    s3.delete_bucket_policy(Bucket="open-bkt")
    from app.core.plugin import CancelledError
    from app.providers.aws.plugin import PLUGIN

    def cancelled(*a, **k):
        raise CancelledError()
    monkeypatch.setattr(PLUGIN, "run_module", cancelled)
    assert run_assessment(new_assessment(world)) == "cancelled"
    assert all(f["status"] != "fixed" for f in findings(world))


def test_credentials_bound_to_tenant(world):
    with dbmod.session_scope() as db:
        other = Tenant(name="Other")
        db.add(other)
        db.flush()
        # A row in another tenant pointing at tenant A's secret must not be able to open it.
        stolen = CloudAccount(tenant_id=other.id, provider="aws", name="x", auth_method="access_keys",
                              account_ref="123456789012", secret_id=world["secret"], status="verified", created_by="u2")
        db.add(stolen)
        db.flush()
        with pytest.raises(PermissionError):
            open_credentials(db, stolen, purpose="test")
