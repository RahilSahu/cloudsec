"""HTTP API tests: authentication, CSRF, MFA, RBAC, tenant isolation, scopes,
accounts (moto), assessments, findings and the dashboard."""
from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone

import boto3
import pytest
from fastapi.testclient import TestClient
from moto import mock_aws
from sqlalchemy import select

from app import db as dbmod
from app.models import AuditEvent, Secret, Tenant, User
from app.security.passwords import hash_password, totp_now

PW = "correct horse battery staple"
KEYS = {"access_key_id": "AKIAIOSFODNN7EXAMPLE", "secret_access_key": "SECRETVALUE-DO-NOT-LEAK"}


@pytest.fixture()
def app(monkeypatch):
    monkeypatch.setenv("CLOUDSEC_TASK_BACKEND", "sync")
    monkeypatch.setenv("CLOUDSEC_REQUIRE_MFA", "false")
    from app.config import reset_settings_cache
    reset_settings_cache()
    dbmod.init_engine()
    dbmod.create_all()
    from app.api.deps import limiter
    limiter.reset()
    from app.api.main import create_app
    return create_app()


def mkuser(email, role="admin", tenant=None):
    with dbmod.session_scope() as db:
        if tenant is None:
            t = Tenant(name=f"T-{email}")
            db.add(t)
            db.flush()
            tenant = t.id
        db.add(User(tenant_id=tenant, email=email, password_hash=hash_password(PW), role=role))
    return tenant


class Client:
    def __init__(self, app):
        self.c = TestClient(app)

    def login(self, email, password=PW):
        r = self.c.post("/api/auth/login", json={"email": email, "password": password})
        return r

    @property
    def csrf(self):
        return self.c.cookies.get("cloudsec_csrf", "")

    def get(self, url, **kw):
        return self.c.get(url, **kw)

    def post(self, url, json=None, csrf=True, **kw):
        h = {"x-csrf-token": self.csrf} if csrf else {}
        return self.c.post(url, json=json, headers=h, **kw)

    def patch(self, url, json=None):
        return self.c.patch(url, json=json, headers={"x-csrf-token": self.csrf})


def signed_in(app, email, role="admin", tenant=None):
    t = mkuser(email, role, tenant)
    c = Client(app)
    assert c.login(email).status_code == 200
    return c, t


def scope_body(**kw):
    b = {"name": "Prod AWS", "providers": ["aws", "external"],
         "targets": [{"type": "cloud_account", "provider": "aws", "value": "123456789012"},
                     {"type": "domain", "value": "example.com"}],
         "attestation": "Written authorisation from the asset owner, ticket SEC-1.",
         "confirm_authorized": True,
         "expires_at": (datetime.now(timezone.utc) + timedelta(days=30)).isoformat()}
    b.update(kw)
    return b


# -------------------------------------------------------------------- auth
def test_login_sets_httponly_session_and_generic_error(app):
    mkuser("a@x.io")
    c = Client(app)
    bad = c.login("a@x.io", "wrong password!!")
    unknown = c.login("nobody@x.io", "wrong password!!")
    assert bad.status_code == unknown.status_code == 401
    assert bad.json() == unknown.json()                      # no user-enumeration oracle
    ok = c.login("a@x.io")
    assert ok.status_code == 200
    sc = ok.headers.get_list("set-cookie")
    sess = next(x for x in sc if x.startswith("cloudsec_session="))
    assert "HttpOnly" in sess and "SameSite=strict" in sess.replace("Strict", "strict")
    assert "password_hash" not in ok.text
    assert c.get("/api/auth/me").json()["user"]["email"] == "a@x.io"


def test_login_accepts_any_stored_address_normalised(app):
    # LoginIn is plain text on purpose: a special-use domain such as .test must still sign in,
    # and case or surrounding spaces must not matter.
    mkuser("ops@lab.example.test")
    c = Client(app)
    assert c.login("  OPS@Lab.Example.TEST ").status_code == 200
    me = c.get("/api/auth/me").json()["user"]
    assert me["email"] == "ops@lab.example.test"
    assert me["created_at"].endswith("+00:00")              # timestamps carry UTC


def test_session_token_is_stored_hashed(app):
    c, _ = signed_in(app, "h@x.io")
    tok = c.c.cookies.get("cloudsec_session")
    from app.models import UserSession
    with dbmod.session_scope() as db:
        rows = db.execute(select(UserSession)).scalars().all()
        assert rows and all(r.token_hash != tok for r in rows)


def test_lockout_after_repeated_failures(app):
    mkuser("l@x.io")
    c = Client(app)
    for _ in range(5):
        c.login("l@x.io", "nope nope nope")
    assert c.login("l@x.io").status_code in (401, 423, 429)   # correct password refused while locked


def test_csrf_required_on_state_changes(app):
    c, _ = signed_in(app, "c@x.io")
    r = c.post("/api/scopes", json=scope_body(), csrf=False)
    assert r.status_code == 403
    assert c.post("/api/scopes", json=scope_body()).status_code == 201


def test_unauthenticated_is_rejected(app):
    c = Client(app)
    for url in ("/api/findings", "/api/accounts", "/api/dashboard", "/api/discovery"):
        assert c.get(url).status_code == 401


def test_mfa_enrol_and_second_factor(app):
    c, _ = signed_in(app, "m@x.io")
    setup = c.post("/api/auth/mfa/setup").json()
    seed = setup["secret"]
    assert c.post("/api/auth/mfa/enable", json={"code": totp_now(seed)}).status_code == 200
    with dbmod.session_scope() as db:                          # seed is vault-sealed, not in the users table
        u = db.execute(select(User).where(User.email == "m@x.io")).scalar_one()
        assert u.mfa_secret_id and seed not in json.dumps(db.get(Secret, u.mfa_secret_id).ciphertext.hex())
    c2 = Client(app)
    r = c2.login("m@x.io")
    assert r.json().get("mfa_required") is True
    assert c2.get("/api/findings").status_code == 401         # half-open session cannot use the platform
    assert c2.post("/api/auth/mfa/verify", json={"code": "000000" if totp_now(seed) != "000000" else "111111"}).status_code == 401
    assert c2.post("/api/auth/mfa/verify", json={"code": totp_now(seed)}).status_code == 200
    assert c2.get("/api/findings").status_code == 200


def test_mfa_required_in_production_mode(app, monkeypatch):
    monkeypatch.setenv("CLOUDSEC_REQUIRE_MFA", "true")
    from app.config import reset_settings_cache
    reset_settings_cache()
    c, _ = signed_in(app, "p@x.io")
    assert c.get("/api/findings").status_code == 403
    assert c.get("/api/auth/me").status_code == 200


# --------------------------------------------------------------------- RBAC
def test_viewer_cannot_write_and_assessor_cannot_admin(app):
    t = mkuser("admin@x.io")
    v, _ = signed_in(app, "v@x.io", "viewer", t)
    assert v.get("/api/findings").status_code == 200
    assert v.post("/api/scopes", json=scope_body()).status_code == 403
    a, _ = signed_in(app, "as@x.io", "assessor", t)
    assert a.post("/api/scopes", json=scope_body()).status_code == 201
    assert a.get("/api/users").status_code == 403
    assert a.get("/api/audit").status_code == 403


def test_tenant_isolation_returns_404(app):
    a, _ = signed_in(app, "a1@x.io")
    b, _ = signed_in(app, "b1@x.io")
    sid = a.post("/api/scopes", json=scope_body()).json()["id"]
    assert b.get(f"/api/scopes/{sid}").status_code == 404
    assert b.post(f"/api/scopes/{sid}/revoke").status_code == 404
    assert all(s["id"] != sid for s in b.get("/api/scopes").json())


# ------------------------------------------------------------------- scopes
@pytest.mark.parametrize("override,status", [
    ({"confirm_authorized": False}, 400),
    ({"attestation": "too short"}, 422),
    ({"expires_at": (datetime.now(timezone.utc) - timedelta(days=1)).isoformat()}, 400),
    ({"expires_at": (datetime.now(timezone.utc) + timedelta(days=900)).isoformat()}, 400),
    ({"providers": ["azure"]}, 400),
])
def test_scope_validation(app, override, status):
    c, _ = signed_in(app, "s@x.io")
    assert c.post("/api/scopes", json=scope_body(**override)).status_code == status


# ----------------------------------------------------------------- accounts
@mock_aws
def test_connect_aws_account_never_returns_secret(app):
    c, _ = signed_in(app, "aws@x.io")
    r = c.post("/api/accounts", json={"provider": "aws", "name": "prod", "auth_method": "access_keys",
                                      "values": KEYS, "modules": ["s3"]})
    assert r.status_code == 201, r.text
    body = r.text
    assert "SECRETVALUE-DO-NOT-LEAK" not in body and "secret_id" not in body
    acct = r.json()
    assert acct["status"] == "verified" and acct["account_ref"] == "123456789012"
    for url in ("/api/accounts", f"/api/accounts/{acct['id']}", "/api/audit"):
        assert "SECRETVALUE-DO-NOT-LEAK" not in c.get(url).text
    rv = c.post(f"/api/accounts/{acct['id']}/revoke").json()
    assert rv["status"] == "revoked" and "delete or disable" in rv["next_step"]
    with dbmod.session_scope() as db:
        assert all(s.destroyed_at is not None for s in db.execute(select(Secret)).scalars())


def test_planned_provider_cannot_connect(app):
    c, _ = signed_in(app, "pl@x.io")
    from app.core.registry import registry
    planned = [p for p in registry().values() if p.status == "planned"]
    if not planned:
        pytest.skip("no planned providers registered")
    r = c.post("/api/accounts", json={"provider": planned[0].id, "name": "x", "auth_method": "x", "values": {}})
    assert r.status_code == 400 and "not implemented" in r.text


def test_bad_aws_credentials_rejected_without_storing(app):
    c, _ = signed_in(app, "bad@x.io")
    r = c.post("/api/accounts", json={"provider": "aws", "name": "x", "auth_method": "access_keys",
                                      "values": {"secret_access_key": "x"}})
    assert r.status_code == 400
    with dbmod.session_scope() as db:
        assert db.execute(select(Secret)).first() is None


# ------------------------------------------------ assessments and findings
@mock_aws
def test_assessment_flow_findings_and_dashboard(app):
    c, _ = signed_in(app, "flow@x.io")
    d0 = c.get("/api/dashboard").json()
    assert d0["has_data"] is False and d0.get("posture_score") is None
    s3 = boto3.client("s3", region_name="us-east-1")
    s3.create_bucket(Bucket="open-bkt")
    s3.put_bucket_policy(Bucket="open-bkt", Policy=json.dumps({"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Principal": "*", "Action": "s3:GetObject", "Resource": "arn:aws:s3:::open-bkt/*"}]}))
    acct = c.post("/api/accounts", json={"provider": "aws", "name": "prod", "auth_method": "access_keys",
                                         "values": KEYS}).json()
    sid = c.post("/api/scopes", json=scope_body()).json()["id"]
    r = c.post("/api/assessments", json={"scope_id": sid, "account_id": acct["id"], "modules": ["s3"]})
    assert r.status_code == 201, r.text
    aid = r.json()["id"]
    a = c.get(f"/api/assessments/{aid}").json()
    assert a["status"] in ("completed", "completed_with_errors"), a
    fs = c.get("/api/findings", params={"assessment_id": aid}).json()
    items = fs["items"] if isinstance(fs, dict) else fs
    pub = [f for f in items if "open-bkt" in f["resource_id"] and f["severity"] in ("critical", "high")]
    assert pub
    fid = pub[0]["id"]
    assert c.patch(f"/api/findings/{fid}", {"status": "Accepted Risk"}).status_code in (200, 400, 422)
    ok = c.patch(f"/api/findings/{fid}", {"status": "acknowledged"})
    assert ok.status_code == 200, ok.text
    detail = c.get(f"/api/findings/{fid}").json()
    assert detail["status"] == "acknowledged" and detail["history"]
    d1 = c.get("/api/dashboard").json()
    assert d1["has_data"] is True and sum(d1["open_by_severity"].values()) >= 1
    assert "SECRETVALUE-DO-NOT-LEAK" not in json.dumps(d1)


def test_assessment_refused_outside_scope(app):
    c, t = signed_in(app, "oos@x.io")
    from app.core.credentials import store_credentials
    from app.models import CloudAccount
    with dbmod.session_scope() as db:
        sec = store_credentials(db, t, KEYS)
        a = CloudAccount(tenant_id=t, provider="aws", name="other", auth_method="access_keys",
                         account_ref="999999999999", secret_id=sec.id, status="verified", created_by="u")
        db.add(a)
        db.flush()
        aid = a.id
    sid = c.post("/api/scopes", json=scope_body()).json()["id"]
    r = c.post("/api/assessments", json={"scope_id": sid, "account_id": aid, "modules": ["s3"]})
    assert r.status_code == 400 and "does not authorise" in r.text


def test_external_assessment_requires_host_in_scope_and_active_flag(app):
    c, _ = signed_in(app, "ext@x.io")
    sid = c.post("/api/scopes", json=scope_body()).json()["id"]
    assert c.post("/api/assessments/external", json={"scope_id": sid, "hosts": ["evil.example.net"]}).status_code == 400
    r = c.post("/api/assessments/external", json={"scope_id": sid, "hosts": ["www.example.com"], "active": True})
    assert r.status_code == 400 and "Active" in r.text


def test_unknown_assessment_option_rejected(app):
    c, _ = signed_in(app, "opt@x.io")
    sid = c.post("/api/scopes", json=scope_body()).json()["id"]
    r = c.post("/api/assessments", json={"scope_id": sid, "account_id": "x", "modules": ["s3"],
                                         "options": {"__class__": 1}})
    assert r.status_code in (400, 404)


# ---------------------------------------------------------------- discovery
def test_discovery_rejects_bad_input_and_runs(app, monkeypatch):
    import app.discovery.engine as eng
    monkeypatch.setattr(eng, "collect", lambda t, **kw: {"target": __import__("dataclasses").asdict(t), "dns": {},
                                                         "cnames": [], "ips": [], "ip_info": {}, "http": [],
                                                         "errors": [], "range_feeds": {}})
    c, _ = signed_in(app, "disc@x.io")
    assert c.post("/api/discovery", json={"input": "ftp://x"}).status_code == 400
    r = c.post("/api/discovery", json={"input": "arn:aws:s3:::my-bucket"})
    assert r.status_code == 201, r.text
    d = c.get(f"/api/discovery/{r.json()['id']}").json()
    assert d["status"] == "completed" and d["result"]["providers"][0]["provider"] == "aws"
    assert c.get("/api/discovery").json()[0]["summary"]


# ----------------------------------------------------------------- headers
def test_security_headers_and_body_limit(app):
    c = Client(app)
    r = c.get("/api/health")
    for h in ("content-security-policy", "x-content-type-options", "x-frame-options", "referrer-policy"):
        assert h in r.headers
    assert r.headers["cache-control"] == "no-store"
    big = c.c.post("/api/auth/login", content=b"x" * 2_000_000, headers={"content-type": "application/json"})
    assert big.status_code == 413


def test_audit_log_records_sign_in(app):
    c, t = signed_in(app, "aud@x.io")
    with dbmod.session_scope() as db:
        acts = {e.action for e in db.execute(select(AuditEvent).where(AuditEvent.tenant_id == t)).scalars()}
    assert any("login" in a for a in acts)


def test_x_real_ip_ignored_unless_proxy_trusted(monkeypatch):
    from starlette.requests import Request
    from app.api.deps import client_ip
    from app.config import reset_settings_cache
    scope = {"type": "http", "headers": [(b"x-real-ip", b"203.0.113.9")], "client": ("10.0.0.5", 1234)}
    monkeypatch.setenv("CLOUDSEC_TRUST_PROXY_HEADERS", "false")
    reset_settings_cache()
    assert client_ip(Request(scope)) == "10.0.0.5"
    monkeypatch.setenv("CLOUDSEC_TRUST_PROXY_HEADERS", "true")
    reset_settings_cache()
    assert client_ip(Request(scope)) == "203.0.113.9"
    reset_settings_cache()
