"""External host checks with a fake HTTP layer (no traffic leaves the test)."""
from __future__ import annotations

import pytest
from sqlalchemy import select

from app import db as dbmod
from app.discovery.external import PROBE_ORIGIN, run_external_assessment
from app.models import Assessment, CheckRun, Finding, Scope, Tenant
from app.security.netguard import BlockedDestination, FetchResult, Hop


@pytest.fixture()
def world():
    dbmod.init_engine()
    dbmod.create_all()
    with dbmod.session_scope() as db:
        t = Tenant(name="Acme")
        db.add(t)
        db.flush()
        s = Scope(tenant_id=t.id, name="web", providers=["external"], attestation="Owner approved in writing",
                  authorized_by="u1", targets=[{"type": "domain", "value": "example.com"}])
        db.add(s)
        db.flush()
        return {"tenant": t.id, "scope": s.id}


def new(w, hosts, active=False):
    with dbmod.session_scope() as db:
        a = Assessment(tenant_id=w["tenant"], scope_id=w["scope"], kind="external", provider="external",
                       modules=["external_passive"] + (["external_active"] if active else []),
                       options={"hosts": hosts}, created_by="u1")
        db.add(a)
        db.flush()
        return a.id


def site(pages):
    calls = []

    def f(url, extra_headers=None, **kw):
        calls.append((url, extra_headers or {}))
        if url not in pages:
            raise BlockedDestination("not served") if "internal" in url else __import__("httpx").ConnectError("x")
        st, hd = pages[url][:2]
        body = pages[url][2] if len(pages[url]) > 2 else b""
        hd = {k.lower(): v for k, v in hd.items()}
        if extra_headers and "Origin" in extra_headers and hd.get("_reflect"):
            hd = {**hd, "access-control-allow-origin": extra_headers["Origin"], "access-control-allow-credentials": "true"}
        return FetchResult(url, st, hd, body, False, [Hop(url, "203.0.113.5", st, hd, hd.get("location"))])
    f.calls = calls
    return f


def findings(w):
    with dbmod.session_scope() as db:
        return {f.check_id: f for f in db.execute(select(Finding).where(Finding.tenant_id == w["tenant"])).scalars()}


WEAK = {
    "https://www.example.com/": (200, {"content-type": "text/html", "server": "nginx/1.18.0",
                                       "set-cookie": "sid=abc; Path=/"}),
    "http://www.example.com/": (200, {"content-type": "text/html"}),
}


def test_passive_checks_find_header_cookie_and_http_issues(world):
    f = site(WEAK)
    aid = new(world, ["www.example.com"])
    assert run_external_assessment(aid, fetch=f) in ("completed", "completed_with_errors")
    got = findings(world)
    for cid in ("EXT-HDR-001", "EXT-HDR-002", "EXT-HDR-003", "EXT-HDR-004", "EXT-HDR-005", "EXT-COOKIE-001",
                "EXT-HTTP-001"):
        assert cid in got, cid
    assert all(u.split("/")[3] == "" for u, _ in f.calls)          # passive: only "/" was requested
    assert not any(h for _, h in f.calls)                           # and no probe headers


def test_hardened_site_has_no_findings(world):
    good = {"https://www.example.com/": (200, {"content-type": "text/html",
                                               "strict-transport-security": "max-age=63072000; includeSubDomains",
                                               "content-security-policy": "default-src 'self'; frame-ancestors 'none'",
                                               "x-content-type-options": "nosniff",
                                               "set-cookie": "sid=a; Secure; HttpOnly; SameSite=Lax"}),
            "http://www.example.com/": (301, {"location": "https://www.example.com/"})}
    run_external_assessment(new(world, ["www.example.com"]), fetch=site(good))
    assert findings(world) == {}


def test_fixed_issue_is_closed_on_rerun(world):
    run_external_assessment(new(world, ["www.example.com"]), fetch=site(WEAK))
    fixed = dict(WEAK)
    fixed["http://www.example.com/"] = (308, {"location": "https://www.example.com/"})
    run_external_assessment(new(world, ["www.example.com"]), fetch=site(fixed))
    got = findings(world)
    assert got["EXT-HTTP-001"].status == "fixed"
    assert got["EXT-HDR-001"].status != "fixed"


def test_active_checks_need_scope_flag(world):
    pages = dict(WEAK)
    pages["https://www.example.com/.git/HEAD"] = (200, {}, b"ref: refs/heads/main\n")
    f = site(pages)
    run_external_assessment(new(world, ["www.example.com"], active=True), fetch=f)
    assert not any("/.git/" in u for u, _ in f.calls)                # scope does not allow active checks
    with dbmod.session_scope() as db:
        db.get(Scope, world["scope"]).allow_active_external = True
    f2 = site(pages)
    run_external_assessment(new(world, ["www.example.com"], active=True), fetch=f2)
    got = findings(world)
    exp = [x for x in got.values() if x.check_id.startswith("EXT-EXP-")]
    assert len(exp) == 1 and ".git/HEAD" in exp[0].title
    assert "ref: refs" not in str(exp[0].evidence)                    # body never stored, only a hash
    assert any(h.get("Origin") == PROBE_ORIGIN for _, h in f2.calls)


def test_cors_reflection_with_credentials_is_high(world):
    with dbmod.session_scope() as db:
        db.get(Scope, world["scope"]).allow_active_external = True
    pages = dict(WEAK)
    pages["https://www.example.com/"] = (200, {**WEAK["https://www.example.com/"][1], "_reflect": "1"})
    run_external_assessment(new(world, ["www.example.com"], active=True), fetch=site(pages))
    f = findings(world)["EXT-CORS-001"]
    assert f.severity == "high"


def test_host_removed_from_scope_is_skipped(world):
    f = site(WEAK)
    aid = new(world, ["other.example.org"])
    assert run_external_assessment(aid, fetch=f) == "failed"
    assert f.calls == []


def test_revoked_scope_stops_the_run(world):
    aid = new(world, ["www.example.com"])
    with dbmod.session_scope() as db:
        db.get(Scope, world["scope"]).status = "revoked"
    f = site(WEAK)
    assert run_external_assessment(aid, fetch=f) == "failed" and f.calls == []


def test_ssrf_block_is_recorded_as_error_not_finding(world):
    with dbmod.session_scope() as db:
        db.get(Scope, world["scope"]).targets = [{"type": "domain", "value": "internal.example.com"}]
    aid = new(world, ["internal.example.com"])
    run_external_assessment(aid, fetch=site({}))
    assert findings(world) == {}
    with dbmod.session_scope() as db:
        runs = db.execute(select(CheckRun).where(CheckRun.assessment_id == aid)).scalars().all()
        assert any(r.outcome == "error" and "SSRF" in r.message for r in runs)
