"""External (internet-facing) assessment of in-scope hostnames.

Passive checks use one ordinary page load per scheme (https and http) and look
at what any browser would receive: TLS, redirects, security headers, cookies,
software banners and storage URLs in the page.

Active checks run only when the scope sets ``allow_active_external`` *and* the
operator asked for them. They are read-only GETs: a CORS origin-reflection
probe and a short, fixed list of well-known exposure paths. Response bodies of
exposed files are never stored; evidence records the path, status, size, a
hash and which signature matched.

Every host is re-checked against the scope at run time (the scope may have
been revoked or narrowed since the assessment was queued).
"""
from __future__ import annotations

import hashlib
import logging
import re
import ssl
import traceback
from datetime import datetime, timezone
from types import SimpleNamespace
from typing import Callable

import httpx

from ..config import get_settings
from ..core.audit import audit
from ..core.engine import _Emitter, _cancelled_fn, _persist
from ..core.findings import close_unobserved
from ..core.plugin import AssetRecord, CancelledError, FindingDraft, ScanContext, Severity as S, Validation as V
from ..core.scope import host_in_scope, is_active
from ..models import Assessment, Scope, utcnow
from ..security.netguard import BlockedDestination, safe_fetch
from ..security.redact import redact_text
from .dns import Resolver
from .engine import _cert_summary

log = logging.getLogger(__name__)
REF_HDR = "https://owasp.org/www-project-secure-headers/"
EXPOSURE_PATHS = [
    ("/.git/HEAD", re.compile(rb"^ref: refs/"), "Git repository metadata", S.HIGH, "CWE-527"),
    ("/.env", re.compile(rb"(?m)^[A-Z][A-Z0-9_]{2,}=\S"), "Environment file", S.CRITICAL, "CWE-538"),
    ("/server-status", re.compile(rb"Apache Server Status"), "Apache server-status page", S.MEDIUM, "CWE-200"),
    ("/.DS_Store", re.compile(rb"^\x00\x00\x00\x01Bud1"), "macOS .DS_Store directory index", S.LOW, "CWE-538"),
    ("/actuator/env", re.compile(rb'"propertySources"'), "Spring Boot actuator environment", S.HIGH, "CWE-215"),
    ("/phpinfo.php", re.compile(rb"<title>phpinfo\(\)</title>|PHP Version \d"), "phpinfo() page", S.MEDIUM, "CWE-200"),
]
PROBE_ORIGIN = "https://cloudsec-origin-check.invalid"


def _f(check, host, title, sev, val, *, cat, desc, tech, impact, rem, refs=(), cwe="", ev=None, repro=None,
       extra="") -> FindingDraft:
    return FindingDraft(check_id=check, title=title, severity=sev, validation=val, resource_id=f"https://{host}",
                        resource_type="external:host", category=cat, description=desc, technical_details=tech,
                        impact=impact, remediation=rem, references=list(refs), cwe=cwe, evidence=ev or {},
                        reproduction=repro or [], dedup_extra=extra)


def assess_host(host: str, fetch: Callable, ctx: ScanContext, *, active: bool) -> str:
    """Run checks for one host; returns its exposure label."""
    rid = f"https://{host}"
    rec = lambda c, o, m="": ctx.record(c, rid, o, m)  # noqa: E731
    ctx.check_cancel()
    ctx.throttle()
    https = http = None
    https_err = ""
    try:
        https = fetch(f"https://{host}/")
    except BlockedDestination as exc:
        rec("EXT-TLS-001", "error", f"blocked by SSRF guard: {exc}")
        return "unknown"
    except (httpx.ConnectError, ssl.SSLError) as exc:
        https_err = str(exc)
    except httpx.HTTPError as exc:
        https_err = f"{type(exc).__name__}: {exc}"
    ctx.throttle()
    try:
        http = fetch(f"http://{host}/")
    except Exception:  # noqa: BLE001
        http = None

    # --- TLS
    if https is None:
        verify = "CERTIFICATE_VERIFY_FAILED" in https_err or "certificate" in https_err.lower()
        if verify:
            ctx.add_finding(_f("EXT-TLS-001", host, f"TLS certificate of {host} is not trusted", S.MEDIUM, V.CONFIRMED,
                               cat="Transport security", desc="A standard TLS client refused the certificate presented "
                               "by the server (untrusted issuer, expired, or issued for a different name).",
                               tech=redact_text(https_err)[:500], impact="Visitors see certificate warnings or are "
                               "exposed to interception if they click through.",
                               rem="Install a certificate from a publicly trusted CA that covers this hostname and "
                               "renew it automatically.", refs=["https://cheatsheetseries.owasp.org/cheatsheets/Transport_Layer_Security_Cheat_Sheet.html"],
                               cwe="CWE-295", ev={"error": redact_text(https_err)[:300]},
                               repro=[f"openssl s_client -connect {host}:443 -servername {host} </dev/null"]))
            rec("EXT-TLS-001", "fail")
        else:
            rec("EXT-TLS-001", "error", f"HTTPS not reachable: {redact_text(https_err)[:200]}")
    else:
        rec("EXT-TLS-001", "pass")
        tls = https.tls or {}
        cert = _cert_summary(tls["cert_der"]) if tls.get("cert_der") else {}
        if cert and "days_left" in cert:
            if cert["days_left"] < 21:
                ctx.add_finding(_f("EXT-TLS-002", host, f"TLS certificate of {host} expires in {cert['days_left']} days",
                                   S.MEDIUM if cert["days_left"] < 7 else S.LOW, V.CONFIRMED, cat="Transport security",
                                   desc="The certificate is close to expiry.", tech=f"notAfter {cert['not_after']}",
                                   impact="When it expires browsers and API clients will refuse to connect.",
                                   rem="Renew the certificate and automate renewal (ACME or the provider's managed certificates).",
                                   cwe="CWE-298", ev={"not_after": cert["not_after"], "issuer": cert.get("issuer_cn")}))
                rec("EXT-TLS-002", "fail")
            else:
                rec("EXT-TLS-002", "pass")
        if tls.get("version") in ("TLSv1", "TLSv1.1", "SSLv3"):
            ctx.add_finding(_f("EXT-TLS-003", host, f"{host} negotiated obsolete {tls['version']}", S.MEDIUM, V.CONFIRMED,
                               cat="Transport security", desc="The server accepted an obsolete TLS version even though the "
                               "client offered TLS 1.2+.", tech=f"negotiated {tls['version']} / {tls.get('cipher')}",
                               impact="Obsolete protocol versions have known weaknesses.",
                               rem="Disable TLS 1.0/1.1; allow TLS 1.2 and 1.3 only.", cwe="CWE-327",
                               ev={"version": tls["version"], "cipher": tls.get("cipher")}))
            rec("EXT-TLS-003", "fail")
        elif tls.get("version"):
            rec("EXT-TLS-003", "pass")
        h = https.headers
        hsts = h.get("strict-transport-security", "")
        m = re.search(r"max-age=(\d+)", hsts)
        if not hsts or not m or int(m.group(1)) < 15552000:
            ctx.add_finding(_f("EXT-HDR-001", host, f"HSTS missing or short on {host}", S.LOW, V.CONFIRMED,
                               cat="Security headers", desc="Strict-Transport-Security is absent or max-age is below "
                               "180 days.", tech=f"Strict-Transport-Security: {hsts or '(absent)'}",
                               impact="A network attacker can downgrade a first visit to plain HTTP.",
                               rem="Send Strict-Transport-Security: max-age=31536000; includeSubDomains (add preload "
                               "once every subdomain serves HTTPS).", refs=[REF_HDR], cwe="CWE-319",
                               ev={"strict-transport-security": hsts}))
            rec("EXT-HDR-001", "fail")
        else:
            rec("EXT-HDR-001", "pass")
        ctype = h.get("content-type", "")
        if "html" in ctype:
            csp = h.get("content-security-policy", "")
            for cid, cond, title, hdr, rem in [
                ("EXT-HDR-002", not csp, "Content-Security-Policy missing", "content-security-policy",
                 "Define a Content-Security-Policy that restricts script sources."),
                ("EXT-HDR-003", h.get("x-content-type-options", "").lower() != "nosniff",
                 "X-Content-Type-Options: nosniff missing", "x-content-type-options", "Send X-Content-Type-Options: nosniff."),
                ("EXT-HDR-004", not h.get("x-frame-options") and "frame-ancestors" not in csp,
                 "Clickjacking protection missing", "x-frame-options",
                 "Send Content-Security-Policy: frame-ancestors 'self' (or X-Frame-Options: DENY)."),
            ]:
                if cond:
                    ctx.add_finding(_f(cid, host, f"{title} on {host}", S.LOW, V.CONFIRMED, cat="Security headers",
                                       desc=f"The HTML response does not set {hdr}.", tech=f"{hdr}: {h.get(hdr, '(absent)')}",
                                       impact="Weakens browser-side defences against XSS, MIME sniffing or clickjacking.",
                                       rem=rem, refs=[REF_HDR], cwe="CWE-693", ev={hdr: h.get(hdr, "")}))
                    rec(cid, "fail")
                else:
                    rec(cid, "pass")
        banner = " ".join(x for x in (h.get("server", ""), h.get("x-powered-by", "")) if x)
        if re.search(r"/\d+(\.\d+)+", banner):
            ctx.add_finding(_f("EXT-HDR-005", host, f"{host} discloses software versions", S.INFO, V.CONFIRMED,
                               cat="Information disclosure", desc="Response headers reveal product versions.",
                               tech=banner[:200], impact="Helps attackers match known vulnerabilities to the stack.",
                               rem="Remove version numbers from Server / X-Powered-By headers.", cwe="CWE-200",
                               ev={"server": h.get("server", ""), "x-powered-by": h.get("x-powered-by", "")}))
            rec("EXT-HDR-005", "fail")
        else:
            rec("EXT-HDR-005", "pass")
        cookies = []
        for hop in https.hops:
            raw = hop.headers.get("set-cookie", "")
            cookies += [c for c in re.split(r",(?=\s*[A-Za-z0-9_\-]+=)", raw) if c.strip()] if raw else []
        weak = []
        for c in cookies[:30]:
            name, low = c.split("=", 1)[0].strip(), c.lower()
            miss = [a for a, ok in (("Secure", "secure" in low), ("HttpOnly", "httponly" in low),
                                    ("SameSite", "samesite=" in low)) if not ok]
            if miss:
                weak.append({"cookie": name[:80], "missing": miss})
        if weak:
            ctx.add_finding(_f("EXT-COOKIE-001", host, f"Cookies on {host} lack protective attributes", S.LOW, V.CONFIRMED,
                               cat="Session management", desc="One or more cookies are set without Secure, HttpOnly or "
                               "SameSite.", tech="; ".join(f"{w['cookie']}: missing {', '.join(w['missing'])}" for w in weak),
                               impact="Session cookies without these flags are easier to steal or ride (XSS, CSRF, "
                               "plain-HTTP leakage).", rem="Set Secure; HttpOnly; SameSite=Lax or Strict on session cookies.",
                               cwe="CWE-614", ev={"cookies": weak}))
            rec("EXT-COOKIE-001", "fail")
        elif cookies:
            rec("EXT-COOKIE-001", "pass")

    # --- plain HTTP
    if http is not None:
        first = http.hops[0] if http.hops else None
        redirected = bool(first and first.status in (301, 302, 307, 308) and (first.location or "").startswith("https://"))
        if first and first.status < 400 and not redirected:
            ctx.add_finding(_f("EXT-HTTP-001", host, f"{host} serves content over plain HTTP", S.MEDIUM, V.CONFIRMED,
                               cat="Transport security", desc="Requests to http:// are answered without a redirect to HTTPS.",
                               tech=f"GET http://{host}/ -> {first.status}", impact="Traffic, including cookies and "
                               "credentials, can be read or modified in transit.",
                               rem="Redirect every http:// request to https:// with 301/308 and enable HSTS.",
                               cwe="CWE-319", ev={"status": first.status, "location": first.location},
                               repro=[f"curl -sI http://{host}/"]))
            rec("EXT-HTTP-001", "fail")
        elif first:
            rec("EXT-HTTP-001", "pass")

    # --- active, opt-in
    if active and https is not None:
        ctx.throttle()
        try:
            r = fetch(f"https://{host}/", extra_headers={"Origin": PROBE_ORIGIN})
            acao = r.headers.get("access-control-allow-origin", "")
            creds = r.headers.get("access-control-allow-credentials", "").lower() == "true"
            if acao == PROBE_ORIGIN:
                ctx.add_finding(_f("EXT-CORS-001", host, f"{host} reflects arbitrary origins in CORS"
                                   + (" with credentials" if creds else ""), S.HIGH if creds else S.LOW, V.CONFIRMED,
                                   cat="Access control", desc="The server echoed an unrelated Origin into "
                                   "Access-Control-Allow-Origin.", tech=f"Origin: {PROBE_ORIGIN} -> ACAO: {acao}; ACAC: {creds}",
                                   impact="Any website can read authenticated responses from this origin in a victim's browser."
                                   if creds else "Any website can read this origin's responses.",
                                   rem="Allow only an explicit list of trusted origins; never reflect the request Origin.",
                                   cwe="CWE-942", ev={"acao": acao, "acac": creds},
                                   repro=[f"curl -s -D- -o /dev/null -H 'Origin: {PROBE_ORIGIN}' https://{host}/"]))
                rec("EXT-CORS-001", "fail")
            else:
                rec("EXT-CORS-001", "pass")
        except Exception as exc:  # noqa: BLE001
            rec("EXT-CORS-001", "error", type(exc).__name__)
        for path, sig, label, sev, cwe in EXPOSURE_PATHS:
            ctx.check_cancel()
            ctx.throttle()
            cid = "EXT-EXP-" + hashlib.sha1(path.encode()).hexdigest()[:6].upper()
            try:
                r = fetch(f"https://{host}{path}", max_redirects=0, max_bytes=65536)
            except Exception as exc:  # noqa: BLE001
                rec(cid, "error", type(exc).__name__)
                continue
            if r.status == 200 and sig.search(r.body or b""):
                ctx.add_finding(_f(cid, host, f"{label} exposed at https://{host}{path}", sev, V.CONFIRMED,
                                   cat="Information disclosure", desc=f"{label} is publicly downloadable.",
                                   tech=f"GET {path} -> 200, {len(r.body)} bytes, content signature matched. "
                                   "The body was not stored.", impact="May reveal source code, secrets or internal "
                                   "configuration.", rem=f"Block {path} at the web server or remove the file from the "
                                   "document root; rotate any secret it contained.", cwe=cwe,
                                   ev={"path": path, "status": 200, "bytes": len(r.body),
                                       "sha256": hashlib.sha256(r.body).hexdigest()}, repro=[f"curl -sI https://{host}{path}"]))
                rec(cid, "fail")
            else:
                rec(cid, "pass", f"HTTP {r.status}")
    if https is None and http is None:
        return "unknown"
    return "public"


def run_external_assessment(assessment_id: str, *, fetch: Callable | None = None) -> str:
    from ..db import SessionLocal
    db = SessionLocal()
    emit = _Emitter(assessment_id)
    try:
        a = db.get(Assessment, assessment_id)
        if a is None or a.status != "queued":
            return a.status if a else "missing"
        a.status, a.started_at = "running", utcnow()
        db.commit()
        scope = db.get(Scope, a.scope_id)
        if scope is None or scope.tenant_id != a.tenant_id or not is_active(scope):
            a.status, a.error, a.finished_at = "failed", "Authorisation scope is missing, revoked or expired.", utcnow()
            db.commit()
            emit("error", a.error)
            return a.status
        active = "external_active" in a.modules and scope.allow_active_external
        if "external_active" in a.modules and not active:
            emit("warning", "Active checks are no longer allowed by the scope; running passive checks only")
        resolver = Resolver()
        fetch = fetch or (lambda url, **kw: safe_fetch(url, resolver=resolver.addresses, **kw))
        s = get_settings()
        stats = {"modules_ok": 0, "modules_failed": 0, "resources": 0, "findings": 0, "new_findings": 0,
                 "checks_passed": 0, "checks_errored": 0, "closed": 0}
        status = "completed"
        hosts = list((a.options or {}).get("hosts", []))
        for i, host in enumerate(hosts):
            if not host_in_scope(scope, host):
                emit("warning", f"{host} is no longer in the authorisation scope; skipped")
                continue
            a.progress = {"module": host, "done": i, "total": len(hosts)}
            db.commit()
            ctx = ScanContext(assessment_id=a.id, account_ref=host, options={}, scope_flags={},
                              resource_filter=lambda t, n: True, rate=min(s.scan_api_rate_per_sec, 2.0),
                              max_concurrency=1, emit=emit, is_cancelled=_cancelled_fn(a.id))
            acct = SimpleNamespace(provider="external", id=None, account_ref=host)
            observed, evaluated, errored = set(), set(), set()
            try:
                emit("info", f"Checking {host} ({'passive + active' if active else 'passive'})")
                exposure = assess_host(host, fetch, ctx, active=active)
                ctx.add_asset(AssetRecord("external:host", f"https://{host}", host, "", exposure, {}))
                _persist(db, a, acct, ctx, observed, evaluated, errored, stats)
                stats["closed"] += close_unobserved(db, a.tenant_id, "external", host, a.id, observed, evaluated - errored)
                stats["modules_ok"] += 1
            except CancelledError:
                _persist(db, a, acct, ctx, observed, evaluated, errored, stats)
                status = "cancelled"
                emit("warning", "Assessment cancelled; partial results kept, nothing auto-closed")
                break
            except Exception as exc:  # noqa: BLE001
                stats["modules_failed"] += 1
                log.warning("external check %s failed: %s", host, redact_text(traceback.format_exc()))
                emit("error", f"{host}: {type(exc).__name__}")
        if status != "cancelled":
            if stats["modules_ok"] == 0:
                status, a.error = "failed", "No host could be assessed; see the event log."
            elif stats["modules_failed"] or stats["checks_errored"]:
                status = "completed_with_errors"
        a.stats, a.status, a.finished_at = stats, status, utcnow()
        a.progress = {"module": "", "done": len(hosts), "total": len(hosts)}
        audit(db, a.tenant_id, "assessment.finished", target_type="assessment", target_id=a.id,
              detail={"status": status, **stats})
        db.commit()
        emit("info", f"External assessment {status}: {stats['findings']} finding(s), {stats['closed']} closed as fixed")
        return status
    finally:
        db.close()
