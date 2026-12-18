"""End-to-end smoke test of a FRESH, THROWAWAY Docker stack.

Runs through the nginx TLS proxy: HTTPS redirect, security headers, login,
MFA enrolment (it enrols MFA on the admin, so never point it at a real
deployment), CSRF, a discovery job finished by the Celery worker, and logout.
The discovery target is a reserved .test name, so no third-party site is
contacted.

    printf '%s' 'the-admin-password' > /tmp/admin_pw && chmod 600 /tmp/admin_pw
    CLOUDSEC_SMOKE_EMAIL=admin@example.test CLOUDSEC_SMOKE_PASSWORD_FILE=/tmp/admin_pw \
        python scripts/stack-smoke-test.py

Prints only statuses, never passwords, cookies or the MFA seed.
"""
import base64
import hashlib
import hmac
import struct
import sys
import os
import time
from pathlib import Path

import httpx

PORT = os.environ.get("CLOUDSEC_HTTPS_PORT", "8443")
BASE = f"https://127.0.0.1:{PORT}"
HTTP_PORT = os.environ.get("CLOUDSEC_HTTP_PORT", "8080")
CA = os.environ.get("CLOUDSEC_SMOKE_CA", str(Path(__file__).resolve().parent.parent / "secrets" / "tls.crt"))
EMAIL = os.environ["CLOUDSEC_SMOKE_EMAIL"]
PW = Path(os.environ["CLOUDSEC_SMOKE_PASSWORD_FILE"]).read_text().strip()


def totp(seed: str, t: float | None = None) -> str:
    key = base64.b32decode(seed + "=" * (-len(seed) % 8), casefold=True)
    counter = int((t or time.time()) // 30)
    mac = hmac.new(key, struct.pack(">Q", counter), hashlib.sha1).digest()
    off = mac[-1] & 0x0F
    code = (struct.unpack(">I", mac[off:off + 4])[0] & 0x7FFFFFFF) % 1_000_000
    return f"{code:06d}"


def check(label, ok, extra=""):
    print(f"{'PASS' if ok else 'FAIL'}  {label} {extra}")
    if not ok:
        check.failed = True


check.failed = False

r = httpx.get(f"http://127.0.0.1:{HTTP_PORT}/login", trust_env=False, follow_redirects=False)
check("HTTP 8080 redirects to HTTPS", r.status_code == 301 and r.headers.get("location", "").startswith("https://"),
      f"{r.status_code} -> {r.headers.get('location')}")

c = httpx.Client(base_url=BASE, verify=CA, trust_env=False, timeout=20)
r = c.get("/login")
check("console login page over TLS", r.status_code == 200, str(r.status_code))
check("HSTS header from proxy", "max-age" in r.headers.get("strict-transport-security", ""))
check("nonce CSP on console", "nonce-" in r.headers.get("content-security-policy", ""))

r = c.get("/api/health")
check("API health through proxy", r.status_code == 200, str(r.status_code))
check("no server version header", "uvicorn" not in r.headers.get("server", "").lower(), r.headers.get("server", ""))

r = c.post("/api/auth/login", json={"email": EMAIL, "password": "wrong-password-123"})
check("wrong password refused with generic error", r.status_code == 401, str(r.status_code))

r = c.post("/api/auth/login", json={"email": EMAIL, "password": PW})
body = r.json()
check("login", r.status_code == 200, str(r.status_code))
check("production asks for MFA set-up", body.get("mfa_setup_required") is True)
cookies = r.headers.get_list("set-cookie")
check("session cookie is Secure and HttpOnly",
      any(x.startswith("cloudsec_session=") and "secure" in x.lower() and "httponly" in x.lower() for x in cookies))
csrf = c.cookies.get("cloudsec_csrf")
H = {"X-CSRF-Token": csrf}

r = c.get("/api/findings")
check("API refuses work before MFA", r.status_code == 403, str(r.status_code))

r = c.post("/api/auth/mfa/setup", headers={})
check("state-changing call without CSRF token refused", r.status_code == 403, str(r.status_code))
r = c.post("/api/auth/mfa/setup", headers=H)
check("MFA setup", r.status_code == 200, str(r.status_code))
seed = r.json()["secret"]
r = c.post("/api/auth/mfa/enable", headers=H, json={"code": totp(seed)})
check("MFA enable with TOTP", r.status_code == 200, str(r.status_code))

r = c.get("/api/findings")
check("API usable after MFA", r.status_code == 200, str(r.status_code))

r = c.post("/api/discovery", headers=H, json={"input": "stack-check.example.test"})
check("discovery queued", r.status_code == 201, str(r.status_code))
did = r.json().get("id")
status = None
for _ in range(60):
    status = c.get(f"/api/discovery/{did}").json().get("status")
    if status not in ("queued", "running", "pending"):
        break
    time.sleep(2)
check("Celery worker finished the discovery job", status not in ("queued", "running", "pending", None), str(status))

r = c.post("/api/auth/logout", headers=H)
check("logout", r.status_code in (200, 204), str(r.status_code))
r = c.get("/api/auth/me")
check("session revoked after logout", r.status_code == 401, str(r.status_code))

sys.exit(1 if check.failed else 0)
