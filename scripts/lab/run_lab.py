"""Drive a running CloudSec API through a full AWS assessment of the lab.

Start a moto server, seed it with aws_lab.py, start the API with
CLOUDSEC_LAB_AWS_ENDPOINT pointing at the moto server (development or test
mode only), then:

    CLOUDSEC_LAB_URL=http://127.0.0.1:8000 CLOUDSEC_LAB_EMAIL=admin@lab.test \
    CLOUDSEC_LAB_PASSWORD_FILE=/tmp/lab/pw python scripts/lab/run_lab.py

It checks every planted mistake is found on the right resource, that the
hardened ``clean-`` resources raise nothing unexpected, that a second run
does not duplicate findings, that no planted secret value reaches findings,
coverage, reports or attack paths, and that the SSRF guard blocks discovery
of the lab's own loopback address. Prints PASS/FAIL lines; exits 1 on any FAIL.
"""
from __future__ import annotations

import os
import sys
import time
from collections import Counter, defaultdict
from datetime import datetime, timedelta, timezone
from pathlib import Path

import httpx

sys.path.insert(0, str(Path(__file__).resolve().parent))
from aws_lab import ACCOUNT, CLEAN_ALLOWED, EXPECTED, fix  # noqa: E402

BASE = os.environ.get("CLOUDSEC_LAB_URL", "http://127.0.0.1:8000")
EMAIL = os.environ["CLOUDSEC_LAB_EMAIL"]
PW = Path(os.environ["CLOUDSEC_LAB_PASSWORD_FILE"]).read_text().strip()
VERIFY = os.environ.get("CLOUDSEC_LAB_CA") or False
PLANTED_SECRETS = ("not-a-real-secret", "lab-secret", "Lab-Passw0rd-not-real!", "lab-pass-not-real")

failed = False


def check(label: str, ok: bool, extra: str = "") -> None:
    global failed
    print(f"{'PASS' if ok else 'FAIL'}  {label} {extra}".rstrip())
    failed |= not ok


c = httpx.Client(base_url=BASE, verify=VERIFY, trust_env=False, timeout=120)
r = c.post("/api/auth/login", json={"email": EMAIL, "password": PW})
check("login", r.status_code == 200, str(r.status_code))
if r.json().get("mfa_setup_required"):
    sys.exit("this lab account needs MFA set-up; use a development or test deployment")
H = {"X-CSRF-Token": c.cookies.get("cloudsec_csrf")}

prov = c.get("/api/providers/aws").json()
# The moto server answers unsigned requests as if they were signed, so the
# anonymous verification module would report every bucket as open. It is left
# out here and covered by unit tests with a stubbed unsigned client instead.
EMULATOR_UNSUITABLE = {"s3_anonymous_verification"}
modules = [m["id"] for m in prov["modules"]
           if m.get("status") == "implemented" and m["id"] not in EMULATOR_UNSUITABLE]
print(f"INFO  {len(modules)} implemented AWS modules: {', '.join(modules)}")

r = c.post("/api/accounts", headers=H, json={
    "provider": "aws", "name": "lab", "auth_method": "access_keys", "modules": modules,
    "values": {"access_key_id": "AKIALABLAB0000000001", "secret_access_key": "lab-secret", "region": "us-east-1"}})
check("connect lab account", r.status_code == 201, r.text[:200] if r.status_code != 201 else "")
acct = r.json()
check("secret not echoed on connect", "lab-secret" not in r.text)
check("account verified as the lab account", acct.get("account_ref") == ACCOUNT, str(acct.get("account_ref")))

r = c.post("/api/scopes", headers=H, json={
    "name": "Lab AWS account", "providers": ["aws"],
    "targets": [{"type": "cloud_account", "provider": "aws", "value": ACCOUNT}],
    "attestation": "Local emulator lab started by the tester; no real account is involved.",
    "confirm_authorized": True, "allow_anonymous_verification": True, "allow_data_inspection": True,
    "expires_at": (datetime.now(timezone.utc) + timedelta(days=1)).isoformat()})
check("create scope", r.status_code == 201, r.text[:200] if r.status_code != 201 else "")
sid = r.json()["id"]

opt_in = [m["id"] for m in prov["modules"] if m.get("status") == "implemented" and m.get("opt_in")]


def run_assessment(mods: list[str] | None = None) -> tuple[str, float]:
    t0 = time.time()
    r = c.post("/api/assessments", headers=H, json={"scope_id": sid, "account_id": acct["id"],
                                                    "modules": mods or modules})
    check("start assessment", r.status_code == 201, r.text[:300] if r.status_code != 201 else "")
    aid = r.json()["id"]
    status = r.json().get("status")
    for _ in range(600):
        status = c.get(f"/api/assessments/{aid}").json()["status"]
        if status not in ("queued", "running"):
            break
        time.sleep(1)
    check("assessment finished", status in ("completed", "completed_with_errors"), status)
    return aid, time.time() - t0


def findings_for(aid: str) -> list[dict]:
    out, off = [], 0
    while True:
        page = c.get("/api/findings", params={"assessment_id": aid, "offset": off, "limit": 500}).json()
        out += page["items"]
        off += 500
        if off >= page["total"]:
            return out


aid, secs = run_assessment()
print(f"INFO  first run took {secs:.1f}s")
fs = findings_for(aid)
print(f"INFO  {len(fs)} findings: " + ", ".join(f"{k} {v}" for k, v in Counter(f['severity'] for f in fs).most_common()))

# A finding names its resource by ID (a key ID, sg-..., i-...), so match the
# planted name against the resource ID, the description and the evidence.
detail = {f["id"]: c.get(f"/api/findings/{f['id']}").json() for f in fs}


def text_of(f: dict) -> str:
    d = detail[f["id"]]
    return " ".join(str(d.get(k, "")) for k in ("resource_id", "description", "technical_details", "evidence",
                                                "affected_config"))


by_check: dict[str, list[str]] = defaultdict(list)
for f in fs:
    by_check[f["check_id"]].append(text_of(f))

missed = []
for cid, frags in EXPECTED.items():
    for frag in frags:
        if not any(frag in t for t in by_check.get(cid, [])):
            missed.append(f"{cid} on {frag or '(account)'}")
check("every planted mistake found on the right resource", not missed, "; missed: " + ", ".join(missed) if missed else "")

clean_hits = sorted({f"{f['check_id']} on {f['resource_id']}" for f in fs
                     if "clean-" in text_of(f) and "lab-" not in text_of(f) and f["check_id"] not in CLEAN_ALLOWED})
check("no unexpected findings on clean resources", not clean_hits, "; " + "; ".join(clean_hits) if clean_hits else "")

cov = c.get(f"/api/assessments/{aid}/coverage").json()
outcomes = Counter(x["outcome"] for x in cov)
print("INFO  coverage outcomes: " + ", ".join(f"{k} {v}" for k, v in outcomes.most_common()))
errs = [x for x in cov if x["outcome"] == "error"]
for e in errs[:40]:
    print(f"INFO    error  {e['check_id']}  {e.get('resource_id', '')}  {str(e.get('message', ''))[:140]}")

blob = c.get(f"/api/assessments/{aid}/coverage").text
details = "".join(str(d) for d in detail.values())
leaks = [s for s in PLANTED_SECRETS if s in details or s in blob]
check("no planted secret value in findings or coverage", not leaks, ", ".join(leaks))

aid2, secs2 = run_assessment()
fs2 = findings_for(aid2)
print(f"INFO  second run took {secs2:.1f}s")
dupes = [k for k, v in Counter((f["check_id"], f["resource_id"]) for f in fs2).items() if v > 1]
check("second run creates no duplicate findings", not dupes, str(dupes[:5]) if dupes else "")
allf = c.get("/api/findings", params={"account_id": acct["id"], "limit": 1}).json()["total"]
check("re-run reuses findings instead of adding new ones", allf == len(fs2), f"{allf} total vs {len(fs2)} in run 2")

ap = c.get("/api/analysis/attack-paths").text
check("attack paths returned", c.get("/api/analysis/attack-paths").status_code == 200)
check("no planted secret in attack paths", not any(s in ap for s in PLANTED_SECRETS))
print("INFO  attack paths: " + ap[:600])

r = c.post("/api/reports", headers=H, json={"title": "Lab AWS assessment", "assessment_ids": [aid2], "pdf": True})
check("report created", r.status_code == 201, r.text[:200] if r.status_code != 201 else "")
rid = r.json()["id"]
html = c.get(f"/api/reports/{rid}/html").text
check("report HTML has findings", "lab-public-bucket" in html and "AWS-S3-004" in html)
check("no planted secret in report", not any(s in html for s in PLANTED_SECRETS))
check("no access key in report", "AKIALABLAB0000000001" not in html)
pdf = c.get(f"/api/reports/{rid}/pdf")
check("report PDF", pdf.status_code == 200 and pdf.content[:4] == b"%PDF", str(pdf.status_code))

r = c.post("/api/discovery", headers=H, json={"input": "http://127.0.0.1:5055/"})
did = r.json().get("id") if r.status_code == 201 else None
if did:
    for _ in range(60):
        d = c.get(f"/api/discovery/{did}").json()
        if d.get("status") not in ("queued", "running", "pending"):
            break
        time.sleep(1)
    txt = str(d)
    check("discovery of a loopback address is blocked by the SSRF guard",
          "blocked" in txt.lower() or "private" in txt.lower() or "not allowed" in txt.lower(), txt[:300])
else:
    check("discovery of a loopback address is refused", r.status_code in (400, 422), str(r.status_code))

for path in ("/api/dashboard", "/api/assets", "/api/analysis/priorities", "/api/audit"):
    check(f"GET {path}", c.get(path).status_code == 200)

# Fix two planted flaws in the emulator, re-scan only the affected modules, and
# confirm the scanner closes exactly those findings as fixed and nothing else.
detail2 = {f["id"]: c.get(f"/api/findings/{f['id']}").json() for f in fs2}


def pick(cid: str, frag: str) -> dict | None:
    for f in fs2:
        d = detail2[f["id"]]
        if f["check_id"] == cid and frag in " ".join(str(d.get(k, "")) for k in ("resource_id", "description")):
            return f
    return None


targets = {"fixed": [pick("AWS-KMS-001", "lab-norotate-key"), pick("AWS-EC2-010", "lab-imdsv1")],
           "still open": [pick("AWS-KMS-002", "lab-open-key"), pick("AWS-EC2-001", "")]}
check("findings to retest are present", all(targets["fixed"]) and all(targets["still open"]))
fix(os.environ.get("CLOUDSEC_LAB_AWS_ENDPOINT", "http://127.0.0.1:5055"))
aid3, secs3 = run_assessment(["kms", "ec2_network"])
print(f"INFO  retest run (kms, ec2_network) took {secs3:.1f}s")
for want, fl in targets.items():
    for f in (x for x in fl if x):
        st = c.get(f"/api/findings/{f['id']}").json()["status"]
        ok = (st == "fixed") if want == "fixed" else (st not in ("fixed",))
        check(f"retest: {f['check_id']} on {f['resource_id'].rsplit('/', 1)[-1]} is {want}", ok, st)
others = [f for f in fs2 if f not in targets["fixed"] and f["check_id"].split("-")[1] not in ("KMS", "EC2", "VPC")]
reopened = [f["check_id"] for f in others[:60] if c.get(f"/api/findings/{f['id']}").json()["status"] == "fixed"]
check("retest of two modules leaves other modules' findings untouched", not reopened, ", ".join(reopened[:5]))

r = c.post(f"/api/accounts/{acct['id']}/revoke", headers=H)
check("revoke credential", r.status_code == 200, str(r.status_code))
r = c.post("/api/assessments", headers=H, json={"scope_id": sid, "account_id": acct["id"], "modules": ["s3"]})
check("revoked credential cannot start a run", r.status_code == 400, str(r.status_code))

sys.exit(1 if failed else 0)
