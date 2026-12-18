# Testing

## How to run

Backend (from `backend/`, with `pip install -r requirements-dev.txt`):

```sh
pytest -q                                   # SQLite
CLOUDSEC_TEST_DATABASE_URL='postgresql+psycopg2://USER@/DB?host=/path/to/socket' pytest -q
```

The tests remove any `AWS_*` credentials from the environment, so they can
never reach a real account. No test makes a network call: AWS goes to
`moto`, every other SDK to a fake transport, and DNS and HTTP in discovery
are faked.

Console (from `frontend/`):

```sh
npm ci
npm run typecheck && npm test && npm run build
```

Local AWS emulator lab (planted flaws, clean resources, retest), see
"Emulator lab" below:

```sh
MOTO_EC2_LOAD_DEFAULT_AMIS=false moto_server -H 127.0.0.1 -p 5055 &
python scripts/lab/aws_lab.py http://127.0.0.1:5055          # seed; refuses any non-local endpoint
# start the API with CLOUDSEC_ENV=development CLOUDSEC_LAB_AWS_ENDPOINT=http://127.0.0.1:5055
CLOUDSEC_LAB_EMAIL=admin@lab.test CLOUDSEC_LAB_PASSWORD_FILE=/path/to/pw python scripts/lab/run_lab.py
```

Docker stack, on a fresh throwaway install (it enrols MFA on the admin):

```sh
CLOUDSEC_SMOKE_EMAIL=you@example.com CLOUDSEC_SMOKE_PASSWORD_FILE=/tmp/admin_pw \
  python3 scripts/stack-smoke-test.py
```

## Results on 18 December 2026

| Suite | Result |
|---|---|
| Backend on SQLite | 282 passed |
| Backend on PostgreSQL 16 | 282 passed |
| AWS emulator lab, end to end through the API | 36 of 36 checks passed (see below) |
| Console type check | passed |
| Console unit tests | 5 passed |
| Console production build | passed (also inside its Docker build) |
| Docker stack end to end | 19 of 19 checks passed (see below) |

### What the backend tests cover

| File | Tests | Covers |
|---|---|---|
| `test_security_core.py` | 53 | Vault (local and AWS KMS backends, tenant binding), log redaction, SSRF guard (private, loopback, link-local, metadata, IPv6, redirects, DNS rebinding), passwords, TOTP, CVSS |
| `test_providers.py` | 52 | Azure Blob, GCS, OCI Object Storage, S3-compatible and DigitalOcean checks; permission template export |
| `test_discovery.py` | 31 | Input parsing, provider attribution and confidence, no ownership claims from CDNs or shared hosting, DoH, IP range feeds, RDAP |
| `test_api.py` | 26 | Login, lockout, hashed sessions, CSRF, MFA, RBAC, tenant isolation (404 across tenants), scopes, secrets never returned, bad credentials not stored, security headers, audit log, proxy header trust |
| `test_aws.py` | 21 | Policy analysis, S3 checks on a public and a hardened bucket, missing permissions recorded as errors, anonymous verification and inspection need scope flags, IAM (credential report, key age, admin and escalation policies, open role trust), EC2 security groups, RDS, CloudTrail, root key refusal |
| `test_aws_services.py` | 12 | AWS KMS, Lambda (public policy, function URL, env secrets names only), Secrets Manager and SSM, EKS/ECS/ECR, detection services, wider IAM and EC2 checks, against moto |
| `test_azure_posture.py` | 12 | Azure RBAC, Entra ID, NSGs (priority order, all-ports detection), Key Vault, VMs, SQL, App Service, Defender against a fake ARM/Graph layer; denied calls recorded as errors |
| `test_gcp_posture.py` | 5 | GCP project IAM, SA keys and impersonation, firewalls and Compute Engine, Cloud SQL, KMS, GKE against a fake REST layer |
| `test_oci_posture.py` | 5 | OCI policy statements, users and MFA, keys, password policy, security lists and NSGs, legacy IMDS with real SDK model classes |
| `test_engine.py` | 12 | Full runs through the engine and database: audit, deduplication, fix and reopen, suppression, scope and identity checks, revoked credentials, opt-in flags, cancel, tenant-bound credentials |
| `test_analysis.py` | 8 | Attack paths and the optional narrative: traceable to findings, minimised input, no invented evidence |
| `test_external.py` | 8 | External host checks with a fake HTTP layer; active checks only when allowed |
| `test_provider_runners.py` | 7 | Azure, GCP and OCI runners with the real SDK model classes |
| `test_reports.py` | 7 | 16 sections, escaping, no credentials, no network fetches, logo checks |
| `test_config.py` | 2 | URLs from password files; production refuses SQLite |
| `test_retest_and_coverage.py` | 21 | Found in the emulator lab: fixed issues close on re-scan (KMS rotation, IMDSv1, inline admin policy) while others stay open; clean-result recording and its error handling; every enabled region scanned and the regions option; public snapshot confirmation; principal forms; lab endpoint refused in production; private and loopback discovery inputs make no request at all |

### Emulator lab (18 December 2026)

Unit tests check one module at a time. To test the product the way it is
used, the full API (PostgreSQL, inline task runner) was pointed at a local
AWS emulator (moto server) through `CLOUDSEC_LAB_AWS_ENDPOINT`, which the app
refuses in production. `scripts/lab/aws_lab.py` plants 49 known flaws across
48 checks (public buckets and snapshots, open security groups, admin and
escalation policies, open role trusts, KMS, Lambda, Secrets Manager, ECR,
EKS, RDS, CloudTrail and more) next to hardened `clean-` resources.
`scripts/lab/run_lab.py` then drives the API only: connect, verify, scope,
scan all 12 AWS modules, and check the results.

| Check | Result |
|---|---|
| Every planted flaw reported on the right resource | 49 of 49 |
| Clean resources raise nothing unexpected | none |
| Second run creates no duplicates and reuses the same findings | 370 of 370 reused |
| Fix two planted flaws, re-scan two modules: those close as fixed, others stay open, other modules untouched | passed |
| No planted secret value in findings, coverage, attack paths or report | none found |
| Report HTML and PDF | passed |
| Discovery of the lab's own loopback address | blocked, no request made |
| Revoke credential, then try to scan | refused |

The lab found these faults, all fixed, with a regression test for each:

1. **Only one region was scanned.** Regional checks ran in the account's
   default region alone. The scanner now lists the account's enabled regions
   and scans them in parallel; a `regions` option (console and API) limits it.
2. **Fixed issues never closed.** A finding is closed on a re-scan only when
   its check records that it looked at the resource and found it clean. About
   90 checks across AWS, Azure, Google Cloud and OCI never recorded that, so
   their findings stayed open after a fix: a problem for retesting. They now
   do, and a read error inside a check stops it from claiming clean.
3. **40,478 false public-snapshot findings.** The snapshot check trusted the
   API's filter. It now confirms each candidate's share setting (up to 50 per
   region, newest first) before reporting, and records any it could not
   confirm as skipped.
4. **CloudTrail and GuardDuty reported "off" when their status was
   unreadable.** They now record an error instead.
5. **Policies with a bare string principal** (some services store
   `"Principal": "123456789012"`) were ignored. They are now read.
6. **Four planted flaws looked missed** because findings named resources only
   by ID. Descriptions now add the resource's name, and EBS volumes are
   inventoried.
7. **The report did not show which check raised a finding.** Each finding now
   shows its check ID and category.
8. **Discovery of a private or loopback IP** made no request to it, but still
   downloaded provider range feeds and did not say it was blocked. It now
   stops at once and says why.

The emulator does not implement every API. In the lab run, SSM service
settings (AWS-SSM-003) returned errors in every region, and the scanner
recorded each as an error rather than a pass, as it should. The anonymous S3
verification module was left out of the lab because the emulator answers
unsigned requests as if they were signed; it is covered by unit tests with a
stubbed unsigned client. One full scan of the emulator took about
200 seconds, most of it retries on those unimplemented APIs in every region.

### Docker stack run

All six containers started and passed their health checks. Through the
nginx TLS proxy: HTTP to HTTPS redirect, HSTS, nonce CSP, API health, generic
login error, login, MFA set-up required, Secure and HttpOnly session cookie,
API refused before MFA, CSRF refusal, MFA set-up and enable, API allowed
after MFA, discovery queued and finished by the Celery worker, logout,
session revoked. Also checked: Redis refuses a client without its password,
PostgreSQL and Redis publish no ports, and no secret appears in any
container log, environment variable or `docker inspect` output.

Running the stack found four faults that no unit test could see (listed in
[SECURITY.md](SECURITY.md)); all are fixed and the stack was re-run.

## Not tested

Be clear about these before relying on the platform:

- **No real cloud account.** Every provider engine is tested against an
  emulator or fakes built from the vendor SDKs' own models. Only AWS was run
  end to end in the emulator lab; Azure, Google Cloud and OCI have no
  equivalent full emulator, so their checks are tested with fakes only. Real APIs can
  differ in pagination, error codes, regional behaviour and permissions. See
  "What to validate first" in [STATUS.md](STATUS.md).
- **Backend Docker image's `apt-get` step**: Debian's mirror was not
  reachable here. The stack ran on the same image without that step, so PDF
  rendering inside the container and `tini` were not exercised. PDF
  rendering is tested outside Docker.
- **AWS KMS vault backend** against a real KMS key (only `moto`).
- **Optional LLM narrative** against a real model (only a fake endpoint).
- **Browser-driven UI tests**: no browser was available. Every console page
  was smoke-tested over HTTP against the live API, and the console type
  checks and builds.
- **Live discovery against real sites**: discovery logic is tested with
  faked DNS and HTTP; the Docker run used a reserved `.test` name. No active
  scan of any third-party target was made.
- **Load and long-running behaviour**: no performance or soak testing. Scan
  time on a large real account is unknown.
- **Docker stack after round 3**: the stack was run on 17 December. Round 3
  changed only Python and console code, which was tested outside Docker.
- **Independent penetration test** of the platform itself.
