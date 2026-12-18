# Security of the platform

CloudSec holds read access to other people's clouds, so it is itself a
high-value target. This document lists the controls, where they live in the
code, and what is still up to the operator. The threats they answer are in
[THREAT_MODEL.md](THREAT_MODEL.md).

## Cloud credentials

| Requirement | How it is met |
|---|---|
| Never store plaintext | `app/security/vault.py`: envelope encryption. Each secret gets its own 256-bit data key; the secret is sealed with AES-256-GCM, with the tenant ID and secret ID bound in as associated data, so a row copied elsewhere will not decrypt. The data key is wrapped by a key-encryption key from `CLOUDSEC_MASTER_KEY_FILE` (Docker secret) or by AWS KMS (`CLOUDSEC_VAULT_BACKEND=aws-kms`). The database has no plaintext column. |
| Secrets cannot be read back through the API | There is no route that returns a secret. Account responses carry non-secret fields (such as the key ID or role ARN) and masked secrets that show the last four characters at most. Tests post a known secret and check it appears in no response. |
| Mask in the interface | Secret fields are password inputs. After connecting, the console clears the values from memory and shows only the masked hints. |
| Never in logs | `app/security/redact.py` installs a logging filter that removes access keys, secret keys, session tokens, bearer tokens, PEM blocks, SAS signatures and passwords in URLs from every log record, and the scan engine records provider errors as their type or redacted text. |
| Never in reports | Reports name the authentication method only, and evidence passes through the same redactor. |
| Never to an AI model | The optional model receives a minimised summary (title, severity, category, description, remediation). Credentials, evidence, object names, account IDs and resource identifiers are stripped before the call. |
| Temporary and short-lived credentials | AWS AssumeRole with ExternalId is the recommended method; STS session tokens are accepted; GCP impersonation and workload identity federation; Azure certificate and managed identity. Long-lived keys are accepted but marked as not preferred. |
| Read-only, least privilege, no root | Permission templates per module (`docs/permissions/`). The AWS template denies `s3:GetObject` outright. If a credential verifies as the AWS root user, the connection is refused. |
| Immediate revocation | `POST /api/accounts/{id}/revoke` destroys the sealed secret, cancels queued and running runs, and tells the operator to remove the key at the provider too. |
| Audit trail | Every connect, verify, decrypt and revoke writes an audit event with the user, IP and target. Admins can read it under Settings. |
| Tenant isolation | Every query is filtered by the caller's tenant. Requests for another tenant's object return 404, so IDs cannot be probed. |

## Scanning safety

- Every run needs a scope that names the provider and account, with
  attestation text and an expiry. The engine checks this again when the run
  starts and re-verifies the credential's identity, so a key swapped for one
  from another account is refused.
- Collectors only call read APIs (Get, List, Describe). Nothing modifies,
  uploads or deletes. There is no code path that writes to a customer cloud.
- Secret values are never read. The AWS policy carries a `Deny` statement
  for `secretsmanager:GetSecretValue`, `ssm:GetParameter*`, `kms:Decrypt`,
  `lambda:GetFunction` and similar actions; the Azure role lists `listKeys`,
  App Service `config/list`, disk export and Key Vault secret reads as
  `NotActions`; the GCP role leaves out secret access, key creation and
  token minting. Lambda and ECS environment variables are checked by
  variable **name** only and the values are discarded in memory.
- Object contents are never read. The opt-in sensitive-file module classifies
  object **names** only, is capped by `inspection_key_limit`, and needs the
  scope flag `allow_data_inspection` and the per-run choice.
- Anonymous verification (opt-in, scope flag `allow_anonymous_verification`)
  sends unsigned List, HEAD and Get-ACL requests and records status codes.
  Object bodies are never downloaded; a readable object is shown with a HEAD
  request and a hash of its key.
- External active checks (scope flag `allow_active_external`) are read-only
  GETs: one CORS probe and a short fixed list of paths. Response bodies are
  not stored, only status, size, hash and the matching signature.
- API calls are rate-limited per run and runs can be cancelled at any time.

## SSRF protection (discovery and external checks)

`app/security/netguard.py`:

- Only `http` and `https`, only ports in `CLOUDSEC_DISCOVERY_ALLOWED_PORTS`.
- The guard resolves the name itself. Every address must be globally
  routable; loopback, private, link-local, CGNAT, multicast, reserved,
  IPv4-mapped IPv6 and the cloud metadata and agent addresses
  (169.254.169.254, fd00:ec2::254, 168.63.129.16, 100.100.100.200 and others)
  are refused. If any answer is prohibited, the whole request is refused.
- The connection goes to the vetted IP with the original Host header and
  TLS SNI, so a second lookup cannot be raced (DNS rebinding).
- Redirects are never followed automatically. Each hop is parsed, resolved
  and checked again before connecting.
- Responses are size-capped and time-limited.
- Report rendering cannot fetch URLs at all.

## Web application

| Control | Where |
|---|---|
| Passwords hashed with scrypt; minimum 12 characters | `app/security/passwords.py` |
| Session cookie: random token, stored hashed, `HttpOnly`, `Secure`, `SameSite=Strict`, fixed lifetime (`CLOUDSEC_SESSION_TTL_MINUTES`, 8 hours by default) | `app/api/routes_auth.py`, `deps.py` |
| CSRF: double-submit token (cookie `cloudsec_csrf` plus header `X-CSRF-Token`) on every state-changing request | `app/api/deps.py` |
| TOTP MFA, required by default in production; MFA seeds are sealed in the vault | `routes_auth.py` |
| Login lockout after repeated failures; generic error for unknown users and wrong passwords | `routes_auth.py` |
| Rate limits per session and per IP; nginx adds per-IP limits in Docker | `deps.py`, `deploy/nginx/nginx.conf` |
| RBAC: viewer (read), assessor (run work), admin (users, audit) | `deps.py` |
| Input validation with Pydantic models; body size limit; chunked uploads refused | `app/api/*` |
| SQL through SQLAlchemy only; no string-built queries | |
| Security headers on API responses (CSP, nosniff, frame denial, no referrer, COOP, CORP); HSTS in production | `app/api/main.py` |
| Console: per-request nonce CSP with `strict-dynamic`, no inline handlers | `frontend/proxy.ts` |
| Report logos limited to PNG or JPEG under 300 KB, checked by magic bytes | `app/reports/builder.py` |
| OpenAPI docs disabled in production | `app/api/main.py` |
| `X-Real-IP` honoured only when `CLOUDSEC_TRUST_PROXY_HEADERS=true` (set in Docker, where the API is reachable only through nginx) | `deps.py` |

## Deployment hardening (Docker)

- The database and Redis sit on an internal network with no route out and no
  published ports. Only the API and worker can reach the internet (cloud APIs
  and discovery).
- Containers run as non-root, read-only root filesystems, all capabilities
  dropped (except nginx), `no-new-privileges`.
- The master key, database password, Redis password and TLS key are Docker
  secrets read from files, never environment variables. The app builds its
  database and broker URLs from the files itself, so `docker inspect` and the
  container environment show only file paths. A check after a test run found
  none of these values in any container log.
- Redis requires a password and keeps protected mode on; its password goes
  into a config file on an in-memory `/tmp`, not onto the command line.
- In production the API refuses to start without PostgreSQL rather than
  falling back to a local SQLite file.
- The proxy binds to 127.0.0.1 by default.

## Operator responsibilities

- Back up `secrets/master_key` in a secrets manager. Losing it makes every
  stored credential unreadable; leaking it together with a database copy
  exposes them. For stronger separation use the AWS KMS vault backend.
- Replace the self-signed certificate before anyone else uses the console.
- Set `CLOUDSEC_TRUSTED_HOSTS` to the console's host name.
- Remove `CLOUDSEC_BOOTSTRAP_ADMIN_PASSWORD` after first start if you used it
  (the CLI `create-admin` command is the better route).
- Revoke cloud keys at the provider when an engagement ends, not only in
  CloudSec.

## Self-review notes (17 December 2026)

A review of the code against OWASP Top 10, OWASP API Top 10 and the
specification's section 17 found and fixed:

- `X-Real-IP` was trusted unconditionally, so a client reaching the API
  directly could choose its own rate-limit key and audit IP. It is now
  honoured only when the operator says a proxy sets it.
- Status columns were 20 characters, which truncated `completed_with_errors`
  on PostgreSQL. Widened to 32 with a new migration.
- Login used strict email validation, which refused valid stored addresses on
  special-use domains. Login now accepts any address text and compares it
  normalised; new users are still validated strictly.
- The AWS IAM credential report was turned into a placeholder before it was
  parsed, so the per-user checks (AWS-IAM-001 to 006: root use, MFA, key
  age, unused keys) never produced findings. The report is now decoded first,
  an empty or unreadable report is recorded as an error rather than a clean
  pass, and a test checks that a user without MFA is reported.
- The `access_key_max_age_days` run option was accepted but ignored. It now
  sets the AWS-IAM-004 key age limit (default 90 days).

- The AWS KMS vault backend had no test and created its client without a
  region, so it would fail in a container without `AWS_REGION`. It now takes
  the region from the key ARN, and a test (moto) checks the round trip and
  that a secret sealed for one tenant cannot be opened for another.

Running the full Docker stack (17 December 2026) found four start-up faults,
all fixed and the stack re-run:

- Redis could not start with every capability dropped, because its image
  switches users itself. It now starts as its own user.
- The worker image lacked `packaging`, which Celery's Redis transport imports
  without declaring. Added to `requirements.txt`.
- Redis had no password, so its protected mode refused the worker. Redis now
  requires a password from a secret file, rather than turning protected mode
  off.
- `docker compose exec api python -m app.cli ...` skipped the entrypoint and
  silently used a local SQLite file. The app now builds its URLs from the
  password files itself, and production refuses SQLite.

Third-round review (18 December 2026), done after running the product
against the emulator lab:

- SSRF: every user-influenced outbound request goes through the guard
  (resolved and pinned IP, redirects re-checked, metadata and private ranges
  refused). Discovery of a private, loopback or metadata IP now stops before
  any request, including provider range feeds.
- Tenant isolation: every route fetches rows through a tenant check that
  returns 404 for other tenants' rows; list and dashboard queries filter by
  tenant. No gaps found.
- Reports: the template escapes all values, the colour is validated, the
  logo must be a PNG or JPEG data URI, the PDF renderer cannot fetch URLs,
  and the HTML is served with a restrictive Content-Security-Policy.
- Language model: only titles, severities, categories, descriptions and
  remediation text are sent, after secret redaction, and only when an
  operator turns it on. Descriptions can name a resource (such as a bucket
  name); the docstring that said otherwise was corrected.
- Lab endpoint: `CLOUDSEC_LAB_AWS_ENDPOINT` is refused in production, and the
  seeding script refuses any non-local endpoint.

Residual risk found: for a custom S3-compatible endpoint, the address is
checked by the SSRF guard when the connection is made, but the AWS SDK
resolves the name again itself, so a hostile DNS server could in theory
switch it to an internal address between the two lookups. Only an
authenticated user who can add cloud accounts can set this endpoint. Restrict
outbound traffic from the worker at the network level if that matters.

Known limits:

- Rate limits and lockout counters are per API process. With several API
  containers, put limits in the proxy (already done in nginx) or move the
  limiter to Redis.
- The local vault backend keeps the key-encryption key on the same host as
  the database. Use AWS KMS (or another KMS backend) where that matters.
- No browser-driven security tests of the console were run here.
- Nothing has been penetration-tested by a third party.
