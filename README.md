# CloudSec

[![CI](https://github.com/RahilSahu/cloudsec/actions/workflows/ci.yml/badge.svg)](https://github.com/RahilSahu/cloudsec/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)

Built by [Rahil Sahu](https://github.com/RahilSahu), penetration tester and application security engineer.

A self-hosted platform for cloud security posture assessment (CSPM) and
read-only cloud VAPT across AWS, Azure, Google Cloud, Oracle Cloud,
DigitalOcean and S3-compatible storage, with passive external discovery,
finding management and HTML/PDF reports.

It assesses accounts **you are authorised to test**, with **read-only,
least-privilege identities**. It never asks for AWS root keys (it refuses
them), never changes or deletes cloud resources, and never downloads object
contents unless you turn on the opt-in inspection module for a scope.

> **Status, honestly:** nothing here has been run against a real cloud
> account yet. Every provider engine is tested against an emulator (`moto`
> for AWS) or the real vendor SDKs fed recorded-shape responses. See
> [docs/STATUS.md](docs/STATUS.md) for the implemented / tested / pending
> live validation matrix before you rely on any result.

## What it does

- **Storage engines** (the priority): AWS S3 (32 checks), Azure Blob Storage
  (20), Google Cloud Storage (15), OCI Object Storage (10), S3-compatible
  providers (8). Policy analysis, ACLs, public access, encryption, logging,
  versioning, lifecycle, replication, anonymous verification (opt-in, HEAD
  requests only) and sensitive file name detection.
- **Identity, misconfiguration and exposure checks**:
  - AWS: IAM (admin and escalation policies, unused and old keys, MFA,
    cross-account trust), EC2/VPC, RDS, CloudTrail, KMS, Lambda, Secrets
    Manager and SSM, EKS/ECS/ECR, GuardDuty/Config/Security Hub/Access
    Analyzer, and more.
  - Azure: RBAC, Entra ID (with Graph consent), NSGs and public IPs, Key
    Vault, VMs and disks, SQL and flexible servers, App Service, Defender.
  - Google Cloud: project IAM, service account keys and impersonation,
    firewalls and Compute Engine, Cloud SQL, KMS, GKE.
  - Oracle Cloud: IAM policies, users and MFA, security lists and NSGs.
  - DigitalOcean: firewalls, droplets and databases.
  259 check IDs in total, listed in [docs/CHECKS.md](docs/CHECKS.md), with
  what is not checked and why.
- **External discovery**: from a URL or domain, passive DNS, HTTP and
  published IP-range lookups suggest which providers host it. It never claims
  an account belongs to a site because they share a CDN, and discovery grants
  nothing: every assessment still needs a scope and credentials. SSRF-guarded
  (private, loopback, link-local and metadata addresses blocked, re-checked
  after every redirect and DNS answer).
- **Credentials**: AES-256-GCM envelope encryption (local key or AWS KMS),
  never returned by the API, masked in the console, audited on every use,
  revocable at once. Short-lived identities preferred: AssumeRole, service
  account impersonation, workload identity, managed identity.
- **Findings**: deduplicated, 8 statuses, history, owners, due dates,
  comments; reopened automatically when a fixed finding comes back, closed
  when the check passes on a later run.
- **Reports**: HTML and PDF, 16 sections, with your branding. Credentials and
  AI text are never included.
- **Analysis**: deterministic attack paths, priorities and explanations. An
  optional LLM narrative is off by default and only ever sees redacted,
  credential-free summaries.
- **Console**: 16 pages and a 10-step assessment wizard (target, provider,
  read-only identity, credentials, verify, scope, authorisation, modules,
  review, launch).

## Quick start (Docker)

Needs Docker with Compose v2 and `openssl`.

```sh
./scripts/init-secrets.sh            # creates .env, secrets/ and a self-signed cert
sudo ./scripts/init-secrets.sh       # (or run once as root) so the containers can read the secrets
docker compose up -d --build
docker compose exec api python -m app.cli create-admin you@example.com
```

Open https://127.0.0.1:8443, sign in, and set up MFA (required in this mode).
The console only listens on 127.0.0.1 by default; see
[docs/DEPLOYMENT.md](docs/DEPLOYMENT.md) before exposing it, replacing the
certificate or backing up `secrets/master_key`.

Behind a TLS-inspecting corporate proxy, build the two images yourself with
its CA as a build secret (used during the build only, never copied into the
images), then start without rebuilding:

```sh
docker build --secret id=extra_ca,src=/path/to/corp-ca.pem -t cloudsec-backend:local ./backend
docker build --secret id=extra_ca,src=/path/to/corp-ca.pem -t cloudsec-frontend:local ./frontend
docker compose up -d --no-build
```

## Development

Backend (Python 3.13):

```sh
cd backend
python -m venv .venv && . .venv/bin/activate
pip install -r requirements-dev.txt
export CLOUDSEC_MASTER_KEY="$(head -c 32 /dev/urandom | base64)" CLOUDSEC_COOKIE_SECURE=false
alembic upgrade head
python -m app.cli create-admin you@example.com
uvicorn app.api.main:app --port 8000
```

Console (Node 22):

```sh
cd frontend
npm ci
API_ORIGIN=http://127.0.0.1:8000 npm run dev
```

Then open http://127.0.0.1:3000.

## Tests

```sh
cd backend && pytest -q                 # 282 tests, SQLite
CLOUDSEC_TEST_DATABASE_URL=postgresql+psycopg2://user@/db?host=/tmp pytest -q   # same suite on PostgreSQL
cd frontend && npm run typecheck && npm test && npm run build
```

An end-to-end lab against a local AWS emulator, with planted flaws and a
fix-and-retest step, is in `scripts/lab/` (it refuses any non-local
endpoint). What was and wasn't verified is in [docs/TESTING.md](docs/TESTING.md).

## Layout

```
backend/      FastAPI API, Celery worker, provider engines, vault, reports, migrations, tests
frontend/     Next.js console
deploy/nginx  TLS reverse proxy config
docs/         status, checks, architecture, security, threat model, guides, permission templates
scripts/      init-secrets.sh, stack-smoke-test.py
```


## Architecture

```text
Next.js console -> nginx (TLS) -> FastAPI API -> PostgreSQL
                                      |-> Celery worker -> Redis
                                      |-> provider engines (read-only SDK calls)
                                      |-> SSRF-guarded passive discovery
                                      |-> AES-256-GCM credential vault
                                      |-> HTML/PDF report builder
```

The API and worker share the provider plugin contract in
`backend/app/core/`. Assessments run inline for development or through
Celery/Redis in Docker. Findings, scopes, authorisations, credentials and
audit events are tenant-scoped in PostgreSQL (SQLite for local tests).

## Security model

- Read-only, least-privilege cloud identities; AWS root keys are refused.
- Credentials are envelope-encrypted with AES-256-GCM, never returned by the
  API, masked in the console, audited on use and revocable immediately.
- Discovery is SSRF-guarded: public addresses only, metadata ranges denied,
  DNS answers and redirects re-checked, connections pinned to vetted IPs.
- Sessions use hashed random tokens in HttpOnly SameSite=Strict cookies,
  double-submit CSRF, login lockout, rate limits and TOTP MFA (required in
  production by default).
- Optional LLM analysis is off by default and receives only redacted,
  credential-free summaries.
- Docker binds to 127.0.0.1 by default, drops capabilities, uses read-only
  filesystems and keeps secrets in files, not environment values.

See [docs/SECURITY.md](docs/SECURITY.md) and
[docs/THREAT_MODEL.md](docs/THREAT_MODEL.md).

## Limitations

- No provider has been validated against a real cloud account yet; see
  [docs/STATUS.md](docs/STATUS.md). Treat results as pre-validation.
- IBM, Alibaba, Tencent, Cloudflare API, Hetzner and OVHcloud are planned,
  not implemented.
- Ticketing/SIEM export is not implemented.
- PDF generation needs Pango, included in the Docker image.
- Keep the console private (localhost, VPN or your own TLS front end) and
  back up the master key separately; losing it makes stored credentials
  unrecoverable.

## Documentation

| Document | What it covers |
|---|---|
| [STATUS.md](docs/STATUS.md) | Implementation status matrix: implemented, tested, pending live validation |
| [USER_GUIDE.md](docs/USER_GUIDE.md) | Using the console: discovery, the wizard, findings, reports, revocation |
| [DEPLOYMENT.md](docs/DEPLOYMENT.md) | Docker install, secrets, TLS, KMS, backups, upgrades |
| [PROVIDERS.md](docs/PROVIDERS.md) | How to create the read-only identity for each provider |
| [permissions/](docs/permissions/README.md) | Least-privilege IAM templates for each provider |
| [CHECKS.md](docs/CHECKS.md) | Every check ID |
| [ARCHITECTURE.md](docs/ARCHITECTURE.md) | Components, data model, plugin contract |
| [SECURITY.md](docs/SECURITY.md) | Security controls and self-review notes |
| [THREAT_MODEL.md](docs/THREAT_MODEL.md) | Assets, boundaries, STRIDE threats and mitigations |
| [CONFIGURATION.md](docs/CONFIGURATION.md) | Every `CLOUDSEC_` setting |
| [TESTING.md](docs/TESTING.md) | How to run the tests and what they cover |

## Use only with authorisation

Assess only cloud accounts and assets you own or have written permission to
test. Every scope records an authorisation statement, an expiry and
include/exclude rules, and every action is audit-logged.
