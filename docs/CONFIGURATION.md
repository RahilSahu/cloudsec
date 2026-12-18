# Configuration

All settings are environment variables with the prefix `CLOUDSEC_`
(`backend/app/config.py`). In Docker, put them in `.env`; secrets go in
`./secrets/` (see [DEPLOYMENT.md](DEPLOYMENT.md)).

## Core

| Variable | Default | Meaning |
|---|---|---|
| `CLOUDSEC_ENV` | `development` | `production` turns on required MFA, HSTS and hides the OpenAPI docs. Docker sets it. |
| `CLOUDSEC_DATABASE_URL` | `sqlite:///./cloudsec.db` | SQLAlchemy URL. An explicit value wins. With `CLOUDSEC_ENV=production` the SQLite default is refused at start-up. |
| `CLOUDSEC_DATABASE_PASSWORD_FILE` | | When set and no URL is given, the app builds the PostgreSQL URL from this file and the values below, so the password is never in an environment variable. Docker uses this. |
| `CLOUDSEC_DATABASE_HOST`, `_PORT`, `_USER`, `_NAME` | `db`, `5432`, `cloudsec`, `cloudsec` | Parts of that URL |
| `CLOUDSEC_TASK_BACKEND` | `inline` | `celery` (production), `inline` (thread pool in the API), `sync` (tests) |
| `CLOUDSEC_BROKER_URL` | `redis://localhost:6379/0` | Celery broker. An explicit value wins. |
| `CLOUDSEC_BROKER_PASSWORD_FILE` | | When set and no URL is given, the app builds the Redis URL from this file and the values below. Docker uses this. |
| `CLOUDSEC_BROKER_HOST`, `_PORT`, `_DB` | `redis`, `6379`, `0` | Parts of that URL |
| `CLOUDSEC_WORKER_THREADS` | `4` | inline backend pool size |

## Credential vault

| Variable | Default | Meaning |
|---|---|---|
| `CLOUDSEC_VAULT_BACKEND` | `local` | `local` or `aws-kms` |
| `CLOUDSEC_MASTER_KEY_FILE` | | path to a base64 32-byte key (preferred) |
| `CLOUDSEC_MASTER_KEY` | | the same key inline (development only) |
| `CLOUDSEC_VAULT_KMS_KEY_ID` | | KMS key for `aws-kms` |

Generate a key with `python -m app.cli gen-master-key`.

## Authentication

| Variable | Default | Meaning |
|---|---|---|
| `CLOUDSEC_SESSION_TTL_MINUTES` | `480` | session lifetime |
| `CLOUDSEC_COOKIE_SECURE` | `true` | set `false` only for plain-HTTP local development |
| `CLOUDSEC_REQUIRE_MFA` | unset | unset means required in production, optional elsewhere |
| `CLOUDSEC_LOGIN_RATE_PER_MINUTE` | `10` | per IP |
| `CLOUDSEC_API_RATE_PER_MINUTE` | `600` | per session |
| `CLOUDSEC_LOCKOUT_THRESHOLD`, `CLOUDSEC_LOCKOUT_MINUTES` | `5`, `15` | failed logins before a temporary lock |
| `CLOUDSEC_MAX_BODY_BYTES` | `1000000` | request size limit |
| `CLOUDSEC_TRUSTED_HOSTS` | empty | comma-separated Host header allow-list |
| `CLOUDSEC_TRUST_PROXY_HEADERS` | `false` | honour `X-Real-IP`; set only when a proxy you control sets it (Docker does) |
| `CLOUDSEC_BOOTSTRAP_ADMIN_EMAIL`, `_PASSWORD` | | create the first admin at startup; remove afterwards |

## Scanning

| Variable | Default | Meaning |
|---|---|---|
| `CLOUDSEC_SCAN_MAX_CONCURRENCY` | `4` | parallel API calls per run |
| `CLOUDSEC_SCAN_API_RATE_PER_SEC` | `8` | API call rate per run |
| `CLOUDSEC_AWS_BASE_PROFILE` | | base identity for AssumeRole; empty uses the worker's default chain |

Run options set in the wizard (stored per run): `inspection_key_limit`
(cap on object names examined by the opt-in file-name module),
`org_domains` (your own domains, for GCP-GCS-011), and
`access_key_max_age_days` (AWS-IAM-004, default 90).

## Discovery

| Variable | Default | Meaning |
|---|---|---|
| `CLOUDSEC_DISCOVERY_HTTP_TIMEOUT` | `8` | seconds per request |
| `CLOUDSEC_DISCOVERY_MAX_BODY_BYTES` | `512000` | response cap |
| `CLOUDSEC_DISCOVERY_ALLOWED_PORTS` | `80,443,8080,8443` | ports the SSRF guard allows |
| `CLOUDSEC_DISCOVERY_DNS` | `auto` | `system`, `doh`, or `auto` (system, then DNS over HTTPS) |
| `CLOUDSEC_DISCOVERY_DOH_URL` | Cloudflare | DoH resolver |
| `CLOUDSEC_DISCOVERY_PROXY` | | optional egress proxy for discovery |
| `CLOUDSEC_LAB_AWS_ENDPOINT` | unset | sends every AWS API call to one local emulator (for example `http://127.0.0.1:5055`) for the lab in `scripts/lab/`; refused when `CLOUDSEC_ENV=production` |
| `CLOUDSEC_ALLOW_PRIVATE_TARGETS` | `false` | lets the SSRF guard reach private addresses; for lab use only, never in production |
| `CLOUDSEC_IP_RANGES_CACHE_DIR`, `CLOUDSEC_IP_RANGES_MAX_AGE_HOURS` | `./data/ip-ranges`, `24` | provider IP range cache |

## Optional language model

| Variable | Default | Meaning |
|---|---|---|
| `CLOUDSEC_AI_PROVIDER` | `none` | `none` or `anthropic` |
| `CLOUDSEC_AI_API_KEY`, `CLOUDSEC_AI_MODEL` | | required when enabled |

## Reports

| Variable | Default | Meaning |
|---|---|---|
| `CLOUDSEC_REPORT_COMPANY_NAME` | `CloudSec` | default organisation name on reports |

## Docker-only

| Variable | Default | Meaning |
|---|---|---|
| `CLOUDSEC_BIND` | `127.0.0.1` | host address the proxy publishes on |
| `CLOUDSEC_HTTP_PORT`, `CLOUDSEC_HTTPS_PORT` | `8080`, `8443` | published ports |
| `CLOUDSEC_WORKER_CONCURRENCY` | `2` | Celery processes |
| `CLOUDSEC_LOG_LEVEL` | `info` | |
