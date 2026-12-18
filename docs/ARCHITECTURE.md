# Architecture

## Components

```
              browser
                 |
        nginx (TLS, rate limits)            deploy/nginx/nginx.conf
          /                \
   /api/*                    /*
     |                        |
 FastAPI API             Next.js console     frontend/
 (backend/app/api)       (client pages only;
     |                    no secrets, no SSR data)
     |  enqueue job id
     v
  Redis  ----->  Celery worker(s)            backend/app/workers
     |                 |
     |                 +-- provider plugins   backend/app/providers/*
     |                 +-- discovery engine   backend/app/discovery
     |                 +-- external checks    backend/app/discovery/external.py
     v                 v
          PostgreSQL (all state)             backend/app/models.py, migrations/
```

- **API** (`backend/app/api`): authentication, RBAC, CSRF, scopes, accounts,
  assessments, findings, reports, analysis. It never runs a scan itself in
  production; it records a job and enqueues its ID.
- **Worker** (`backend/app/workers`): runs assessments, discovery and external
  assessments. Only the worker unseals cloud credentials, and only for the
  length of one run.
- **Console** (`frontend`): Next.js App Router, TypeScript, every page a
  client component talking to `/api` with the session cookie. A per-request
  nonce Content-Security-Policy is set in `proxy.ts`.
- **Database**: PostgreSQL in production (SQLite for development and tests).
  Schema changes go through Alembic (`backend/migrations`).
- **Queue**: Redis carries job IDs only. No credential or finding data passes
  through it.

Task backends (`CLOUDSEC_TASK_BACKEND`): `celery` in production, `inline` (a
bounded thread pool in the API process) for single-machine development, and
`sync` for tests.

## Data model

| Table | Holds |
|---|---|
| tenants, users, user_sessions | accounts, roles, MFA secrets (encrypted), hashed session tokens |
| audit_events | who did what and when, including every credential decrypt |
| scopes | the written authorisation: providers, targets, exclusions, opt-in flags, expiry, attestation text |
| secrets | sealed credentials (ciphertext, wrapped data key, key version); no plaintext column exists |
| cloud_accounts | provider, auth method, masked hints, verified identity, status |
| assessments, assessment_events, check_runs | runs, their progress log, and the outcome of every check on every resource (pass, error, skipped) |
| assets | resources seen during runs, with exposure |
| findings, finding_history | de-duplicated findings with evidence, status, owner, due date, comments and every status change |
| discoveries | discovery inputs, raw observations and graded results |
| reports | rendered report versions |

## Provider plugins

The engine knows nothing about any cloud SDK. Each provider is a package under
`backend/app/providers/<id>` exporting a `PLUGIN` that implements
`app.core.plugin.ProviderPlugin`:

- `auth_methods()` and `connect()`: how to open a session from the stored
  credential fields.
- `verify()`: who the credential really is (account ID, tenant, project).
- `modules()`: what it can assess, each with a status (`implemented` or
  `planned`), the read-only permissions it needs, and an `opt_in` class if it
  goes beyond configuration reads.
- `permission_template()`: the least-privilege policy for the selected
  modules. The console shows it and `python -m app.cli export-permissions`
  writes it to `docs/permissions/`.
- `run_module()`: enumerate, check, and report through a `ScanContext`:
  `add_asset`, `add_finding`, and `record(check_id, resource, outcome)` for
  every check, so coverage is explicit.

Plugins can also be installed as separate packages through the
`cloudsec.providers` entry point. See [PROVIDERS.md](PROVIDERS.md).

## Assessment run

`app.core.engine.run_assessment`:

1. The scope must be active, unexpired, and name this provider and account.
2. The account must be verified and not revoked.
3. Credentials are unsealed (audited) and a provider session opened.
4. The caller identity is checked again. If the key now resolves to a
   different account than the scope authorises, the run stops.
5. Modules run one by one. An opt-in module needs both the scope flag and
   the per-run choice. API calls are rate-limited per run
   (`CLOUDSEC_SCAN_API_RATE_PER_SEC`, `CLOUDSEC_SCAN_MAX_CONCURRENCY`).
6. After each module, assets, findings and check outcomes are saved.
   Findings are fingerprinted (provider, check, resource, discriminator) and
   merged with earlier runs. A finding is closed as fixed only when the same
   check ran on the same resource and did not produce it. Errors and skips
   never close anything.
7. The run ends as `completed`, `completed_with_errors`, `failed` or
   `cancelled`, with the reason in its event log.

## Discovery

`app.discovery.engine` takes a URL, domain, IP, storage endpoint or cloud
resource identifier and:

1. collects observations with ordinary requests: DNS records, reverse DNS,
   the providers' published IP ranges, RDAP, and one page load through the
   SSRF guard (headers, TLS certificate, redirects, storage URLs in the page);
2. turns each observation into evidence with a strength
   (definitive, strong, medium, weak);
3. grades confidence per provider from the number of independent
   indicators. Evidence that only shows a CDN or WAF in front of the site is
   capped at medium and labelled as edge-only, because a CDN says nothing
   about where the origin runs;
4. never states who owns an account. Every result carries an ownership note
   saying that authorisation has to be established separately.

The console then asks "Potential AWS infrastructure detected. Would you like
to perform an authorized AWS security assessment?" with Yes continue, Select
another provider, Perform multi-cloud discovery, and Cancel.

## Analysis

`app.ai.analysis` has two parts that never mix:

- **Deterministic** (always on): named rules join stored findings into
  attack paths, rank priorities and explain findings from their own stored
  text. Every output cites the finding references it came from.
- **Optional language model** (off unless `CLOUDSEC_AI_PROVIDER` is set): writes
  a narrative from a minimised, redacted summary. It never receives
  credentials, evidence, object names, account IDs or resource identifiers,
  and any finding reference in its output that it was not given is removed.
  Its text is labelled as model-generated in the console. Reports do not
  include it: they contain scanner output only.

## Reports

`app.reports.builder` gathers findings for the chosen runs, passes evidence
through the redactor, and renders a Jinja2 template to HTML. PDF comes from
WeasyPrint with network fetching disabled, so a report cannot pull remote
content. Reports have 16 sections, carry the assessor's name and title
("Penetration Tester" by default), the organisation's branding and logo, and
a version number. Credentials are never included: a report names the
authentication method only.
