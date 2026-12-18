# Threat model

## What we protect

1. **Cloud credentials** of the accounts being assessed. Read-only by design,
   but they still reveal configuration, identities and data locations.
2. **Findings and evidence**: a map of how to attack each customer.
3. **Authorisation records**: proof of what the assessor was allowed to test.
4. **The integrity of results**: a report that hides or invents a finding
   misleads the customer.
5. **Third parties**: the platform must not become a tool for scanning or
   reaching systems nobody authorised.

## Actors

| Actor | Capability |
|---|---|
| Anonymous internet user | reaches the login page and API through the proxy |
| Authenticated user of another tenant | valid session, different tenant |
| Low-privilege user (viewer) in the same tenant | read access |
| Malicious website under discovery | controls DNS answers, redirects, headers and page content |
| Compromised or hostile cloud account | controls API responses the scanner parses (bucket names, policy text, tags) |
| Attacker with a database copy | ciphertext, hashes, findings |
| Attacker with host access | everything on that host |
| Language model provider (if enabled) | sees whatever is sent to it |

## Trust boundaries

1. Browser to proxy (TLS).
2. Proxy to API and console (internal network).
3. API and worker to PostgreSQL and Redis (internal network, no egress).
4. Worker to cloud provider APIs (internet, with customer credentials).
5. Worker to user-named websites (internet, through the SSRF guard).
6. API to the optional language model (internet, minimised data only).

## Threats and mitigations

| # | Threat (STRIDE) | Mitigation | Residual risk |
|---|---|---|---|
| T1 | Spoofing: password guessing or stuffing | scrypt hashes, 12-character minimum, lockout, per-IP and per-session rate limits, generic errors, TOTP MFA required in production | weak MFA enrolment practice by users |
| T2 | Spoofing: session theft | random tokens stored hashed, HttpOnly, Secure, SameSite=Strict cookies, CSP with nonces, fixed lifetime, logout revokes the session server-side | a compromised browser |
| T3 | Tampering: CSRF | double-submit token on every state change plus SameSite=Strict | none known |
| T4 | Elevation: IDOR across tenants | every query filtered by tenant; cross-tenant IDs return 404; tested | new routes must keep using `owned()` |
| T5 | Elevation: viewer runs scans or changes users | role checks on every route; tested | |
| T6 | Information disclosure: credentials read back through the API | no route returns secrets; masked hints only; tested with a canary value | |
| T7 | Information disclosure: credentials in logs, errors, reports, AI prompts | log redaction filter, generic 500 responses, report redaction, minimised AI payload; tested | a new code path that logs raw provider responses |
| T8 | Information disclosure: database stolen | envelope encryption with tenant and secret IDs bound in; key-encryption key outside the database (file secret or KMS) | local backend keeps the key on the same host; use KMS |
| T9 | SSRF from discovery to metadata services or internal networks | resolve-then-pin, deny private and metadata ranges, re-check every redirect, no automatic redirects, port allow-list, size and time caps; tested including rebinding | an allowed public address that forwards internally (outside our control) |
| T10 | Scanning third parties without permission | scope with attestation and expiry required for every run; scope re-checked at run time; discovery is passive and says it does not establish ownership; active external checks need a separate scope flag | an assessor who records a false attestation |
| T11 | Credential swap widens scope | identity re-verified at run start and compared with the scoped account | |
| T12 | Destructive actions in customer clouds | collectors use read APIs only; templates grant read only; AWS template denies `s3:GetObject`; no write code paths | an over-privileged key supplied by the customer (the console asks for read-only roles and shows the template) |
| T13 | Data exposure from customer storage | object contents never read; sensitive-file module looks at names only, opt-in, capped | object names themselves can be sensitive; they are stored only for flagged files |
| T14 | Hostile API responses (XSS, template injection through bucket names or policy text) | React escapes output; reports use Jinja2 autoescape; no `dangerouslySetInnerHTML` with scan data; JSON evidence shown as text | |
| T15 | Report rendering fetches remote content | WeasyPrint URL fetcher denies all URLs; logos only as size-checked data URIs | |
| T16 | Repudiation: assessor denies running a scan | audit events for logins, scope changes, account connects, decrypts, runs, status changes and report generation | an admin with database access can edit rows |
| T17 | Integrity: fabricated or hidden findings | findings come only from scanner code with stored evidence; AI cannot create findings; failed or skipped checks are shown as such and never counted as a pass | |
| T18 | Denial of service | body size limits, rate limits, per-run API throttling, bounded worker concurrency, response caps in discovery | a determined flood needs an upstream service |
| T19 | Supply chain | pinned Python and npm versions, lock file, small dependency set | no automated dependency scanning is configured yet |
| T20 | Host compromise | containers non-root, read-only, capabilities dropped, internal networks for data stores | host access exposes the master key file |

## Assumptions

- The operator deploys behind TLS with a real certificate for shared use.
- Customers supply read-only identities as documented. The platform cannot
  stop a customer from granting more, but never uses write APIs.
- Authorisation attestations are truthful. The platform records them; it
  cannot verify a contract.
