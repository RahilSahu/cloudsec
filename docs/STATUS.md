# Implementation status

This is the honest state of CloudSec as of 18 December 2026. Three columns
matter for every row:

- **Implemented**: the code exists and is wired into the product.
- **Tested**: what the automated tests run it against. *Nothing in this
  repository has been run against a real cloud account.* AWS is tested with
  `moto` (an AWS API emulator); Azure, GCP and OCI are tested by feeding the
  real vendor SDK clients and models recorded-shape HTTP responses; the
  S3-compatible and DigitalOcean engines are tested with local fakes.
- **Live validation**: what still has to be checked against a real account
  before you rely on it. Every provider row below is "pending".

A provider is never shown as complete just because it has a page in the
console. In the console, each provider page lists its checks as
*Implemented* or *Planned*, and the providers list labels each provider
*partial* or *planned*.

## Platform

| Area | Implemented | Tested | Notes |
|---|---|---|---|
| Login, sessions, lockout | Yes | API tests (SQLite and PostgreSQL) | scrypt hashes; session tokens stored hashed; generic login errors |
| TOTP MFA (enrol, verify, disable) | Yes | API tests | required by default when `CLOUDSEC_ENV=production` |
| RBAC (viewer, assessor, admin) | Yes | API tests | |
| Tenant isolation | Yes | API tests | other tenants' objects return 404, not 403 |
| CSRF (double submit) | Yes | API tests and live smoke test | |
| Rate limits | Yes | API tests | per process; nginx adds per-IP limits in Docker |
| Credential vault (AES-256-GCM envelope) | Yes | unit tests; KMS backend with moto | local KEK or AWS KMS backend. **KMS backend not tested against a real KMS key** |
| Credential audit trail | Yes | API tests | every decrypt and every connect, verify and revoke is logged |
| Credential revocation | Yes | API tests | destroys the stored ciphertext, cancels queued and running runs, and tells you to revoke the key at the provider |
| Secrets never returned by the API | Yes | API tests check every account and run response for the secret value | |
| Log redaction | Yes | unit tests | keys, tokens, PEM blocks, SAS signatures, passwords in URLs |
| SSRF guard | Yes | unit tests including DNS rebinding, redirects, IPv6, metadata IPs | |
| Scopes and authorisation records | Yes | API tests | attestation text, expiry, include and exclude rules, revoke |
| Assessment engine (queue, progress, cancel, coverage) | Yes | engine tests | backends: inline, sync, Celery |
| Celery worker | Yes | Docker stack run | not run in the unit tests; ran a real job in the Docker stack |
| Finding management (8 statuses, dedup, history, comments, owners, due dates) | Yes | engine and API tests | reopen when a fixed finding comes back |
| Reports (HTML and PDF, 16 sections, branding, versions) | Yes | report tests | PDF needs Pango (in the Docker image) |
| Deterministic analysis (attack paths, priorities, explanations) | Yes | analysis tests | |
| Optional LLM narrative | Yes, off by default | tests with a fake model endpoint | **never called against a real model here** |
| Database migrations (Alembic) | Yes | `alembic upgrade head` and `alembic check` on PostgreSQL 16 | |
| Web console (16 pages, 10-step wizard) | Yes | type check, production build, 5 unit tests, HTTP smoke test of every page against the live API | **no browser-driven UI tests** (no browser was available here) |
| Docker Compose deployment | Yes | full stack run, 19/19 end-to-end checks | backend `apt-get` step not verified; see "Docker" below |
| Ticketing and SIEM export | **No** | | listed as "Not implemented" in Integrations |

## Cloud providers

| Provider | Status | Auth methods | Implemented modules | Not covered yet | Tested with | Live validation |
|---|---|---|---|---|---|---|
| AWS | partial | AssumeRole (recommended), temporary or long-term keys, CLI profile | S3 (28 checks), S3 anonymous verification, S3 sensitive file names, IAM (20: root, users, keys, trust, managed and inline policies, privilege escalation, unused roles), EC2/VPC network (9: security groups, default SG, NACLs, flow logs, IMDSv1, EBS, public AMIs and snapshots), RDS (5), CloudTrail (4), KMS (4), Lambda (5), Secrets Manager and SSM (7), ECR/ECS/EKS (9), GuardDuty/Config/Security Hub/Access Analyzer (6), other services (19: SNS, SQS, OpenSearch, Redshift, ElastiCache, EFS, DynamoDB, load balancers, API Gateway, ACM, CloudFront) | Bedrock/SageMaker, Cognito, Route 53, WAF, Backup, Organizations | moto 5.2 | Pending |
| Azure | partial | Service principal (certificate or secret), managed identity | Blob Storage (17 account and container checks), anonymous verification, sensitive file names, RBAC (5), Entra ID (7, needs Graph consent), network (3), Key Vault (6), VMs and disks (4), SQL/PostgreSQL/MySQL (7), App Service (4), Defender and activity log (3) | AKS, Cosmos DB, Azure Policy, PIM | azure-mgmt-storage over recorded-shape HTTP; posture modules over a fake ARM/Graph session | Pending |
| Google Cloud | partial | Service account impersonation (recommended), workload identity federation, JSON key | Cloud Storage (12), anonymous verification, sensitive file names, project IAM and service accounts (7), VPC firewall and Compute Engine (8), Cloud SQL (3), Cloud KMS (2), GKE (4) | Cloud Run/Functions, BigQuery, Secret Manager IAM, VPC Service Controls | google-cloud-storage over a fake HTTP transport; posture modules over a fake REST session | Pending |
| Oracle Cloud | partial | API signing key, instance principal | Object Storage (8), anonymous verification, sensitive file names, IAM policies, users, keys and password policy (6), security lists, NSGs and instance metadata (3) | Vault, Autonomous Database, load balancers, Identity Domain policies | real `oci` SDK models and fake clients | Pending |
| DigitalOcean | partial | Read-only scoped API token | Firewalls, droplets, managed database exposure (3) | Kubernetes, App Platform | fake HTTP API | Pending |
| DigitalOcean Spaces, Wasabi, Backblaze B2, Cloudflare R2, Linode, Vultr, custom S3 (MinIO etc.) | partial | Read-only access key | Storage (6), anonymous verification, sensitive file names | | local S3-compatible fake | Pending |
| IBM Cloud, Alibaba Cloud, Tencent Cloud, Cloudflare (API), Hetzner, OVHcloud | planned | | none | all | | |

Check counts are the distinct check IDs in [CHECKS.md](CHECKS.md) (259 in
total). CHECKS.md also lists what is **not** checked: secret values and
in-workload issues that read-only access cannot see, checks that need extra
consent (Entra ID), and services not covered yet.

### Second round (18 December 2026): permissions and misconfigurations beyond storage

Added 135 check IDs across AWS (63), Azure (39), Google Cloud (24) and Oracle
Cloud (9) for excessive permissions, network exposure, encryption, logging and
detection gaps, secrets handling, containers and databases. Each new module:

- uses only read-only list/get/describe calls, listed in the permission
  templates in [permissions/](permissions/);
- records a call it could not make (denied, not enabled, API error) as an
  **error** in the coverage report, never as a pass;
- never reads secret values: Lambda and ECS environment variable values are
  discarded on receipt, and the AWS and Azure templates explicitly deny secret
  and key reads.

They are tested with moto (AWS) and fakes shaped like the real API responses
(Azure, Google Cloud, Oracle Cloud): 33 new tests. Some moto APIs are not
implemented (Lambda function URL listing, SSM service settings, Access
Analyzer); the code falls back or records an error for those, and the tests
check that.

### Third round (18 December 2026): hands-on testing and retest accuracy

The whole product was run against a local AWS emulator with 49 planted flaws
and hardened look-alike resources (details and results in
[TESTING.md](TESTING.md#emulator-lab-18-december-2026)). That found eight
faults the unit tests had missed, all fixed: only one AWS region was scanned;
about 90 checks across all four clouds never recorded a clean result, so
fixed issues stayed open on a re-scan; the public-snapshot check could flood
with false findings; CloudTrail and GuardDuty could report "off" when their
status was unreadable; bare-string policy principals were ignored; findings
named resources only by ID; reports did not show the check ID; and discovery
of a private IP still fetched provider feeds. 21 regression tests were added.

How retesting works now: when a check looks at a resource and finds it clean,
any open finding for that check and resource is closed as **fixed**, with the
assessment recorded in its history. If the check could not read the resource
(permission denied, API error), nothing is closed. Known gap: a finding on a
resource that has been **deleted** is not closed automatically, because the
scanner no longer sees that resource; mark it fixed by hand.

### Spec coverage for the storage engines

Items from sections 5 to 8 of the specification. "Partial" says what is
missing.

**AWS S3**

| Spec item | Status |
|---|---|
| Public access, Block Public Access (account and bucket), ACLs, bucket policy, anonymous access | Implemented (AWS-S3-001 to 004, 019, 020) |
| Cross-account and wildcard principals, permissive actions and resources, unrestricted Get/Put/List/Delete | Implemented (AWS-S3-004, 005, 006, 024); policy analysis classifies read, list, write and delete separately |
| Write access from external accounts | Implemented (AWS-S3-005) |
| Access points and their policies | Partial: public access points (AWS-S3-023); access point policies are not analysed statement by statement |
| Object ownership | Implemented (AWS-S3-019) |
| Default encryption, SSE-S3 vs SSE-KMS, customer-managed keys | Implemented (AWS-S3-008, 010) |
| TLS enforcement in bucket policy | Implemented (AWS-S3-007) |
| KMS key policy and rotation | Implemented (AWS-S3-011 key policy open to any principal; AWS-S3-010 also reports a customer-managed key with rotation off) |
| Versioning, MFA Delete, Object Lock, lifecycle, replication, recovery copy | Implemented (AWS-S3-012 to 016) |
| AWS Backup coverage | Not implemented (replication and versioning are used as the recovery signal) |
| Server access logging, CloudTrail data events | Implemented (AWS-S3-017, 018) |
| CloudWatch alarm, AWS Config, Security Hub, GuardDuty S3 Protection | Implemented (AWS-S3-026 to 029) |
| VPC endpoint, source IP and organisation conditions | Implemented (AWS-S3-025) |
| Presigned URL exposure risks | Partial: AWS-S3-025 and AWS-S3-022 cover where a leaked presigned URL would work and the `s3:signatureAge` control; presigned URLs themselves cannot be listed through AWS APIs |
| Static website hosting, CORS | Implemented (AWS-S3-021, 022) |
| Sensitive files, exposed backups | Implemented as opt-in, key names only (AWS-S3-040) |
| Anonymous verification | Implemented as opt-in (AWS-S3-030 to 032), unsigned read-only requests |

**Azure Blob Storage**

| Spec item | Status |
|---|---|
| Anonymous blob and container access, public access level | Implemented (AZ-STG-001, 002, 017, 018) |
| Public network access, firewall rules, private endpoints | Implemented (AZ-STG-006, 007) |
| Shared Key authorisation | Implemented (AZ-STG-005) |
| SAS risks, permissions, expiry | Partial: the account's SAS expiry and key rotation policies are checked (AZ-STG-014). Individual SAS tokens are not stored by Azure and cannot be listed |
| HTTPS only, minimum TLS | Implemented (AZ-STG-003, 004) |
| Encryption at rest, customer-managed keys | Implemented (AZ-STG-008) |
| Soft delete, versioning, immutable storage | Implemented (AZ-STG-009, 010, 016) |
| Cross-tenant access | Implemented (AZ-STG-015, cross-tenant replication) |
| Diagnostic settings and logging | Implemented (AZ-STG-011) |
| Defender for Storage | Implemented (AZ-STG-012) |
| CORS, static website | Implemented (AZ-STG-013, 020) |

**Google Cloud Storage**

| Spec item | Status |
|---|---|
| allUsers and allAuthenticatedUsers in IAM and ACLs | Implemented (GCP-GCS-001, 003) |
| Uniform bucket-level access, public access prevention | Implemented (GCP-GCS-002, 004) |
| Cross-project and outside-organisation principals | Implemented (GCP-GCS-011, uses the `org_domains` option) |
| Service account and HMAC keys | Implemented: HMAC key age (GCP-GCS-012), service account keys and project roles (GCP-IAM-001, 003, 004) |
| Encryption and CMEK | Implemented (GCP-GCS-005) |
| Retention, soft delete, versioning, lifecycle | Implemented (GCP-GCS-006, 007) |
| Usage logs | Implemented (GCP-GCS-008); Cloud Audit Logs data access configuration is not yet read |
| Network exposure | Partial: CORS and website configuration (GCP-GCS-009, 010); VPC Service Controls not read |
| Signed URL risks | Not implemented (signed URLs cannot be enumerated) |

**Oracle Object Storage**

| Spec item | Status |
|---|---|
| Public buckets | Implemented (OCI-OS-001, 009) |
| Pre-authenticated requests | Implemented (OCI-OS-002: broad scope and long expiry) |
| Encryption and customer-managed keys | Implemented (OCI-OS-003) |
| Retention, versioning | Implemented (OCI-OS-004, 006) |
| Logging and events, Cloud Guard | Implemented (OCI-OS-005, 007, 008) |
| IAM policy weaknesses, cross-tenancy, network restrictions | Implemented in the IAM and network modules (OCI-IAM-001 to 006, OCI-NET-001, 002); cross-tenancy endorse/admit statements are not analysed |

## Discovery and external assessment

| Area | Implemented | Tested | Notes |
|---|---|---|---|
| Target parsing (URL, domain, IP, ARN, storage URL, bucket names) | Yes | unit tests | |
| DNS (A, AAAA, CNAME, NS, MX, TXT), reverse DNS | Yes | unit tests with fake resolver | falls back to DNS over HTTPS when the host has no resolver |
| Published IP ranges (AWS, GCP, Cloudflare, Oracle, DigitalOcean) | Yes | unit tests with fixtures | **Azure ranges are not downloaded automatically** (Microsoft publishes them behind a changing URL) |
| RDAP ownership lookup | Yes | unit tests | |
| One page load through the SSRF guard | Yes | unit tests and a live run | |
| Confidence grading and evidence | Yes | unit tests | edge-only evidence (CDN or WAF) is capped at medium |
| "Potential X infrastructure detected" prompt with the four choices | Yes | live smoke test | |
| External passive checks (TLS, HSTS, headers, cookies, banners) | Yes | unit tests | |
| External active checks (CORS reflection, short list of exposure paths) | Yes, opt-in per scope | unit tests | read-only GETs; response bodies are not stored |

## Docker

`docker-compose.yml` defines PostgreSQL 16, Redis 7, the API, a Celery worker,
the console and an nginx TLS proxy. What was verified in this environment:

- `docker compose config` validates.
- The console image builds with the shipped Dockerfile; its build runs the
  type check, unit tests and production build.
- **The whole stack ran**: all six containers started and passed their
  health checks, and an end-to-end script (`scripts/stack-smoke-test.py`)
  passed 19 of 19 checks through the TLS proxy: HTTP to HTTPS redirect, HSTS
  and CSP headers, generic login errors, Secure and HttpOnly cookies, MFA
  required before any work, CSRF refusal, MFA enrolment, a discovery job
  finished by the Celery worker, and session revocation on logout. Redis
  refused a client without its password, neither PostgreSQL nor Redis
  published a port, and no secret appeared in any container log or
  environment.
- **One gap:** the backend Dockerfile's `apt-get` step could not run here,
  because Debian's package mirror is not reachable from this environment. The
  stack above ran on a backend image built from the same Dockerfile with that
  one step left out (no Pango, no `tini`). So the `apt-get` step, PDF report
  rendering inside the container and `tini` as PID 1 are **not verified**.
  PDF rendering itself is tested outside Docker. Run `docker compose build`
  on a host that can reach Debian's mirror to close this gap.

## What to validate first with a real account

1. AWS: create the role from `docs/permissions/aws-*.json`, connect with
   AssumeRole, run the S3 module against a test bucket you configure on
   purpose (public ACL, no encryption, website on), and compare findings.
2. Azure: same with the custom role, against a test storage account with
   anonymous container access and HTTP allowed.
3. GCP: impersonation needs the worker host to have Application Default
   Credentials that may impersonate the target service account. Check this
   first; it is the most likely place for setup trouble.
4. OCI: API key connect, then a bucket with a broad pre-authenticated request.
5. Run the identity, network and service modules against an account with a
   few deliberate mistakes (an admin policy on a test user, SSH open to the
   internet, an unrotated key, a public snapshot) and compare the findings.
   The fakes used in the tests are shaped like the real API responses but are
   not the real APIs; look at the coverage page for any check recorded as an
   error and report it.
6. Check the permission templates are sufficient: any check that lacks a
   permission shows as **error** in the run's coverage, never as a pass.
