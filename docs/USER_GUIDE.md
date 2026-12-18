# User guide

This guide walks through the console from first sign-in to a report. Assess
only accounts and hosts you own or have written permission to test.

## Roles

| Role | Can |
|---|---|
| Viewer | Read dashboards, findings, history and reports |
| Assessor | Everything a viewer can, plus connect accounts, create scopes, run discovery and assessments, update findings, build reports |
| Admin | Everything, plus users, settings and the audit trail |

Every tenant sees only its own data.

## Signing in and MFA

1. Sign in with your email and password. Errors never say which of the two
   was wrong. Five wrong passwords lock the account for 15 minutes.
2. In production, MFA is required. The first time, the console shows a QR
   code: add it to an authenticator app and enter the 6-digit code. After
   that, each sign-in asks for a code.
3. Sessions last 8 hours. **Sign out** ends the session on the server too.

Change your password or MFA device under **Settings**.

## 1. Discovery (optional): what hosts this site?

**Asset Discovery** takes a URL, domain or IP and does passive lookups only:
DNS records, one ordinary page load, TLS certificate, and the providers'
published IP ranges. It suggests which cloud providers are involved, with a
confidence level and the evidence for it.

Discovery never proves ownership. A site on a shared CDN or host tells you
where it is served from, not whose account it is. Discovery also grants no
permission: to assess anything you still need a scope and credentials for an
account you are authorised to test.

## 2. Running an assessment: the 10-step wizard

**Multi-Cloud Assessment** walks you through ten steps:

1. **Target**: start from a discovery result or choose directly.
2. **Provider**: AWS, Azure, Google Cloud, Oracle Cloud, DigitalOcean or an
   S3-compatible provider. Planned providers are shown as planned and cannot
   be chosen.
3. **Read-only identity**: the console shows the least-privilege policy or
   role to create, and the commands to create it. The same templates are in
   `docs/permissions/`. Never use root or administrator keys; AWS root keys
   are refused.
4. **Credentials**: prefer short-lived options (AWS AssumeRole, GCP service
   account impersonation or workload identity, Azure managed identity). The
   secret fields are write-only: once saved, the console shows only the last
   four characters.
5. **Verify connection**: a read-only identity call (for example
   `sts:GetCallerIdentity`). Nothing is scanned yet.
6. **Scope**: which accounts, regions and resources are in, and which are
   excluded. A scope has an expiry date.
7. **Authorisation**: write who authorised the test and on what basis (at
   least 20 characters), and confirm you are authorised. The statement is
   stored with the scope and in the audit trail. This is also where you turn
   on the opt-in modules below; they are off by default.
8. **Modules**: choose what to run, for example S3, IAM, network, RDS,
   CloudTrail. Options here include your organisation's domains (used to
   tell your accounts from others in trust policies) and, for AWS, the
   maximum access key age (default 90 days) and the regions to scan. By
   default every region enabled in the account is scanned; an empty or
   unreadable region list falls back to the credential's region and is
   recorded as an error in the coverage report.
9. **Review**: everything that will run, against what.
10. **Launch**: the run is queued and you can follow it under **Scan History**.

### Opt-in modules

| Module | What it does | Why it is off by default |
|---|---|---|
| Anonymous verification | Sends unauthenticated requests (HEAD and list) to confirm that public access really works | It touches the resource from outside, as an attacker would |
| Sensitive file names | Lists object names (up to a limit you set) and flags names that look like secrets, backups or keys | It reads object names, though never object contents |
| Active external checks (External Attack Surface) | A CORS origin test and requests for six well-known exposure paths, read-only GETs | It sends requests a passive scan would not; bodies of exposed files are never stored |

No module downloads object contents, changes a resource, or uploads
anything.

### Reading a run

A run ends as **completed**, **completed with errors**, **failed** or
**cancelled**. Open it under **Scan History** to see coverage: every check
against every resource it evaluated, marked **pass**, **error** or
**skipped**, and the findings the run raised. A check the identity lacked
permission for is shown as **error**, never as a pass, so missing
permissions are visible. You can cancel a queued or running
run.

## 3. Findings

**Findings** and **Vulnerability Management** list every finding with
severity, provider, resource and status. Each finding shows the redacted
evidence the scanner collected, the impact, a remediation and references,
and a plain explanation. "Potential" findings are inferred from configuration
(for example a policy that allows public reads); "confirmed" ones were
verified.

Statuses:

| Status | Meaning |
|---|---|
| Open | New |
| Acknowledged | Someone has seen it |
| In progress | Being fixed |
| Retest required | Fixed, waiting for the next scan to confirm |
| Fixed | The next scan evaluated the check and it passed, or you closed it |
| Reopened | It was fixed and the scanner saw it again |
| Accepted risk | A decision not to fix; can be moved back to open |
| False positive | Not a real issue; can be moved back to open |

Assign an owner and a due date, and add comments. **Remediation Tracking**
shows what is overdue and who owns what. Every change is kept in the
finding's history.

**Fix first** and **Attack paths** under **Vulnerability Management** rank findings by how
they combine (for example a public bucket that also lacks logging), using
only what the scanner found.

## 4. External attack surface

**External Attack Surface** checks internet-facing hosts in an external
scope: TLS, redirects, security headers, cookies, software banners and
storage links in pages. Active checks run only if the scope's authorisation
allows them and you tick them for the run.

## 5. Reports

Under **Reports**, choose the findings (by run, provider, severity or
status), add your company name and logo (PNG or JPEG, under 300 KB) and
build an HTML or PDF report. Reports have 16 sections, from the executive
summary to per-severity findings and the conclusion. Each build is kept as a
version.

Reports never contain credentials, and never contain AI-written text: only
what the scanner recorded.

The optional **Executive narrative** under **Vulnerability Management** (if
your admin turned it on) is labelled as AI-assisted, is built only from redacted finding
summaries, and is not included in reports.

## 6. Ending an engagement

1. **Cloud Accounts** > the account > **Revoke**, then confirm. The stored secret is
   destroyed at once and any queued or running assessment for it is
   cancelled.
2. Delete or disable the key, role or service account at the provider too;
   the console reminds you. Revoking in CloudSec cannot do this for you.
3. Revoke the scope if the authorisation has ended.

Every credential use, connection, verification and revocation is in the
**Audit trail** (admins).

## Retesting

Run the same modules again after a fix. A finding is closed as **fixed**
only when the check read the resource again and found it clean; if the check
could not read it, the finding stays open and the coverage report shows the
error. A finding on a resource that was deleted is not closed automatically:
mark it fixed yourself. A fixed issue that comes back is **reopened**, with
its history kept.
