# Providers

## Connecting each cloud

Least-privilege templates for every provider are in
[permissions/](permissions/README.md), generated from the same code the
console shows. Select fewer modules in the wizard for a narrower template.

### AWS

| Method | When to use |
|---|---|
| **Cross-account role (AssumeRole)**, recommended | Create `CloudSecAudit` in the target account with the trust policy and permissions policy from `docs/permissions/aws-*.json`. Set an ExternalId. The worker needs a base identity allowed to call `sts:AssumeRole` on that role: the host's role, `CLOUDSEC_AWS_BASE_PROFILE`, or source keys entered with the account. Sessions last one hour. |
| Access keys | Temporary STS keys (with session token) preferred. Long-term `AKIA` keys work and are flagged. Root user keys are refused. |
| CLI profile on the scanner host | For a single-user install where the worker already has a profile. |

Regions are discovered with `ec2:DescribeRegions`; S3 buckets are listed once
and each bucket's own region is used.

Modules: `s3`, `iam`, `ec2_network`, `rds`, `cloudtrail`, `kms`, `lambda`,
`secrets`, `eks_ecs_ecr`, `detection` and `services`. The permissions policy
also carries a `Deny` statement for secret-reading actions
(`secretsmanager:GetSecretValue`, `ssm:GetParameter*`, `kms:Decrypt`,
`lambda:GetFunction`, `ecr:BatchGetImage` and others), so even if someone
attaches a broader policy to the same role later, the scanner role still
cannot read secret values. `apigateway:GET` is limited to the `/restapis` and
`/apis` paths so API key values are not readable.

### Azure

| Method | Notes |
|---|---|
| Service principal with certificate | Preferred over a secret. Paste the PEM (private key and certificate). |
| Service principal with client secret | Set a short expiry on the secret. |
| Managed identity | When the worker runs in Azure. |

Assign the custom role in `docs/permissions/azure-custom-role.json` at
subscription scope. It excludes `listKeys` and `regeneratekey`, so the
platform cannot obtain storage account keys. Container listing for the
opt-in modules needs **Storage Blob Data Reader** on the accounts in scope.

Modules: `blob`, `identity` (RBAC), `entra`, `network`, `keyvault`,
`compute`, `databases`, `appservice` and `defender`. The role also excludes
App Service `config/list` (app settings and connection strings), disk and
snapshot export, and Key Vault secret reads.

The `entra` module reads Microsoft Graph and needs these **application**
permissions with admin consent: `Directory.Read.All`, `Policy.Read.All`,
`AuditLog.Read.All`, `Application.Read.All`, `RoleManagement.Read.Directory`.
All are read-only. If you do not grant them, deselect the module, or leave it
and its checks are recorded as permission errors.

### Google Cloud

| Method | Notes |
|---|---|
| Service account impersonation, recommended | The worker's own Application Default Credentials must be allowed `iam.serviceAccounts.getAccessToken` on the target service account. Tokens last one hour. Check this first: it is the most likely setup problem. |
| Workload identity federation | Paste the credential configuration JSON (it contains no private key). |
| Service account key (JSON) | Works, flagged as long-lived. |

Grant the custom role in `docs/permissions/gcp-custom-role.json`. It has no
`storage.objects.get`. Set the run option `org_domains` (for example
`example.com`) so GCP-GCS-011 can tell outside principals from your own.

Modules: `gcs`, `iam`, `compute_network`, `cloudsql`, `kms` and `gke`. Enable
the APIs they read (Compute, Cloud SQL Admin, Cloud KMS, Kubernetes Engine,
IAM, Org Policy, Logging) or those checks are recorded as errors. The role
never includes `secretmanager.versions.access`, key creation, token minting,
decrypt or database connect permissions.

### Oracle Cloud

API signing key (tenancy, user, fingerprint, region, private key PEM) or
instance principal when the worker runs in OCI. Create the
`CloudSecAssessors` group and the policy statements in
`docs/permissions/oci-policy-statements.txt`.

Modules: `object_storage`, `iam` and `network`. All statements use the
`inspect` and `read` verbs only.

### DigitalOcean

A personal access token with **custom scopes**, read only:
`account:read, droplet:read, firewall:read, database:read, load_balancer:read`.
Set an expiry. Spaces buckets are assessed through the DigitalOcean Spaces
provider with a limited, read-only Spaces key.

### S3-compatible storage

DigitalOcean Spaces, Wasabi, Backblaze B2, Cloudflare R2, Linode/Akamai,
Vultr and any custom endpoint (for example MinIO). Use a read-only key
limited to the buckets in scope. The checks are the subset of S3 APIs these
services support: ACL, bucket policy, CORS, versioning, default encryption,
lifecycle, and the opt-in anonymous and file-name modules.

### Planned

IBM Cloud, Alibaba Cloud, Tencent Cloud, Cloudflare (account API), Hetzner
and OVHcloud are registered as **planned**. They appear in the console with
that label and cannot be connected. Discovery can still detect them.

## Adding a provider

1. Create `backend/app/providers/<id>/__init__.py` exporting `PLUGIN`, an
   instance of a subclass of `app.core.plugin.ProviderPlugin`. Set `id`,
   `name`, `status` (`partial` until it covers what the spec lists), and
   implement:
   - `auth_methods()`: `AuthMethod` objects with `FieldSpec` fields; mark
     secrets `secret=True` so they are sealed and masked.
   - `modules()`: `ModuleSpec` per module with its read-only permissions and
     `status="planned"` for anything not written yet.
   - `connect(auth_method, values)` returning a `ProviderSession`, and
     `verify(session)` returning an `Identity` whose `account_ref` matches
     what scopes name.
   - `permission_template(module_ids)`.
   - `run_module(session, module_id, ctx)`: call `ctx.throttle()` before
     each API call and `ctx.check_cancel()` between resources; call
     `ctx.in_scope(resource_type, name)` before assessing a resource; report
     with `ctx.add_asset`, `ctx.add_finding(FindingDraft(...))` and
     `ctx.record(check_id, resource_id, "pass" | "error" | "skipped", msg)`.
     Record **every** check outcome; coverage and the fixed/reopened logic
     depend on it.
2. Add it to `BUILTIN` in `app/core/registry.py`, or publish it as a package
   with an entry point in the `cloudsec.providers` group.
3. Add discovery signatures in `app/discovery/signatures.py` if the provider
   can be recognised from DNS, headers or IP ranges.
4. Write tests that run the real SDK against recorded-shape responses (see
   `tests/test_provider_runners.py`) and add the provider to
   [STATUS.md](STATUS.md) with its live-validation state.

Rules every plugin must follow: read-only API calls only; never read object
contents; never log raw responses that could hold credentials (use
`app.security.redact`); never mark a check passed when it errored.
