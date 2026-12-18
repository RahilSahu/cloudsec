# Check catalogue

Every check ID the scanners can report, grouped by provider. Titles with
"(verified)" come from the opt-in anonymous verification modules, which send
unsigned read-only requests; "opt-in" sensitive-file checks look at object
names only and never read contents.

A check that could not run (for example because a permission is missing) is
recorded as **error** in the run's coverage and is never counted as a pass.

## AWS (120)

| ID | Check |
|---|---|
| AWS-ACM-001 | ACM certificate is expired or expires within 30 days |
| AWS-APIGW-001 | API Gateway REST API has methods without authorisation |
| AWS-APIGW-002 | API Gateway HTTP API has routes without authorisation |
| AWS-CF-001 | CloudFront distribution allows plain HTTP |
| AWS-CF-002 | CloudFront distribution allows obsolete TLS |
| AWS-CT-001 | No multi-region CloudTrail trail is logging |
| AWS-CT-002 | CloudTrail trail is not logging |
| AWS-CT-003 | CloudTrail log file validation is disabled |
| AWS-CT-004 | CloudTrail logs are not encrypted with a KMS key |
| AWS-DDB-001 | DynamoDB point-in-time recovery is disabled |
| AWS-DET-001 | GuardDuty is not enabled |
| AWS-DET-002 | AWS Config is not recording |
| AWS-DET-003 | Security Hub is not enabled |
| AWS-DET-004 | IAM Access Analyzer is not enabled |
| AWS-DET-005 | IAM Access Analyzer reports access from outside the account |
| AWS-DET-006 | GuardDuty has open high-severity findings |
| AWS-EC2-001 | Security group allows all traffic, or management/database ports, from the internet |
| AWS-EC2-002 | Default security group allows traffic |
| AWS-EC2-003 | Network ACL allows internet ingress to management ports |
| AWS-EC2-010 | EC2 instance allows IMDSv1 |
| AWS-EC2-020 | EBS volume is not encrypted |
| AWS-EC2-021 | EBS encryption by default is disabled |
| AWS-EC2-030 | VPC flow logs are not enabled |
| AWS-EC2-040 | AMI is public |
| AWS-EC2-041 | EBS snapshot is public |
| AWS-ECC-001 | ElastiCache replication group has no in-transit encryption |
| AWS-ECC-002 | ElastiCache replication group has no at-rest encryption |
| AWS-ECR-001 | ECR repository policy allows any principal |
| AWS-ECR-002 | ECR image scanning on push is disabled |
| AWS-ECR-003 | ECR image tags are mutable |
| AWS-ECS-001 | ECS task definition runs a privileged container |
| AWS-ECS-002 | ECS task definition puts secret-like values in plain environment variables |
| AWS-ECS-003 | ECS task definition uses the host network or PID namespace |
| AWS-EFS-001 | EFS file system is not encrypted |
| AWS-EKS-001 | EKS API endpoint is open to the internet |
| AWS-EKS-002 | EKS control-plane audit logging is disabled |
| AWS-EKS-003 | EKS secrets are not encrypted with a KMS key |
| AWS-ELB-001 | Internet-facing load balancer accepts plain HTTP without redirect |
| AWS-ELB-002 | Load balancer HTTPS listener allows TLS 1.0 or 1.1 |
| AWS-IAM-001 | Root user does not have MFA enabled |
| AWS-IAM-002 | Root user has active access keys |
| AWS-IAM-003 | IAM user with console password has no MFA |
| AWS-IAM-004 | IAM access key not rotated in over 90 days |
| AWS-IAM-005 | Active IAM access key unused for over 90 days |
| AWS-IAM-006 | Dormant IAM user with console access |
| AWS-IAM-007 | No IAM account password policy |
| AWS-IAM-008 | Root user was used recently |
| AWS-IAM-010 | IAM role can be assumed by any AWS principal |
| AWS-IAM-011 | IAM role trusts an external account without an ExternalId |
| AWS-IAM-012 | IAM role unused for over 90 days |
| AWS-IAM-020 | Customer-managed policy grants full administrator access |
| AWS-IAM-021 | Customer-managed policy grants service-wide wildcard actions on all resources |
| AWS-IAM-022 | Policy enables IAM privilege escalation |
| AWS-IAM-023 | Principal has a broad AWS-managed policy attached |
| AWS-IAM-024 | IAM user has policies attached directly |
| AWS-IAM-025 | Inline policy grants full administrator access |
| AWS-IAM-026 | Inline policy grants service-wide wildcard actions on all resources |
| AWS-IAM-027 | Inline policy enables IAM privilege escalation |
| AWS-IAM-028 | Password policy does not prevent reuse or allows long expiry |
| AWS-KMS-001 | Customer-managed KMS key rotation is disabled |
| AWS-KMS-002 | KMS key policy allows any principal |
| AWS-KMS-003 | KMS key policy grants access to an external account |
| AWS-KMS-004 | KMS key is scheduled for deletion |
| AWS-LMB-001 | Lambda function uses a deprecated runtime |
| AWS-LMB-002 | Lambda environment variable names suggest plaintext secrets |
| AWS-LMB-003 | Lambda function policy allows any principal |
| AWS-LMB-004 | Lambda function URL has no authentication |
| AWS-LMB-005 | Lambda function policy grants access to an external account |
| AWS-OS-001 | OpenSearch domain is reachable from the internet with an open access policy |
| AWS-OS-002 | OpenSearch domain is not encrypted at rest |
| AWS-OS-003 | OpenSearch domain does not require HTTPS |
| AWS-RDS-001 | RDS instance is publicly accessible |
| AWS-RDS-002 | RDS storage is not encrypted |
| AWS-RDS-003 | RDS automated backups are disabled |
| AWS-RDS-004 | RDS deletion protection is disabled |
| AWS-RDS-005 | RDS snapshot is public |
| AWS-RS-001 | Redshift cluster is publicly accessible |
| AWS-RS-002 | Redshift cluster is not encrypted |
| AWS-S3-001 | S3 account-level Block Public Access is not fully enabled |
| AWS-S3-002 | S3 Block Public Access is not fully enabled on bucket |
| AWS-S3-003 | S3 bucket ACL grants access to all users |
| AWS-S3-004 | S3 bucket policy allows public (anonymous) access |
| AWS-S3-005 | S3 bucket policy grants read or write access to an external account |
| AWS-S3-006 | S3 bucket policy grants wildcard actions |
| AWS-S3-007 | S3 bucket does not enforce encryption in transit (TLS) |
| AWS-S3-008 | S3 bucket has no default encryption configuration |
| AWS-S3-010 | S3 bucket uses the AWS managed KMS key, or its customer-managed key has rotation off |
| AWS-S3-011 | KMS key protecting S3 bucket allows any principal |
| AWS-S3-012 | S3 bucket versioning is not enabled |
| AWS-S3-013 | S3 MFA Delete is not enabled |
| AWS-S3-014 | S3 Object Lock is not enabled |
| AWS-S3-015 | S3 bucket has no lifecycle configuration |
| AWS-S3-016 | S3 bucket has no recovery copy (no versioning, no replication) |
| AWS-S3-017 | S3 server access logging is disabled |
| AWS-S3-018 | CloudTrail does not record S3 data events for bucket |
| AWS-S3-019 | S3 ACLs are enabled (Object Ownership not set to BucketOwnerEnforced) |
| AWS-S3-020 | S3 bucket ACL grants access to another AWS account |
| AWS-S3-021 | S3 static website hosting is enabled on a public bucket |
| AWS-S3-022 | S3 CORS allows write methods from any origin |
| AWS-S3-023 | S3 access point is public |
| AWS-S3-024 | S3 bucket policy grants an AWS service access without source conditions |
| AWS-S3-025 | S3 bucket access is not restricted by network or organisation |
| AWS-S3-026 | GuardDuty S3 Protection is not enabled |
| AWS-S3-027 | AWS Security Hub is not enabled |
| AWS-S3-028 | AWS Config is not recording |
| AWS-S3-029 | No CloudWatch alarm for S3 bucket policy changes |
| AWS-S3-030 | Anonymous users can list objects in S3 bucket (verified) |
| AWS-S3-031 | Anonymous users can read objects in S3 bucket (verified) |
| AWS-S3-032 | Anonymous users can read the S3 bucket ACL (verified) |
| AWS-S3-040 | Sensitive-looking files in a publicly readable bucket (opt-in, key names only) |
| AWS-SEC-001 | Secrets Manager secret has rotation disabled |
| AWS-SEC-002 | Secrets Manager resource policy allows any principal |
| AWS-SEC-003 | Secrets Manager resource policy grants access to an external account |
| AWS-SEC-004 | Secrets Manager secret not accessed for over 90 days |
| AWS-SNS-001 | SNS topic policy allows any principal |
| AWS-SQS-001 | SQS queue policy allows any principal |
| AWS-SQS-002 | SQS queue is not encrypted at rest |
| AWS-SSM-001 | SSM parameter with a secret-like name is not a SecureString |
| AWS-SSM-002 | SSM document is shared publicly |
| AWS-SSM-003 | Public sharing of SSM documents is not blocked |

## Azure Blob Storage (20)

| ID | Check |
|---|---|
| AZ-STG-001 | Storage account allows anonymous blob access |
| AZ-STG-002 | Blob container allows anonymous read or list of blobs |
| AZ-STG-003 | Storage account accepts unencrypted HTTP requests |
| AZ-STG-004 | Storage account allows TLS versions older than 1.2 |
| AZ-STG-005 | Shared Key (account key / SAS) authorisation is allowed |
| AZ-STG-006 | Storage account is reachable from all networks |
| AZ-STG-007 | Storage account has no private endpoint |
| AZ-STG-008 | Storage account encryption uses Microsoft-managed keys |
| AZ-STG-009 | Blob soft delete is disabled |
| AZ-STG-010 | Blob versioning is disabled |
| AZ-STG-011 | Blob read/write/delete logging is not configured |
| AZ-STG-012 | Microsoft Defender for Storage is not enabled |
| AZ-STG-013 | Blob CORS allows any origin to send write requests |
| AZ-STG-014 | Account key rotation / SAS expiry policy not enforced |
| AZ-STG-015 | Cross-tenant object replication is allowed |
| AZ-STG-016 | No immutable (WORM) storage configured |
| AZ-STG-017 | Anonymous users can list blobs in container (verified) |
| AZ-STG-018 | Anonymous users can read blobs in container (verified) |
| AZ-STG-019 | Sensitive-looking files in a blob container (opt-in, names only) |
| AZ-STG-020 | Static website hosting is enabled |

## Azure: RBAC, Entra ID, network, Key Vault, VMs, databases, App Service, Defender (39)

Severity is the default; some checks raise or lower it from what they see (for example an exposed port that is attached, or a consumer Google account).

| ID | Check | Default severity |
|---|---|---|
| AZ-APP-001 | App Service accepts plain HTTP | medium |
| AZ-APP-002 | App Service allows TLS below 1.2 | medium |
| AZ-APP-003 | App Service allows FTP (unencrypted) deployment | medium |
| AZ-APP-004 | App Service remote debugging is enabled | medium |
| AZ-DB-001 | PostgreSQL/MySQL flexible server firewall allows the whole internet | critical |
| AZ-DEF-001 | Defender for Cloud plans are on the free tier | medium |
| AZ-DEF-002 | No security contact for Defender for Cloud alerts | low |
| AZ-ENT-001 | Number of Global Administrators is outside the recommended range | medium |
| AZ-ENT-002 | MFA is not enforced by security defaults or Conditional Access | high |
| AZ-ENT-003 | Users have no MFA method registered | high |
| AZ-ENT-004 | Application has a long-lived or expired client secret | medium |
| AZ-ENT-005 | Application has high-privilege Microsoft Graph permissions | high |
| AZ-ENT-006 | Guest user holds a privileged directory role | high |
| AZ-ENT-007 | Tenant lets any user register applications or invite guests | low |
| AZ-IAM-001 | Too many Owners on the subscription | medium |
| AZ-IAM-002 | Service principal or managed identity has a privileged role on the subscription | high |
| AZ-IAM-003 | Custom role grants all actions | high |
| AZ-IAM-004 | Classic subscription administrators exist | medium |
| AZ-IAM-005 | User Access Administrator assigned on the subscription | high |
| AZ-KV-001 | Key Vault soft delete is disabled | medium |
| AZ-KV-002 | Key Vault purge protection is disabled | medium |
| AZ-KV-003 | Key Vault accepts connections from all networks | medium |
| AZ-KV-004 | Key Vault uses access policies instead of Azure RBAC | low |
| AZ-KV-005 | Key Vault access policy grants full or purge permissions | medium |
| AZ-KV-006 | Key Vault audit logging is not enabled | low |
| AZ-LOG-001 | Subscription activity log is not exported | medium |
| AZ-NET-001 | NSG allows internet access to management or database ports | high |
| AZ-NET-002 | NSG traffic is not covered by flow logs | low |
| AZ-NET-003 | Public IP on a network interface with no NSG | high |
| AZ-SQL-001 | SQL server firewall allows the whole internet | critical |
| AZ-SQL-002 | SQL server allows access from all Azure services | medium |
| AZ-SQL-003 | SQL server auditing is disabled | medium |
| AZ-SQL-004 | SQL database transparent data encryption is disabled | medium |
| AZ-SQL-005 | SQL server has no Entra ID administrator | low |
| AZ-SQL-006 | SQL server allows TLS below 1.2 | medium |
| AZ-VM-001 | Linux VM allows password authentication | medium |
| AZ-VM-002 | VM managed identity has a privileged role on the subscription | high |
| AZ-VM-003 | Managed disk can be exported from any network | medium |
| AZ-VM-004 | VM encryption at host is not enabled | low |

## Google Cloud Storage (15)

| ID | Check |
|---|---|
| GCP-GCS-001 | Bucket IAM grants access to allUsers or allAuthenticatedUsers |
| GCP-GCS-002 | Uniform bucket-level access is disabled (object ACLs in use) |
| GCP-GCS-003 | Bucket or object ACL grants public access (or is blocked by public access prevention) |
| GCP-GCS-004 | Public access prevention is not enforced on bucket |
| GCP-GCS-005 | Bucket uses Google-managed encryption keys |
| GCP-GCS-006 | Object versioning is disabled |
| GCP-GCS-007 | Soft delete and retention are both disabled |
| GCP-GCS-008 | Usage and storage logs are not configured |
| GCP-GCS-009 | Bucket CORS allows any origin to send write requests |
| GCP-GCS-010 | Bucket is configured as a static website |
| GCP-GCS-011 | Bucket grants access to principals outside your organisation's domains |
| GCP-GCS-012 | Old active Cloud Storage HMAC keys |
| GCP-GCS-013 | Anonymous users can list objects in bucket (verified) |
| GCP-GCS-014 | Anonymous users can read objects in bucket (verified) |
| GCP-GCS-015 | Sensitive-looking files in a publicly readable bucket (opt-in, names only) |

## Google Cloud: project IAM, VPC and Compute Engine, Cloud SQL, KMS, GKE (24)

Severity is the default; some checks raise or lower it from what they see (for example an exposed port that is attached, or a consumer Google account).

| ID | Check | Default severity |
|---|---|---|
| GCP-CE-001 | Instance runs as the default compute service account with full API scope | high |
| GCP-CE-002 | Serial port access is enabled on an instance | medium |
| GCP-CE-003 | OS Login is not enforced | low |
| GCP-CE-004 | Instance has a public IP and Shielded VM secure boot off | low |
| GCP-CE-005 | Instance can forward IP packets | low |
| GCP-GKE-001 | GKE control plane is reachable from any address | high |
| GCP-GKE-002 | GKE legacy ABAC is enabled | high |
| GCP-GKE-003 | GKE node pool uses the default compute service account | medium |
| GCP-GKE-004 | GKE Workload Identity is not enabled | medium |
| GCP-IAM-001 | Service account holds Owner or Editor on the project | high |
| GCP-IAM-002 | Project IAM grants a role to allUsers or allAuthenticatedUsers | critical |
| GCP-IAM-003 | User-managed service account key exists | medium |
| GCP-IAM-004 | Project-wide permission to act as any service account | medium |
| GCP-IAM-005 | Basic Owner or Editor role granted to a user or group | medium |
| GCP-KMS-001 | Cloud KMS key is not rotated within 90 days | low |
| GCP-KMS-002 | Cloud KMS key IAM grants access to allUsers or allAuthenticatedUsers | critical |
| GCP-LOG-001 | No log sink exports the project's logs | low |
| GCP-NET-001 | Firewall rule allows internet access to management or database ports | high |
| GCP-NET-002 | The default VPC network exists | low |
| GCP-NET-003 | Subnet has VPC flow logs disabled | low |
| GCP-ORG-001 | Service account key creation is not blocked by organisation policy | low |
| GCP-SQL-001 | Cloud SQL instance accepts connections from any IP | critical |
| GCP-SQL-002 | Cloud SQL instance does not require TLS | medium |
| GCP-SQL-003 | Cloud SQL automated backups are disabled | medium |

## Oracle Object Storage (10)

| ID | Check |
|---|---|
| OCI-OS-001 | Bucket is public (objects readable or listable by anyone) |
| OCI-OS-002 | Broad or long-lived pre-authenticated requests on bucket |
| OCI-OS-003 | Bucket is encrypted with an Oracle-managed key |
| OCI-OS-004 | Object versioning is not enabled |
| OCI-OS-005 | Object events are not emitted |
| OCI-OS-006 | No retention rules on bucket |
| OCI-OS-007 | Object Storage read/write service logs are not enabled for bucket |
| OCI-OS-008 | Cloud Guard is not enabled for the tenancy |
| OCI-OS-009 | Anonymous users can list objects in bucket (verified) |
| OCI-OS-010 | Sensitive-looking files in a public bucket (opt-in, names only) |

## Oracle Cloud: IAM, network, instance metadata (9)

Severity is the default; some checks raise or lower it from what they see (for example an exposed port that is attached, or a consumer Google account).

| ID | Check | Default severity |
|---|---|---|
| OCI-CMP-001 | Instance allows the legacy (v1) metadata endpoint | medium |
| OCI-IAM-001 | Policy grants tenancy-wide 'manage all-resources' outside the Administrators group | high |
| OCI-IAM-002 | Policy statement applies to any-user or any-group | high |
| OCI-IAM-003 | Dynamic group can manage resources tenancy-wide | high |
| OCI-IAM-004 | Console user has no MFA | medium |
| OCI-IAM-005 | API signing key or customer secret key is older than 90 days | medium |
| OCI-IAM-006 | Password policy is weaker than recommended | low |
| OCI-NET-001 | Security list allows internet access to management or database ports | high |
| OCI-NET-002 | Network security group allows internet access to management or database ports | high |

## S3-compatible storage (Spaces, Wasabi, B2, R2, Linode, Vultr, MinIO) (8)

| ID | Check |
|---|---|
| S3C-001 | Bucket ACL grants public access |
| S3C-002 | Bucket policy allows anonymous access |
| S3C-003 | Bucket CORS allows any origin to send write requests |
| S3C-004 | Bucket versioning is not enabled |
| S3C-005 | No default server-side encryption configured |
| S3C-006 | No lifecycle rules on bucket |
| S3C-010 | Anonymous users can list objects in bucket (verified) |
| S3C-011 | Sensitive-looking files in a public bucket (opt-in, names only) |

## DigitalOcean (3)

| ID | Check |
|---|---|
| DO-DB-001 | Managed database accepts connections from any IP |
| DO-NET-001 | Cloud firewall allows internet access to sensitive ports |
| DO-NET-002 | Droplet with a public IP has no cloud firewall |

## External (internet-facing hosts) (11)

| ID | Check |
|---|---|
| EXT-COOKIE-001 | Cookies lack Secure, HttpOnly or SameSite |
| EXT-CORS-001 | CORS reflects arbitrary origins (active, opt-in) |
| EXT-EXP-xxxxxx | Well-known file exposed, such as `.git/config` or `.env` (active, opt-in; one ID per path; bodies are not stored) |
| EXT-HDR-001 | HSTS missing or too short |
| EXT-HDR-002 | Content-Security-Policy missing |
| EXT-HDR-003 | X-Content-Type-Options: nosniff missing |
| EXT-HDR-004 | Clickjacking protection missing |
| EXT-HDR-005 | Server discloses software versions |
| EXT-HTTP-001 | Host serves content over plain HTTP |
| EXT-TLS-001 | TLS certificate is not trusted |
| EXT-TLS-002 | TLS certificate expires soon |
| EXT-TLS-003 | Obsolete TLS version negotiated |

Total: 259 check IDs.

## What is not checked, and why

No scanner can promise to find every weakness. These gaps are known and are
listed here so that a clean report is never read as "nothing is wrong".

**Not possible with read-only access (by design, the scanner never asks for these rights)**

- Secret values: Secrets Manager / SSM SecureString values, Key Vault secrets, keys
  and certificates, GCP Secret Manager payloads, OCI Vault secrets. The AWS
  template explicitly denies `secretsmanager:GetSecretValue`, `ssm:GetParameter*`,
  `kms:Decrypt` and similar; the Azure role denies `listKeys`, App Service
  `config/list` and disk export. Lambda and ECS environment variable *values*
  are discarded as soon as they are read; only the names are checked.
- Key Vault data plane: key and secret expiry dates need a Key Vault data role,
  which the scanner does not request.
- Inside workloads: operating-system patch levels, software CVEs inside VMs or
  container images (only ECR "scan on push" settings and GuardDuty findings are
  read), and Kubernetes in-cluster RBAC, pod security and network policies.
  Those need agents or in-cluster credentials.
- Proving exploitability: findings marked "potential" (for example an open port
  in a firewall rule) are configuration evidence. CloudSec does not connect to
  databases, try passwords, or exploit anything. Active tests are limited to the
  opt-in external checks and anonymous read verification.

**Needs extra consent**

- Entra ID checks need read-only Microsoft Graph application permissions with
  admin consent. Without them every Entra check is recorded as a permission
  error, not as a pass.
- Organisation-level controls: AWS Organizations SCPs, Azure management-group
  policy, GCP organisation IAM and folder-level policies are not assessed; the
  scan is per account, subscription, project or tenancy. The GCP check for
  service-account key creation reads the *effective* policy for the project only.

**Not implemented yet**

- AWS: Bedrock/SageMaker, Step Functions, Glue, Cognito, Route 53 (dangling
  DNS), WAF coverage, backup vaults, Organizations.
- Azure: AKS, Cosmos DB, Storage queues/tables/files, Azure Policy compliance,
  PIM eligibility, Conditional Access policy quality beyond "MFA for all".
- Google Cloud: Cloud Run/Functions, BigQuery dataset IAM, Pub/Sub, Secret
  Manager IAM, VPC Service Controls, Security Command Center findings.
- Oracle Cloud: Vault key rotation, Autonomous Database network access, load
  balancer TLS, Identity Domain sign-on policies.
- DigitalOcean and the S3-compatible providers: storage and basic network only.

**Validation status**

Every check above is tested against moto (AWS) or fakes that return the real
API response shapes (Azure, Google Cloud, Oracle Cloud). None has been run
against a live cloud account yet. API differences between the fakes and the
real services are likely to show up the first time a live account is scanned;
each such call is recorded as an error in the coverage report rather than
being skipped silently.
