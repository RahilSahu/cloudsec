from __future__ import annotations

import json

from botocore.exceptions import ClientError

from ...core.plugin import (AuthError, AuthMethod, FieldSpec, Identity, ModuleSpec, ProviderPlugin, ScanContext)
from .session import AwsSession, build_session, error_code, is_denied

S3_READ_PERMS = [
    "s3:ListAllMyBuckets", "s3:GetBucketLocation", "s3:GetBucketAcl", "s3:GetBucketPolicy", "s3:GetBucketPolicyStatus",
    "s3:GetBucketPublicAccessBlock", "s3:GetAccountPublicAccessBlock", "s3:GetBucketOwnershipControls",
    "s3:GetEncryptionConfiguration", "s3:GetBucketVersioning", "s3:GetBucketObjectLockConfiguration",
    "s3:GetLifecycleConfiguration", "s3:GetReplicationConfiguration", "s3:GetBucketLogging", "s3:GetBucketWebsite",
    "s3:GetBucketCORS", "s3:GetBucketTagging", "s3:ListAccessPoints", "s3:GetAccessPoint", "s3:GetAccessPointPolicy",
    "s3:GetAccessPointPolicyStatus",
    "kms:DescribeKey", "kms:GetKeyRotationStatus", "kms:GetKeyPolicy",
    "cloudtrail:DescribeTrails", "cloudtrail:GetEventSelectors", "cloudtrail:GetTrailStatus",
    "guardduty:ListDetectors", "guardduty:GetDetector", "securityhub:DescribeHub",
    "config:DescribeConfigurationRecorderStatus", "logs:DescribeMetricFilters", "cloudwatch:DescribeAlarmsForMetric",
]

MODULES = [
    ModuleSpec("s3", "S3 security assessment",
               "Enumerates every in-scope bucket and evaluates Block Public Access, ACLs, bucket and access-point policies, "
               "cross-account trust, TLS enforcement, encryption and KMS keys, versioning, Object Lock, MFA Delete, lifecycle, "
               "replication, server access logging, CloudTrail data events, website hosting, CORS, GuardDuty, Config, "
               "Security Hub and CIS alarms. Read-only configuration calls only.", S3_READ_PERMS),
    ModuleSpec("s3_anonymous_verification", "S3 anonymous access verification",
               "Sends unsigned, read-only requests (ListObjectsV2 MaxKeys=1, HeadObject on one key, GetBucketAcl) to in-scope "
               "buckets to confirm public exposure. No writes. Object bodies are never downloaded.",
               [], opt_in="anonymous_verification",
               opt_in_reason="Makes unauthenticated requests to your buckets from the scanner's network. Requires the scope to allow anonymous verification."),
    ModuleSpec("s3_data_inspection", "S3 sensitive file indicators (key names only)",
               "Lists object key names (bounded, default 5,000 per bucket) and flags credentials, private keys, Terraform state, "
               "database dumps and backups by name. Object contents are never read.",
               ["s3:ListBucket"], opt_in="data_inspection",
               opt_in_reason="Needs s3:ListBucket, which reveals object names. Matched names are stored as evidence; nothing else is kept."),
    ModuleSpec("iam", "IAM security", "Root MFA, keys and recent use; user MFA; stale and unused keys; password policy; "
               "customer-managed and inline policies (user, group, role) with admin, wildcard or privilege-escalation rights; "
               "AdministratorAccess, PowerUserAccess and IAMFullAccess attachments; policies attached directly to users; "
               "unused roles; weak role trust policies.",
               ["iam:GenerateCredentialReport", "iam:GetCredentialReport", "iam:GetAccountSummary", "iam:ListUsers",
                "iam:ListGroups", "iam:ListRoles", "iam:GetRole", "iam:ListPolicies", "iam:GetPolicyVersion",
                "iam:ListEntitiesForPolicy", "iam:ListAttachedUserPolicies", "iam:ListAttachedRolePolicies",
                "iam:ListUserPolicies", "iam:GetUserPolicy", "iam:ListGroupPolicies", "iam:GetGroupPolicy",
                "iam:ListRolePolicies", "iam:GetRolePolicy", "iam:ListMFADevices", "iam:ListAccessKeys",
                "iam:GetAccessKeyLastUsed", "iam:GetAccountPasswordPolicy"], status="implemented"),
    ModuleSpec("ec2_network", "Network and compute exposure (EC2 / VPC)", "Security groups open to the internet on "
               "management and database ports, default security groups with rules, network ACLs open to SSH/RDP, VPC flow "
               "logs, IMDSv1, public AMIs, public EBS snapshots, unencrypted EBS volumes and default EBS encryption.",
               ["ec2:DescribeSecurityGroups", "ec2:DescribeInstances", "ec2:DescribeVolumes", "ec2:GetEbsEncryptionByDefault",
                "ec2:DescribeRegions", "ec2:DescribeNetworkAcls", "ec2:DescribeVpcs", "ec2:DescribeFlowLogs",
                "ec2:DescribeImages", "ec2:DescribeSnapshots", "ec2:DescribeSnapshotAttribute"], status="implemented"),
    ModuleSpec("rds", "RDS databases", "Public accessibility, storage encryption, backup retention, deletion protection, public snapshots.",
               ["rds:DescribeDBInstances", "rds:DescribeDBSnapshots", "rds:DescribeDBSnapshotAttributes"], status="implemented"),
    ModuleSpec("cloudtrail", "CloudTrail / logging baseline", "Multi-region trail, log file validation, KMS encryption, logging status.",
               ["cloudtrail:DescribeTrails", "cloudtrail:GetTrailStatus"], status="implemented"),
    ModuleSpec("kms", "KMS keys", "Customer-managed key rotation, key policies open to anyone or to external accounts, "
               "keys pending deletion.", ["kms:ListKeys", "kms:DescribeKey", "kms:GetKeyRotationStatus", "kms:GetKeyPolicy"],
               status="implemented"),
    ModuleSpec("lambda", "Lambda", "Deprecated runtimes, function URLs without authentication, function policies open to "
               "anyone or external accounts, secret-like environment variable names (values are discarded, never stored).",
               ["lambda:ListFunctions", "lambda:GetPolicy", "lambda:ListFunctionUrlConfigs", "lambda:GetFunctionUrlConfig"], status="implemented"),
    ModuleSpec("secrets", "Secrets Manager / SSM", "Secret rotation, unused secrets, public or cross-account secret policies, "
               "secret-like SSM parameters that are not SecureString, publicly shared SSM documents and the account's "
               "public-sharing setting. Secret and parameter values are never read.",
               ["secretsmanager:ListSecrets", "secretsmanager:GetResourcePolicy", "ssm:DescribeParameters",
                "ssm:ListDocuments", "ssm:DescribeDocumentPermission", "ssm:GetServiceSetting"], status="implemented"),
    ModuleSpec("eks_ecs_ecr", "Containers (EKS, ECS, ECR)", "EKS public API endpoints, audit logging and secrets encryption; "
               "privileged ECS containers, host networking, plain-text secret-like environment variables (names only); "
               "public ECR repositories, scan on push and tag immutability. Kubernetes objects inside clusters are not read.",
               ["eks:ListClusters", "eks:DescribeCluster", "ecs:ListTaskDefinitionFamilies", "ecs:DescribeTaskDefinition",
                "ecr:DescribeRepositories", "ecr:GetRepositoryPolicy", "ecr:GetRegistryScanningConfiguration"],
               status="implemented"),
    ModuleSpec("detection", "Detection and audit services", "GuardDuty, AWS Config, Security Hub and IAM Access Analyzer "
               "enabled per region; open high-severity GuardDuty findings; Access Analyzer external-access findings.",
               ["guardduty:ListDetectors", "guardduty:GetDetector", "guardduty:ListFindings", "guardduty:GetFindings",
                "config:DescribeConfigurationRecorderStatus", "securityhub:DescribeHub", "access-analyzer:ListAnalyzers",
                "access-analyzer:ListFindings"], status="implemented"),
    ModuleSpec("services", "Other exposed services", "SNS and SQS policies open to anyone, SQS encryption, OpenSearch "
               "public access and encryption, Redshift public access and encryption, ElastiCache encryption, EFS encryption, "
               "DynamoDB point-in-time recovery, load balancers serving plain HTTP or old TLS, API Gateway methods and routes "
               "without authorisation, expiring ACM certificates, CloudFront HTTP and old TLS.",
               ["sns:ListTopics", "sns:GetTopicAttributes", "sqs:ListQueues", "sqs:GetQueueAttributes",
                "es:ListDomainNames", "es:DescribeDomains", "redshift:DescribeClusters",
                "elasticache:DescribeReplicationGroups", "elasticfilesystem:DescribeFileSystems", "dynamodb:ListTables",
                "dynamodb:DescribeContinuousBackups", "elasticloadbalancing:DescribeLoadBalancers",
                "elasticloadbalancing:DescribeListeners", "apigateway:GET", "acm:ListCertificates",
                "acm:DescribeCertificate", "cloudfront:ListDistributions"], status="implemented"),
]

SCOPED_ACTIONS = {"apigateway:GET": ["arn:aws:apigateway:*::/restapis", "arn:aws:apigateway:*::/restapis/*",
                                     "arn:aws:apigateway:*::/apis", "arn:aws:apigateway:*::/apis/*"]}
NEVER_ALLOW = ["secretsmanager:GetSecretValue", "ssm:GetParameter", "ssm:GetParameters", "ssm:GetParametersByPath",
               "ssm:GetParameterHistory", "kms:Decrypt", "kms:GenerateDataKey", "ecr:BatchGetImage",
               "ecr:GetDownloadUrlForLayer", "lambda:GetFunction", "lambda:InvokeFunction", "dynamodb:GetItem",
               "dynamodb:Scan", "dynamodb:Query", "sqs:ReceiveMessage", "rds:DownloadDBLogFilePortion"]

SERVICE_RUNNERS = {"kms": "run_kms", "lambda": "run_lambda", "secrets": "run_secrets",
                   "eks_ecs_ecr": "run_containers", "detection": "run_detection", "services": "run_services"}

ROLE_HELP = ("Create a role in the target account using the trust policy and permissions policy shown on the next step. "
             "The platform assumes it with sts:AssumeRole and short-lived credentials (1 hour).")


class AwsPlugin(ProviderPlugin):
    id = "aws"
    name = "Amazon Web Services"
    tier = 1
    status = "partial"
    summary = ("S3 engine complete; IAM (managed and inline policies), network, EC2, RDS, CloudTrail, KMS, Lambda, secrets, "
               "containers, detection services and other exposed services implemented. Not validated against a live account.")

    def auth_methods(self) -> list[AuthMethod]:
        region = FieldSpec("region", "Home region", required=False, placeholder="us-east-1")
        return [
            AuthMethod("assume_role", "Cross-account IAM role (STS AssumeRole)", [
                FieldSpec("role_arn", "Role ARN", placeholder="arn:aws:iam::123456789012:role/CloudSecAudit"),
                FieldSpec("external_id", "External ID", required=False, secret=True,
                          help="Recommended. Must match the sts:ExternalId condition in the role's trust policy."),
                region,
                FieldSpec("source_access_key_id", "Source access key ID (optional)", required=False, secret=True,
                          help="Only if the platform host has no AWS identity of its own to assume from."),
                FieldSpec("source_secret_access_key", "Source secret access key (optional)", required=False, secret=True),
            ], preferred=True, short_lived=True, notes=ROLE_HELP),
            AuthMethod("access_keys", "Access keys (temporary STS keys preferred)", [
                FieldSpec("access_key_id", "Access key ID", secret=True, placeholder="ASIA…"),
                FieldSpec("secret_access_key", "Secret access key", secret=True),
                FieldSpec("session_token", "Session token", required=False, secret=True, multiline=True,
                          help="Supply for temporary (ASIA…) credentials."),
                region,
            ], short_lived=False, notes="Long-term AKIA keys work but are flagged; root user keys are refused."),
            AuthMethod("profile", "AWS CLI profile on the scanner host", [
                FieldSpec("profile_name", "Profile name"), region,
            ], notes="Only profiles on the operator's allow-list (CLOUDSEC_AWS_ALLOWED_PROFILES) are usable.", available=False),
        ]

    def modules(self) -> list[ModuleSpec]:
        return MODULES

    def connect(self, auth_method: str, values: dict) -> AwsSession:
        import os
        if auth_method == "profile":
            values = dict(values, _allowed_profiles=os.environ.get("CLOUDSEC_AWS_ALLOWED_PROFILES", ""))
            if not values["_allowed_profiles"]:
                raise AuthError("CLI profiles are disabled on this deployment")
        return build_session(auth_method, values)

    def verify(self, session: AwsSession) -> Identity:
        try:
            ident = session.client("sts").get_caller_identity()
        except ClientError as exc:
            raise AuthError(f"AWS rejected the credentials ({error_code(exc)})") from None
        except Exception as exc:  # noqa: BLE001
            raise AuthError(f"could not reach AWS STS ({type(exc).__name__})") from None
        arn = ident.get("Arn", "")
        if arn.endswith(":root"):
            raise AuthError("root user credentials are refused. Use a read-only IAM role instead.")
        warnings = []
        akid = session.boto.get_credentials().access_key if session.boto.get_credentials() else ""
        if akid.startswith("AKIA"):
            warnings.append("Long-term access keys in use. Prefer a cross-account role or temporary STS credentials.")
        session.account_id = ident["Account"]
        return Identity(account_ref=ident["Account"], principal=arn, details={"user_id_suffix": ident.get("UserId", "")[-6:]},
                        warnings=warnings)

    def check_permissions(self, session: AwsSession, module_ids: list[str]) -> dict:
        probes = {
            "s3": [("s3:ListAllMyBuckets", lambda: session.client("s3").list_buckets()),
                   ("s3:GetAccountPublicAccessBlock",
                    lambda: _ok_missing(lambda: session.client("s3control").get_public_access_block(AccountId=session.account_id),
                                        "NoSuchPublicAccessBlockConfiguration")),
                   ("cloudtrail:DescribeTrails", lambda: session.client("cloudtrail").describe_trails()),
                   ("guardduty:ListDetectors", lambda: session.client("guardduty").list_detectors())],
            "iam": [("iam:GetAccountSummary", lambda: session.client("iam").get_account_summary()),
                    ("iam:ListUsers", lambda: session.client("iam").list_users(MaxItems=1))],
            "ec2_network": [("ec2:DescribeSecurityGroups", lambda: session.client("ec2").describe_security_groups(MaxResults=5))],
            "rds": [("rds:DescribeDBInstances", lambda: session.client("rds").describe_db_instances(MaxRecords=20))],
            "cloudtrail": [("cloudtrail:DescribeTrails", lambda: session.client("cloudtrail").describe_trails())],
            "kms": [("kms:ListKeys", lambda: session.client("kms").list_keys(Limit=1))],
            "lambda": [("lambda:ListFunctions", lambda: session.client("lambda").list_functions(MaxItems=1))],
            "secrets": [("secretsmanager:ListSecrets", lambda: session.client("secretsmanager").list_secrets(MaxResults=1)),
                        ("ssm:DescribeParameters", lambda: session.client("ssm").describe_parameters(MaxResults=1))],
            "eks_ecs_ecr": [("eks:ListClusters", lambda: session.client("eks").list_clusters(maxResults=1)),
                            ("ecr:DescribeRepositories", lambda: session.client("ecr").describe_repositories(maxResults=1))],
            "detection": [("guardduty:ListDetectors", lambda: session.client("guardduty").list_detectors()),
                          ("config:DescribeConfigurationRecorderStatus",
                           lambda: session.client("config").describe_configuration_recorder_status())],
            "services": [("sns:ListTopics", lambda: session.client("sns").list_topics()),
                         ("sqs:ListQueues", lambda: session.client("sqs").list_queues(MaxResults=1))],
        }
        out = {}
        for mid in module_ids:
            granted, denied, errors = [], [], []
            for perm, fn in probes.get(mid, []):
                try:
                    fn()
                    granted.append(perm)
                except ClientError as exc:
                    (denied if is_denied(exc) else errors).append(f"{perm} ({error_code(exc)})")
                except Exception as exc:  # noqa: BLE001
                    errors.append(f"{perm} ({type(exc).__name__})")
            if mid not in probes:
                status = "not_probed"
            elif denied:
                status = "denied" if not granted else "partial"
            elif errors:
                status = "error"
            else:
                status = "granted"
            out[mid] = {"status": status, "granted": granted, "denied": denied, "errors": errors,
                        "note": "Probe covers representative calls; per-resource denials are reported as coverage gaps during the scan."}
        return out

    def permission_template(self, module_ids: list[str]) -> dict:
        actions = sorted({p for m in MODULES if m.id in module_ids for p in m.permissions} | {"sts:GetCallerIdentity"})
        scoped = [a for a in actions if a in SCOPED_ACTIONS]
        actions = [a for a in actions if a not in SCOPED_ACTIONS]
        policy = {"Version": "2012-10-17", "Statement": [
            {"Sid": "CloudSecReadOnlyAssessment", "Effect": "Allow", "Action": actions, "Resource": "*"},
            *[{"Sid": "CloudSecApiGatewayConfigOnly", "Effect": "Allow", "Action": [a], "Resource": SCOPED_ACTIONS[a]}
              for a in scoped],
            {"Sid": "NeverReadSecretValues", "Effect": "Deny", "Action": NEVER_ALLOW, "Resource": "*"},
            {"Sid": "NeverReadObjectData", "Effect": "Deny", "Action": ["s3:GetObject", "s3:GetObjectVersion"], "Resource": "*"}
            if "s3_anonymous_verification" not in module_ids else
            {"Sid": "NeverReadObjectDataAuthenticated", "Effect": "Deny", "Action": ["s3:GetObject", "s3:GetObjectVersion"], "Resource": "*"},
        ]}
        trust = {"Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Principal": {"AWS": "arn:aws:iam::<SCANNER_ACCOUNT_ID>:role/<SCANNER_ROLE>"},
            "Action": "sts:AssumeRole", "Condition": {"StringEquals": {"sts:ExternalId": "<EXTERNAL_ID>"}}}]}
        return {
            "provider": "aws",
            "documents": [
                {"name": "Permissions policy (attach to the audit role)", "format": "json", "content": json.dumps(policy, indent=2)},
                {"name": "Trust policy (cross-account role)", "format": "json", "content": json.dumps(trust, indent=2)},
            ],
            "notes": [
                "All actions are read-only (Get/List/Describe). The explicit Deny on s3:GetObject guarantees object contents cannot be read with these credentials.",
                "Alternative: attach the AWS managed SecurityAudit policy plus the Deny statement; it is broader than needed.",
                "s3:ListBucket is only included when 'S3 sensitive file indicators' is selected, because it reveals object names.",
                "Anonymous verification uses no credentials at all, so it needs no IAM permission.",
                "The NeverReadSecretValues statement denies every call that returns a secret value (Secrets Manager, SSM parameters, KMS decrypt, container image layers, Lambda code, API keys), so a mistake in the scanner cannot read them.",
                "lambda:ListFunctions and ecs:DescribeTaskDefinition return environment variables with their values; the scanner keeps the variable names only and discards the values in memory. Leave out the lambda and eks_ecs_ecr modules if that is not acceptable.",
                "apigateway:GET is limited to REST and HTTP API definitions, so API key values (/apikeys) are not readable.",
            ],
            "cli": [
                "aws iam create-role --role-name CloudSecAudit --assume-role-policy-document file://trust.json",
                "aws iam put-role-policy --role-name CloudSecAudit --policy-name CloudSecReadOnly --policy-document file://policy.json",
            ],
        }

    def run_module(self, session: AwsSession, module_id: str, ctx: ScanContext) -> None:
        if module_id == "s3":
            from .s3 import run_s3
            run_s3(session, ctx)
        elif module_id in ("s3_anonymous_verification", "s3_data_inspection"):
            return  # executed inside the s3 module (engine sets ctx.options)
        elif module_id == "iam":
            from .general import run_iam
            run_iam(session, ctx)
        elif module_id == "ec2_network":
            from .general import run_ec2_network
            run_ec2_network(session, ctx)
        elif module_id == "rds":
            from .general import run_rds
            run_rds(session, ctx)
        elif module_id == "cloudtrail":
            from .general import run_cloudtrail
            run_cloudtrail(session, ctx)
        elif module_id in SERVICE_RUNNERS:
            from . import services
            getattr(services, SERVICE_RUNNERS[module_id])(session, ctx)
        else:
            raise NotImplementedError(f"AWS module '{module_id}' is planned but not implemented")


def _ok_missing(fn, code):
    try:
        return fn()
    except ClientError as exc:
        if error_code(exc) == code:
            return None
        raise


PLUGIN = AwsPlugin()
