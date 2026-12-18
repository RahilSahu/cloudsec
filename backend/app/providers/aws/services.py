"""More AWS checks: wider IAM, KMS, Lambda, Secrets Manager / SSM, containers,
detection services, extra EC2 checks and other commonly exposed services.

Every call here is a read-only Get/List/Describe. Calls that would return
secret material are never made: no secretsmanager:GetSecretValue, no
ssm:GetParameter(s), no ecr:BatchGetImage. Two list calls (lambda:ListFunctions
and ecs:DescribeTaskDefinition) return environment variables with their
values; this module keeps the variable *names* only and drops the values
before anything is recorded.
"""
from __future__ import annotations

import json
import re
from datetime import datetime, timezone
from typing import Any, Callable
from urllib.parse import unquote

from ...core.checkspec import CheckSpec, emit, passed
from ...core.plugin import AssetRecord, ScanContext, Severity as S, Validation as V
from .general import _days_since, _regions, for_each_region
from .policy import parse_policy
from .s3 import UNKNOWN, Collector
from .session import AwsSession

MAX_ITEMS = 500  # per list in one region; more is recorded as a coverage note

SECRET_NAME_RE = re.compile(
    r"(pass(word|wd)?|secret|token|api[_-]?key|apikey|private[_-]?key|credential|access[_-]?key|auth[_-]?key|"
    r"conn(ection)?[_-]?str(ing)?|database[_-]?url|db[_-]?url|dsn|signing[_-]?key|client[_-]?secret)", re.I)
SAFE_SUFFIX = ("_arn", "_name", "_id", "_path", "_param", "_parameter", "_region", "_ttl", "_expiry", "_length",
               "_file", "_header", "_secret_id", "_ref")

DEPRECATED_LAMBDA = {
    "nodejs", "nodejs4.3", "nodejs4.3-edge", "nodejs6.10", "nodejs8.10", "nodejs10.x", "nodejs12.x", "nodejs14.x",
    "nodejs16.x", "nodejs18.x", "python2.7", "python3.6", "python3.7", "python3.8", "python3.9", "ruby2.5", "ruby2.7",
    "java8", "dotnetcore1.0", "dotnetcore2.0", "dotnetcore2.1", "dotnetcore3.1", "dotnet5.0", "dotnet6", "dotnet7",
    "go1.x", "provided",
}
WEAK_ELB_POLICIES = {"ELBSecurityPolicy-2015-05", "ELBSecurityPolicy-2016-08", "ELBSecurityPolicy-FS-2018-06",
                     "ELBSecurityPolicy-TLS-1-0-2015-04", "ELBSecurityPolicy-TLS-1-1-2017-01",
                     "ELBSecurityPolicy-FS-1-1-2019-08"}
ADMIN_MANAGED = {"arn:aws:iam::aws:policy/AdministratorAccess": "AdministratorAccess",
                 "arn:aws:iam::aws:policy/IAMFullAccess": "IAMFullAccess",
                 "arn:aws:iam::aws:policy/PowerUserAccess": "PowerUserAccess"}


def _ref(path: str) -> tuple[str, ...]:
    return (f"https://docs.aws.amazon.com/{path}",)


def C(title, sev, val, cat, cwe, impact, fix, ref) -> CheckSpec:
    return CheckSpec(title, sev, val, cat, cwe, impact, fix, _ref(ref))


CHECKS: dict[str, CheckSpec] = {
    # IAM (wider)
    "AWS-IAM-008": C("Root user was used recently", S.MEDIUM, V.CONFIRMED, "identity", "CWE-250",
                     "Day-to-day use of the root user means its credentials are exposed often and its actions cannot be limited.",
                     "Use IAM Identity Center or roles for daily work; keep root for the few tasks that need it.",
                     "IAM/latest/UserGuide/id_root-user.html"),
    "AWS-IAM-012": C("IAM role unused for over 90 days", S.LOW, V.CONFIRMED, "identity", "CWE-262",
                     "Unused roles keep their permissions and trust, widening the attack surface for no business value.",
                     "Delete the role, or remove its policies, after confirming no workload needs it.",
                     "IAM/latest/UserGuide/id_roles_manage_delete.html"),
    "AWS-IAM-023": C("Principal has a broad AWS-managed policy attached", S.MEDIUM, V.CONFIRMED, "identity", "CWE-250",
                     "AdministratorAccess, PowerUserAccess or IAMFullAccess give far more than most workloads need; IAMFullAccess alone lets the holder grant itself admin.",
                     "Replace with least-privilege policies; keep admin to a small, MFA-protected break-glass group.",
                     "IAM/latest/UserGuide/best-practices.html#grant-least-privilege"),
    "AWS-IAM-024": C("IAM user has policies attached directly", S.LOW, V.CONFIRMED, "identity", "CWE-284",
                     "Per-user permissions are hard to review and tend to drift from role-based access.",
                     "Grant permissions through groups or roles instead of directly to users.",
                     "IAM/latest/UserGuide/id_groups.html"),
    "AWS-IAM-025": C("Inline policy grants full administrator access", S.HIGH, V.CONFIRMED, "identity", "CWE-250",
                     "The user, group or role can do anything in the account, and inline policies are easy to overlook in reviews.",
                     "Remove the inline policy and grant scoped permissions through a managed policy.",
                     "IAM/latest/UserGuide/access_policies_managed-vs-inline.html"),
    "AWS-IAM-026": C("Inline policy grants service-wide wildcard actions on all resources", S.MEDIUM, V.POTENTIAL, "identity",
                     "CWE-732", "The principal receives destructive and permission-management actions it likely does not need.",
                     "List the actions the workload needs and scope them to its resources.",
                     "IAM/latest/UserGuide/access-analyzer-policy-generation.html"),
    "AWS-IAM-027": C("Inline policy enables IAM privilege escalation", S.HIGH, V.POTENTIAL, "identity", "CWE-269",
                     "The principal can raise its own privileges, for example by attaching AdministratorAccess to itself or passing a privileged role to new compute.",
                     "Remove the escalation actions or scope them to named resources; limit iam:PassRole with iam:PassedToService.",
                     "IAM/latest/UserGuide/id_roles_use_passrole.html"),
    "AWS-IAM-028": C("Password policy does not prevent reuse or allows long expiry", S.LOW, V.CONFIRMED, "identity", "CWE-521",
                     "Users can return to a previously leaked password.",
                     "Set PasswordReusePrevention to 24, or move humans to IAM Identity Center with MFA.",
                     "IAM/latest/UserGuide/id_credentials_passwords_account-policy.html"),
    # KMS
    "AWS-KMS-001": C("Customer-managed KMS key rotation is disabled", S.MEDIUM, V.CONFIRMED, "encryption", "CWE-320",
                     "A compromised key version stays valid for all data encrypted with it.",
                     "Enable automatic rotation (aws kms enable-key-rotation).",
                     "kms/latest/developerguide/rotate-keys.html"),
    "AWS-KMS-002": C("KMS key policy allows any principal", S.CRITICAL, V.POTENTIAL, "encryption", "CWE-284",
                     "Anyone with an AWS account may be able to use or manage the key, and so decrypt the data it protects.",
                     "Restrict the key policy to named principals or add aws:PrincipalOrgID / kms:CallerAccount conditions.",
                     "kms/latest/developerguide/key-policies.html"),
    "AWS-KMS-003": C("KMS key policy grants access to an external account", S.MEDIUM, V.POTENTIAL, "encryption", "CWE-284",
                     "Another AWS account can use the key; if that account is compromised, so is the data.",
                     "Confirm the external account is expected and limit it to the actions it needs.",
                     "kms/latest/developerguide/key-policy-modifying-external-accounts.html"),
    "AWS-KMS-004": C("KMS key is scheduled for deletion", S.LOW, V.CONFIRMED, "encryption", "CWE-404",
                     "Data encrypted with the key becomes permanently unreadable once the key is deleted.",
                     "Cancel the deletion if any data still depends on the key (aws kms cancel-key-deletion).",
                     "kms/latest/developerguide/deleting-keys.html"),
    # Lambda
    "AWS-LMB-001": C("Lambda function uses a deprecated runtime", S.MEDIUM, V.CONFIRMED, "compute", "CWE-1104",
                     "Deprecated runtimes stop receiving security patches.",
                     "Move the function to a supported runtime version.",
                     "lambda/latest/dg/lambda-runtimes.html"),
    "AWS-LMB-002": C("Lambda environment variable names suggest plaintext secrets", S.MEDIUM, V.POTENTIAL, "secrets",
                     "CWE-312", "Anyone with lambda:GetFunctionConfiguration can read the values, and they appear in many tools and logs.",
                     "Store secrets in Secrets Manager or SSM SecureString and read them at runtime.",
                     "lambda/latest/dg/configuration-envvars.html#configuration-envvars-encryption"),
    "AWS-LMB-003": C("Lambda function policy allows any principal", S.HIGH, V.POTENTIAL, "compute", "CWE-284",
                     "Anyone may be able to invoke (or change) the function.",
                     "Remove the wildcard principal, or add aws:SourceArn / aws:SourceAccount conditions.",
                     "lambda/latest/dg/access-control-resource-based.html"),
    "AWS-LMB-004": C("Lambda function URL has no authentication", S.HIGH, V.POTENTIAL, "compute", "CWE-306",
                     "The function can be called by anyone on the internet unless its code checks the caller.",
                     "Set AuthType to AWS_IAM, or confirm the function authenticates requests itself.",
                     "lambda/latest/dg/urls-auth.html"),
    "AWS-LMB-005": C("Lambda function policy grants access to an external account", S.MEDIUM, V.POTENTIAL, "compute",
                     "CWE-284", "Another account can invoke or manage the function.",
                     "Confirm the external account is expected and limit it to lambda:InvokeFunction.",
                     "lambda/latest/dg/access-control-resource-based.html"),
    # Secrets Manager / SSM
    "AWS-SEC-001": C("Secrets Manager secret has rotation disabled", S.LOW, V.CONFIRMED, "secrets", "CWE-324",
                     "A leaked secret stays valid until someone changes it by hand.",
                     "Configure automatic rotation with a rotation function.",
                     "secretsmanager/latest/userguide/rotating-secrets.html"),
    "AWS-SEC-002": C("Secrets Manager resource policy allows any principal", S.CRITICAL, V.POTENTIAL, "secrets", "CWE-284",
                     "Anyone with an AWS account may be able to read the secret.",
                     "Remove the wildcard principal or add restricting conditions; turn on Block Public Policy.",
                     "secretsmanager/latest/userguide/auth-and-access_resource-policies.html"),
    "AWS-SEC-003": C("Secrets Manager resource policy grants access to an external account", S.MEDIUM, V.POTENTIAL,
                     "secrets", "CWE-284", "Another AWS account can read the secret.",
                     "Confirm the external account is expected and limit it to GetSecretValue on this secret.",
                     "secretsmanager/latest/userguide/auth-and-access_examples_cross.html"),
    "AWS-SEC-004": C("Secrets Manager secret not accessed for over 90 days", S.LOW, V.CONFIRMED, "secrets", "CWE-262",
                     "Unused secrets are still valid credentials that nobody watches.",
                     "Delete the secret, or revoke the credential behind it, if nothing uses it.",
                     "secretsmanager/latest/userguide/manage_delete-secret.html"),
    "AWS-SSM-001": C("SSM parameter with a secret-like name is not a SecureString", S.MEDIUM, V.POTENTIAL, "secrets",
                     "CWE-312", "The value is stored unencrypted and readable by anyone with ssm:GetParameter.",
                     "Recreate the parameter as SecureString with a KMS key.",
                     "systems-manager/latest/userguide/sysman-paramstore-securestring.html"),
    "AWS-SSM-002": C("SSM document is shared publicly", S.HIGH, V.CONFIRMED, "compute", "CWE-200",
                     "Anyone can read the document, which often contains scripts, host names and sometimes credentials.",
                     "Remove 'all' from the document's share permission.",
                     "systems-manager/latest/userguide/documents-ssm-sharing.html"),
    "AWS-SSM-003": C("Public sharing of SSM documents is not blocked", S.LOW, V.CONFIRMED, "compute", "CWE-200",
                     "Anyone in the account can make a document public by mistake.",
                     "Turn on block public sharing for SSM documents in each region.",
                     "systems-manager/latest/userguide/documents-ssm-sharing.html#block-public-access"),
    # containers
    "AWS-ECR-001": C("ECR repository policy allows any principal", S.HIGH, V.POTENTIAL, "containers", "CWE-284",
                     "Anyone may be able to pull (or push) images, exposing code and embedded secrets.",
                     "Remove the wildcard principal or add restricting conditions.",
                     "AmazonECR/latest/userguide/repository-policies.html"),
    "AWS-ECR-002": C("ECR image scanning on push is disabled", S.LOW, V.CONFIRMED, "containers", "CWE-1104",
                     "Known vulnerabilities in pushed images are not reported.",
                     "Enable scan on push, or enhanced scanning for the registry.",
                     "AmazonECR/latest/userguide/image-scanning.html"),
    "AWS-ECR-003": C("ECR image tags are mutable", S.LOW, V.CONFIRMED, "containers", "CWE-494",
                     "A tag such as 'latest' or 'v1' can be overwritten, so deployments may pull a different image than reviewed.",
                     "Set imageTagMutability to IMMUTABLE.",
                     "AmazonECR/latest/userguide/image-tag-mutability.html"),
    "AWS-ECS-001": C("ECS task definition runs a privileged container", S.HIGH, V.CONFIRMED, "containers", "CWE-250",
                     "A compromised container gets root on the host and can reach other tasks.",
                     "Remove privileged=true and grant only the Linux capabilities the container needs.",
                     "AmazonECS/latest/developerguide/task_definition_parameters.html#container_definition_security"),
    "AWS-ECS-002": C("ECS task definition puts secret-like values in plain environment variables", S.MEDIUM, V.POTENTIAL,
                     "secrets", "CWE-312", "Anyone with ecs:DescribeTaskDefinition can read the values.",
                     "Use the 'secrets' field with Secrets Manager or SSM SecureString references.",
                     "AmazonECS/latest/developerguide/specifying-sensitive-data.html"),
    "AWS-ECS-003": C("ECS task definition uses the host network or PID namespace", S.MEDIUM, V.CONFIRMED, "containers",
                     "CWE-668", "The container shares the host's network or process space, weakening isolation.",
                     "Use awsvpc network mode and avoid pidMode=host unless required.",
                     "AmazonECS/latest/developerguide/task_definition_parameters.html#network_mode"),
    "AWS-EKS-001": C("EKS API endpoint is open to the internet", S.HIGH, V.POTENTIAL, "containers", "CWE-284",
                     "The Kubernetes API server can be reached from anywhere, so stolen tokens work from any network.",
                     "Turn off public access, or limit publicAccessCidrs to known ranges.",
                     "eks/latest/userguide/cluster-endpoint.html"),
    "AWS-EKS-002": C("EKS control-plane audit logging is disabled", S.MEDIUM, V.CONFIRMED, "logging", "CWE-778",
                     "Kubernetes API activity is not recorded, so misuse cannot be investigated.",
                     "Enable at least the api, audit and authenticator log types.",
                     "eks/latest/userguide/control-plane-logs.html"),
    "AWS-EKS-003": C("EKS secrets are not encrypted with a KMS key", S.MEDIUM, V.CONFIRMED, "encryption", "CWE-311",
                     "Kubernetes secrets rely only on default etcd encryption, with no customer-controlled key.",
                     "Enable envelope encryption of secrets with a KMS key.",
                     "eks/latest/userguide/enable-kms.html"),
    # detection
    "AWS-DET-001": C("GuardDuty is not enabled", S.MEDIUM, V.CONFIRMED, "detection", "CWE-778",
                     "Threats such as credential misuse, crypto-mining and malicious IPs go undetected.",
                     "Enable GuardDuty in every region (or through AWS Organizations).",
                     "guardduty/latest/ug/guardduty_settingup.html"),
    "AWS-DET-002": C("AWS Config is not recording", S.MEDIUM, V.CONFIRMED, "detection", "CWE-778",
                     "Configuration changes are not tracked, so drift and who-changed-what cannot be shown.",
                     "Start a configuration recorder covering all resource types.",
                     "config/latest/developerguide/stop-start-recorder.html"),
    "AWS-DET-003": C("Security Hub is not enabled", S.LOW, V.CONFIRMED, "detection", "CWE-778",
                     "Findings from AWS services are not collected in one place.",
                     "Enable Security Hub with the AWS Foundational Security Best Practices standard.",
                     "securityhub/latest/userguide/securityhub-settingup.html"),
    "AWS-DET-004": C("IAM Access Analyzer is not enabled", S.LOW, V.CONFIRMED, "detection", "CWE-778",
                     "Resources shared outside the account are not reported by AWS.",
                     "Create an account or organisation analyzer in each region.",
                     "IAM/latest/UserGuide/access-analyzer-getting-started.html"),
    "AWS-DET-005": C("IAM Access Analyzer reports access from outside the account", S.HIGH, V.CONFIRMED, "identity",
                     "CWE-284", "A resource can be reached by a principal outside the account, or by anyone.",
                     "Review the finding; remove the access or archive it if intended.",
                     "IAM/latest/UserGuide/access-analyzer-findings.html"),
    "AWS-DET-006": C("GuardDuty has open high-severity findings", S.HIGH, V.CONFIRMED, "detection", "CWE-778",
                     "GuardDuty has seen activity that suggests a compromise, and nobody has archived it.",
                     "Investigate each finding; follow the GuardDuty remediation guidance for its type.",
                     "guardduty/latest/ug/guardduty_remediate.html"),
    # EC2 extras
    "AWS-EC2-002": C("Default security group allows traffic", S.LOW, V.CONFIRMED, "network", "CWE-284",
                     "Resources launched without a chosen security group get these rules by accident.",
                     "Remove all inbound and outbound rules from every default security group.",
                     "vpc/latest/userguide/default-security-group.html"),
    "AWS-EC2-003": C("Network ACL allows internet ingress to management ports", S.LOW, V.CONFIRMED, "network", "CWE-284",
                     "The subnet does not add a second layer against SSH/RDP exposure.",
                     "Add NACL deny rules for 22 and 3389 from 0.0.0.0/0 and ::/0, or restrict sources.",
                     "vpc/latest/userguide/vpc-network-acls.html"),
    "AWS-EC2-030": C("VPC flow logs are not enabled", S.LOW, V.CONFIRMED, "logging", "CWE-778",
                     "Network traffic cannot be investigated after an incident.",
                     "Enable flow logs for each VPC (at least REJECT traffic).",
                     "vpc/latest/userguide/flow-logs.html"),
    "AWS-EC2-040": C("AMI is public", S.HIGH, V.CONFIRMED, "compute", "CWE-200",
                     "Anyone can launch the image and read its disks, including any credentials baked in.",
                     "Make the image private (modify-image-attribute --launch-permission Remove=[{Group=all}]).",
                     "AWSEC2/latest/UserGuide/sharingamis-intro.html"),
    "AWS-EC2-041": C("EBS snapshot is public", S.CRITICAL, V.CONFIRMED, "storage", "CWE-200",
                     "Anyone can create a volume from the snapshot and read all its data.",
                     "Remove 'all' from the snapshot's createVolumePermission and turn on snapshot block public access.",
                     "ebs/latest/userguide/ebs-modifying-snapshot-permissions.html"),
    # other services
    "AWS-SNS-001": C("SNS topic policy allows any principal", S.HIGH, V.POTENTIAL, "messaging", "CWE-284",
                     "Anyone may be able to publish to or subscribe to the topic.",
                     "Restrict the principal or add aws:SourceArn / aws:SourceAccount conditions.",
                     "sns/latest/dg/sns-access-policy-use-cases.html"),
    "AWS-SQS-001": C("SQS queue policy allows any principal", S.HIGH, V.POTENTIAL, "messaging", "CWE-284",
                     "Anyone may be able to read, send or delete messages.",
                     "Restrict the principal or add aws:SourceArn / aws:SourceAccount conditions.",
                     "AWSSimpleQueueService/latest/SQSDeveloperGuide/sqs-basic-examples-of-sqs-policies.html"),
    "AWS-SQS-002": C("SQS queue is not encrypted at rest", S.LOW, V.CONFIRMED, "encryption", "CWE-311",
                     "Messages are stored without server-side encryption.",
                     "Enable SQS-managed SSE or SSE-KMS.",
                     "AWSSimpleQueueService/latest/SQSDeveloperGuide/sqs-server-side-encryption.html"),
    "AWS-OS-001": C("OpenSearch domain is reachable from the internet with an open access policy", S.CRITICAL, V.POTENTIAL,
                    "database", "CWE-284", "Anyone may be able to read or delete the indexed data.",
                    "Move the domain into a VPC or restrict the access policy; enable fine-grained access control.",
                    "opensearch-service/latest/developerguide/ac.html"),
    "AWS-OS-002": C("OpenSearch domain is not encrypted at rest", S.MEDIUM, V.CONFIRMED, "encryption", "CWE-311",
                    "Indexed data and snapshots are stored unencrypted.",
                    "Enable encryption at rest (requires a new domain or a supported upgrade path).",
                    "opensearch-service/latest/developerguide/encryption-at-rest.html"),
    "AWS-OS-003": C("OpenSearch domain does not require HTTPS", S.MEDIUM, V.CONFIRMED, "encryption", "CWE-319",
                    "Requests and data can be sent in clear text.",
                    "Set EnforceHTTPS=true with a TLS 1.2 security policy.",
                    "opensearch-service/latest/developerguide/infrastructure-security.html"),
    "AWS-RS-001": C("Redshift cluster is publicly accessible", S.HIGH, V.POTENTIAL, "database", "CWE-284",
                    "The database listener may be reachable from the internet.",
                    "Set PubliclyAccessible=false and keep the cluster in private subnets.",
                    "redshift/latest/mgmt/managing-clusters-vpc.html"),
    "AWS-RS-002": C("Redshift cluster is not encrypted", S.MEDIUM, V.CONFIRMED, "encryption", "CWE-311",
                    "Data and backups are stored unencrypted.", "Enable cluster encryption with a KMS key.",
                    "redshift/latest/mgmt/working-with-db-encryption.html"),
    "AWS-ECC-001": C("ElastiCache replication group has no in-transit encryption", S.MEDIUM, V.CONFIRMED, "encryption",
                     "CWE-319", "Cached data and AUTH tokens cross the network in clear text.",
                     "Enable in-transit encryption (TLS) on the replication group.",
                     "AmazonElastiCache/latest/red-ug/in-transit-encryption.html"),
    "AWS-ECC-002": C("ElastiCache replication group has no at-rest encryption", S.LOW, V.CONFIRMED, "encryption",
                     "CWE-311", "Backups and swap files are stored unencrypted.",
                     "Create a new replication group with at-rest encryption and migrate.",
                     "AmazonElastiCache/latest/red-ug/at-rest-encryption.html"),
    "AWS-EFS-001": C("EFS file system is not encrypted", S.MEDIUM, V.CONFIRMED, "encryption", "CWE-311",
                     "File data is stored unencrypted.", "Create an encrypted file system and copy the data.",
                     "efs/latest/ug/encryption.html"),
    "AWS-DDB-001": C("DynamoDB point-in-time recovery is disabled", S.LOW, V.CONFIRMED, "database", "CWE-693",
                     "The table cannot be restored to a moment before accidental or malicious changes.",
                     "Enable point-in-time recovery.", "amazondynamodb/latest/developerguide/PointInTimeRecovery.html"),
    "AWS-ELB-001": C("Internet-facing load balancer accepts plain HTTP without redirect", S.MEDIUM, V.CONFIRMED, "network",
                     "CWE-319", "Users and API clients may send credentials and data in clear text.",
                     "Redirect HTTP listeners to HTTPS.",
                     "elasticloadbalancing/latest/application/load-balancer-listeners.html"),
    "AWS-ELB-002": C("Load balancer HTTPS listener allows TLS 1.0 or 1.1", S.MEDIUM, V.CONFIRMED, "encryption", "CWE-327",
                     "Clients can negotiate obsolete TLS versions with known weaknesses.",
                     "Use ELBSecurityPolicy-TLS13-1-2-2021-06 or another TLS 1.2+ policy.",
                     "elasticloadbalancing/latest/application/describe-ssl-policies.html"),
    "AWS-APIGW-001": C("API Gateway REST API has methods without authorisation", S.MEDIUM, V.POTENTIAL, "api",
                       "CWE-306", "Anyone who finds the endpoint can call these methods unless the backend checks the caller.",
                       "Add an IAM, Cognito or Lambda authoriser, or confirm the methods are meant to be public.",
                       "apigateway/latest/developerguide/apigateway-control-access-to-api.html"),
    "AWS-APIGW-002": C("API Gateway HTTP API has routes without authorisation", S.MEDIUM, V.POTENTIAL, "api", "CWE-306",
                       "Anyone who finds the endpoint can call these routes unless the backend checks the caller.",
                       "Attach a JWT, IAM or Lambda authoriser, or confirm the routes are meant to be public.",
                       "apigateway/latest/developerguide/http-api-access-control.html"),
    "AWS-ACM-001": C("ACM certificate is expired or expires within 30 days", S.MEDIUM, V.CONFIRMED, "encryption",
                     "CWE-298", "Clients will see TLS errors, or the service will stop working, when the certificate lapses.",
                     "Renew or replace the certificate; use DNS validation so ACM renews automatically.",
                     "acm/latest/userguide/managed-renewal.html"),
    "AWS-CF-001": C("CloudFront distribution allows plain HTTP", S.MEDIUM, V.CONFIRMED, "network", "CWE-319",
                    "Viewers can load content and send data over unencrypted HTTP.",
                    "Set ViewerProtocolPolicy to redirect-to-https or https-only.",
                    "AmazonCloudFront/latest/DeveloperGuide/using-https-viewers-to-cloudfront.html"),
    "AWS-CF-002": C("CloudFront distribution allows obsolete TLS", S.MEDIUM, V.CONFIRMED, "encryption", "CWE-327",
                    "Viewers can negotiate SSLv3 or TLS 1.0/1.1.",
                    "Set MinimumProtocolVersion to TLSv1.2_2021 or later.",
                    "AmazonCloudFront/latest/DeveloperGuide/secure-connections-supported-viewer-protocols-ciphers.html"),
}


# ---------------------------------------------------------------- helpers
SNAPSHOT_CONFIRM_MAX = 50


def _call(col: Collector, check: str, res: str, fn: Callable, missing: set[str] | None = None, **kw) -> Any:
    """Collector.call that also turns non-AWS exceptions (for example an API an
    emulator does not implement) into a coverage error instead of crashing."""
    try:
        return col.call(check, res, fn, missing, **kw)
    except Exception as exc:  # noqa: BLE001
        col.ctx.record(check, res, "error", f"call failed ({type(exc).__name__})")
        return UNKNOWN


def _all(col: Collector, check: str, res: str, client, op: str, key: str, missing: set[str] | None = None, **kw) -> Any:
    """Every page of a list call, capped at MAX_ITEMS items."""
    def fn(**k):
        out: list = []
        if client.can_paginate(op):
            for page in client.get_paginator(op).paginate(**k):
                out += page.get(key, [])
                if len(out) >= MAX_ITEMS:
                    break
        else:
            out = getattr(client, op)(**k).get(key, [])
        return {key: out}
    r = _call(col, check, res, fn, missing, **kw)
    if isinstance(r, dict) and len(r.get(key, [])) >= MAX_ITEMS:
        col.ctx.record(check, res, "skipped", f"only the first {MAX_ITEMS} {key} were assessed")
    return r


def _ok(r) -> bool:
    return r not in (None, UNKNOWN)


def _doc(raw) -> dict | None:
    if not raw:
        return None
    if isinstance(raw, dict):
        return raw
    try:
        return json.loads(unquote(raw) if raw.lstrip().startswith("%") else raw)
    except (ValueError, AttributeError):
        return None


def secret_like(name: str) -> bool:
    n = name.lower()
    return bool(SECRET_NAME_RE.search(n)) and not n.endswith(SAFE_SUFFIX)


def _policy_exposure(ctx, table_public: str, table_external: str | None, rid: str, rtype: str, region: str,
                     what: str, raw_policy, account: str) -> bool:
    """Report a public or cross-account resource policy. Returns True if anything was reported."""
    doc = _doc(raw_policy)
    if doc is None:
        if table_external:
            passed(ctx, table_external, rid)
        return False
    grants = parse_policy(doc, account)
    pub = [g for g in grants if g.public]
    if pub:
        emit(ctx, CHECKS, table_public, rid, rtype, region,
             f"The resource policy of {what} allows Principal '*' without a restricting condition.",
             "Statements: " + ", ".join(g.sid for g in pub), {"statements": [g.raw for g in pub]})
        return True
    ext = sorted({a for g in grants if g.effect == "Allow" for a in g.external_accounts})
    if ext and table_external:
        emit(ctx, CHECKS, table_external, rid, rtype, region,
             f"The resource policy of {what} grants access to account(s) {', '.join(ext)}.",
             "", {"external_accounts": ext, "statements": [g.raw for g in grants if g.external_accounts]},
             dedup=",".join(ext))
        passed(ctx, table_public, rid)   # the caller only records this when nothing was reported
        return True
    if table_external:
        passed(ctx, table_external, rid)
    return False


# ---------------------------------------------------------------- IAM (wider)
def run_iam_more(sess: AwsSession, ctx: ScanContext, report_rows: list[dict] | None, password_policy: Any) -> None:
    """Inline policies, broad AWS-managed policies, unused roles, direct user
    policies, root use and password reuse. Called by the IAM module."""
    from .general import ESCALATION_ACTIONS, PASSROLE_COMBOS
    col = Collector(sess, ctx, sess.account_id)
    iam = sess.client("iam")
    acct = sess.account_id
    acc_res = f"aws:account:{acct}"

    if report_rows:
        for r in report_rows:
            if r.get("user") == "<root_account>":
                rid = f"arn:aws:iam::{acct}:root"
                used = [d for d in (_days_since(r.get("password_last_used")),
                                    _days_since(r.get("access_key_1_last_used_date")),
                                    _days_since(r.get("access_key_2_last_used_date"))) if d is not None]
                if used and min(used) <= 30:
                    emit(ctx, CHECKS, "AWS-IAM-008", rid, "AWS::IAM::Root", "global",
                         f"The root user signed in or used a key {min(used)} day(s) ago.",
                         "From the credential report (password_last_used, access_key_*_last_used_date).",
                         {"days_since_last_use": min(used)})
                else:
                    passed(ctx, "AWS-IAM-008", rid)
    if _ok(password_policy):
        p = password_policy.get("PasswordPolicy", {})
        if (p.get("PasswordReusePrevention") or 0) < 5:
            emit(ctx, CHECKS, "AWS-IAM-028", acc_res, "AWS::Account", "global",
                 f"PasswordReusePrevention is {p.get('PasswordReusePrevention') or 'not set'}.", "",
                 {"PasswordReusePrevention": p.get("PasswordReusePrevention")})
        else:
            passed(ctx, "AWS-IAM-028", acc_res)

    def inline(kind: str, entity: str, arn: str, list_fn, get_fn, key: str):
        names = _all(col, "iam.inline", arn, iam, list_fn, "PolicyNames", **{key: entity})
        if not _ok(names):
            return
        for pn in names["PolicyNames"]:
            r = _call(col, "iam.inline", arn, getattr(iam, get_fn), **{key: entity, "PolicyName": pn})
            if not _ok(r):
                continue
            doc = _doc(r.get("PolicyDocument"))
            if not doc:
                continue
            with ctx.evaluate(f"{arn}#inline/{pn}", "AWS-IAM-025", "AWS-IAM-026", "AWS-IAM-027"):
                _evaluate_inline(ctx, arn, kind, entity, pn, doc, ESCALATION_ACTIONS, PASSROLE_COMBOS)

    ctx.set_current("IAM inline and attached policies")
    users = _all(col, "iam.users", acc_res, iam, "list_users", "Users")
    if _ok(users):
        for u in users["Users"]:
            inline("user", u["UserName"], u["Arn"], "list_user_policies", "get_user_policy", "UserName")
            att = _all(col, "iam.attached", u["Arn"], iam, "list_attached_user_policies", "AttachedPolicies",
                       UserName=u["UserName"])
            direct = []
            if _ok(att):
                direct = [p["PolicyName"] for p in att["AttachedPolicies"]]
            names = _all(col, "iam.inline", u["Arn"], iam, "list_user_policies", "PolicyNames", UserName=u["UserName"])
            if _ok(names):
                direct += names["PolicyNames"]
            if direct:
                emit(ctx, CHECKS, "AWS-IAM-024", u["Arn"], "AWS::IAM::User", "global",
                     f"User '{u['UserName']}' has {len(direct)} policy(ies) attached directly.", ", ".join(direct[:20]),
                     {"policies": direct[:50]})
            elif _ok(att) and _ok(names):
                passed(ctx, "AWS-IAM-024", u["Arn"])
    groups = _all(col, "iam.groups", acc_res, iam, "list_groups", "Groups")
    if _ok(groups):
        for g in groups["Groups"]:
            inline("group", g["GroupName"], g["Arn"], "list_group_policies", "get_group_policy", "GroupName")
    roles = _all(col, "iam.roles", acc_res, iam, "list_roles", "Roles")
    if _ok(roles):
        for role in roles["Roles"]:
            if role.get("Path", "").startswith("/aws-service-role/"):
                continue
            inline("role", role["RoleName"], role["Arn"], "list_role_policies", "get_role_policy", "RoleName")
            full = _call(col, "iam.role_last_used", role["Arn"], iam.get_role, RoleName=role["RoleName"])
            if not _ok(full):
                continue
            rr = full.get("Role", {})
            age = _days_since(rr.get("CreateDate"))
            last = (rr.get("RoleLastUsed") or {}).get("LastUsedDate")
            unused = _days_since(last) if last else age
            if age is not None and age > 90 and unused is not None and unused > 90:
                emit(ctx, CHECKS, "AWS-IAM-012", role["Arn"], "AWS::IAM::Role", "global",
                     f"Role '{role['RoleName']}' was {'never used' if not last else f'last used {unused} days ago'} "
                     f"(created {age} days ago).", "IAM records role use with a delay of up to 4 hours; regions where "
                     "IAM last-used tracking is not available show no date.", {"last_used": last, "created_days_ago": age})
            else:
                passed(ctx, "AWS-IAM-012", role["Arn"])

    admin_hits: set[str] = set()
    admin_read_ok = True
    for parn, pname in ADMIN_MANAGED.items():
        ents = _call(col, "iam.managed_admin", parn, iam.list_entities_for_policy, PolicyArn=parn)
        if not _ok(ents):
            admin_read_ok = False
            continue
        for kind, key, name_key in (("user", "PolicyUsers", "UserName"), ("group", "PolicyGroups", "GroupName"),
                                    ("role", "PolicyRoles", "RoleName")):
            for e in ents.get(key, []):
                n = e.get(name_key)
                if kind == "role" and n and n.startswith("AWSServiceRole"):
                    continue
                rid = f"arn:aws:iam::{acct}:{kind}/{n}"
                admin_hits.add(rid)
                emit(ctx, CHECKS, "AWS-IAM-023", rid, f"AWS::IAM::{kind.title()}", "global",
                     f"{kind.title()} '{n}' has the AWS-managed {pname} policy attached.",
                     "Direct attachment to a user is the riskiest case: long-term keys then carry these rights.",
                     {"policy": parn}, severity=S.HIGH if kind == "user" or pname == "IAMFullAccess" else S.MEDIUM,
                     dedup=pname)
    # Every principal we listed that holds none of those policies passes, so a
    # detached AdministratorAccess closes its finding on the next run.
    if admin_read_ok:
        for kind, lst, key in (("user", users, "Users"), ("group", groups, "Groups"), ("role", roles, "Roles")):
            if not _ok(lst):
                continue
            for e in lst[key]:
                n = e.get(f"{kind.title()}Name")
                rid = f"arn:aws:iam::{acct}:{kind}/{n}"
                if rid not in admin_hits:
                    passed(ctx, "AWS-IAM-023", rid)


def _evaluate_inline(ctx, arn, kind, entity, pn, doc, esc_actions, passrole_combos) -> None:
    grants = parse_policy(doc, "")
    rid = f"{arn}#inline/{pn}"
    rtype = f"AWS::IAM::{kind.title()}Policy"
    allow = [g for g in grants if g.effect == "Allow" and not g.not_action]
    admin = [g for g in allow if "*" in [a.lower() for a in g.actions] and "*" in g.resources and not g.conditions]
    if admin:
        emit(ctx, CHECKS, "AWS-IAM-025", rid, rtype, "global",
             f"Inline policy '{pn}' on {kind} '{entity}' allows Action '*' on Resource '*'.", "",
             {"statements": [g.raw for g in admin]})
        return
    wild = [g for g in allow if any(a.endswith(":*") for a in g.actions) and "*" in g.resources]
    if wild:
        emit(ctx, CHECKS, "AWS-IAM-026", rid, rtype, "global",
             f"Inline policy '{pn}' on {kind} '{entity}' allows service:* on '*'.",
             ", ".join(sorted({a for g in wild for a in g.actions if a.endswith(':*')})),
             {"statements": [g.raw for g in wild]})
    acts = {a.lower() for g in allow if "*" in g.resources for a in g.actions}
    esc = sorted(a for a in acts if a in esc_actions or a == "iam:*")
    pr = "iam:passrole" in acts and sorted(a for a in acts if a in passrole_combos)
    if esc or pr:
        emit(ctx, CHECKS, "AWS-IAM-027", rid, rtype, "global",
             f"Inline policy '{pn}' on {kind} '{entity}' grants actions that allow privilege escalation.",
             ("Escalation actions on '*': " + ", ".join(esc) if esc else "")
             + (("; iam:PassRole on '*' with " + ", ".join(pr)) if pr else ""),
             {"escalation_actions": esc, "passrole_with": pr or []})


# ---------------------------------------------------------------- KMS
def run_kms(sess: AwsSession, ctx: ScanContext) -> None:
    col = Collector(sess, ctx, sess.account_id)
    def _scan_region(region: str) -> None:
        kms = sess.client("kms", region)
        ctx.set_current(f"KMS {region}")
        keys = _all(col, "kms.keys", f"aws:{region}", kms, "list_keys", "Keys")
        if not _ok(keys):
            return
        for k in keys["Keys"]:
            arn = k.get("KeyArn") or k["KeyId"]
            d = _call(col, "kms.describe", arn, kms.describe_key, KeyId=k["KeyId"])
            if not _ok(d):
                continue
            md = d.get("KeyMetadata", {})
            if md.get("KeyManager") == "AWS":
                continue
            ctx.add_asset(AssetRecord("AWS::KMS::Key", arn, md.get("Description") or k["KeyId"], region, "unknown",
                                      {"state": md.get("KeyState"), "spec": md.get("KeySpec")}))
            if md.get("KeyState") == "PendingDeletion":
                emit(ctx, CHECKS, "AWS-KMS-004", arn, "AWS::KMS::Key", region,
                     f"Key {k['KeyId']} is scheduled for deletion on {md.get('DeletionDate')}.", "",
                     {"DeletionDate": md.get("DeletionDate")})
                continue
            passed(ctx, "AWS-KMS-004", arn)
            if md.get("KeyState") != "Enabled":
                continue
            sym = md.get("KeySpec", md.get("CustomerMasterKeySpec")) == "SYMMETRIC_DEFAULT" and md.get("Origin") == "AWS_KMS"
            if sym:
                rot = _call(col, "AWS-KMS-001", arn, kms.get_key_rotation_status, KeyId=k["KeyId"])
                if _ok(rot):
                    if not rot.get("KeyRotationEnabled"):
                        emit(ctx, CHECKS, "AWS-KMS-001", arn, "AWS::KMS::Key", region,
                             f"Automatic rotation is off for key {k['KeyId']}.", "GetKeyRotationStatus=false",
                             {"KeyRotationEnabled": False})
                    else:
                        passed(ctx, "AWS-KMS-001", arn)
            pol = _call(col, "AWS-KMS-002", arn, kms.get_key_policy, KeyId=k["KeyId"], PolicyName="default")
            if _ok(pol):
                if not _policy_exposure(ctx, "AWS-KMS-002", "AWS-KMS-003", arn, "AWS::KMS::Key", region,
                                        f"key {k['KeyId']}", pol.get("Policy"), sess.account_id):
                    passed(ctx, "AWS-KMS-002", arn)
    for_each_region(sess, ctx, _scan_region)


# ---------------------------------------------------------------- Lambda
def run_lambda(sess: AwsSession, ctx: ScanContext) -> None:
    col = Collector(sess, ctx, sess.account_id)
    def _scan_region(region: str) -> None:
        lam = sess.client("lambda", region)
        ctx.set_current(f"Lambda {region}")
        fns = _all(col, "lambda.functions", f"aws:{region}", lam, "list_functions", "Functions")
        if not _ok(fns):
            return
        for f in fns["Functions"]:
            arn, name = f["FunctionArn"], f["FunctionName"]
            # keep names only: the values are dropped here and never stored
            env_names = sorted((f.get("Environment") or {}).get("Variables", {}).keys())
            f.pop("Environment", None)
            ctx.add_asset(AssetRecord("AWS::Lambda::Function", arn, name, region, "unknown",
                                      {"runtime": f.get("Runtime"), "role": f.get("Role")}))
            rt = f.get("Runtime")
            if rt in DEPRECATED_LAMBDA:
                emit(ctx, CHECKS, "AWS-LMB-001", arn, "AWS::Lambda::Function", region,
                     f"Function '{name}' uses runtime {rt}.", "", {"Runtime": rt})
            elif rt:
                passed(ctx, "AWS-LMB-001", arn)
            sus = [n for n in env_names if secret_like(n)]
            if sus:
                emit(ctx, CHECKS, "AWS-LMB-002", arn, "AWS::Lambda::Function", region,
                     f"Function '{name}' has environment variables named {', '.join(sus[:10])}.",
                     "Only variable names were examined; values were not stored.", {"variable_names": sus[:50]})
            else:
                passed(ctx, "AWS-LMB-002", arn)
            pol = _call(col, "AWS-LMB-003", arn, lam.get_policy, {"ResourceNotFoundException"}, FunctionName=name)
            if pol is None:
                passed(ctx, "AWS-LMB-003", arn)
                passed(ctx, "AWS-LMB-005", arn)
            elif _ok(pol):
                if not _policy_exposure(ctx, "AWS-LMB-003", "AWS-LMB-005", arn, "AWS::Lambda::Function", region,
                                        f"function '{name}'", pol.get("Policy"), sess.account_id):
                    passed(ctx, "AWS-LMB-003", arn)
            urls = _function_urls(col, lam, arn, name)
            if _ok(urls):
                if not any(u.get("AuthType") == "NONE" for u in urls):
                    passed(ctx, "AWS-LMB-004", arn)
                for u in urls:
                    if u.get("AuthType") == "NONE":
                        emit(ctx, CHECKS, "AWS-LMB-004", arn, "AWS::Lambda::Function", region,
                             f"Function '{name}' has a function URL with AuthType NONE.", "",
                             {"FunctionUrl": u.get("FunctionUrl"), "AuthType": "NONE", "Cors": u.get("Cors")},
                             dedup=u.get("FunctionUrl", ""))
    for_each_region(sess, ctx, _scan_region)


def _function_urls(col: Collector, lam, arn: str, name: str) -> Any:
    """All function URLs (including aliases) via ListFunctionUrlConfigs; falls
    back to GetFunctionUrlConfig for the unqualified function if listing fails."""
    col.ctx.throttle()
    try:
        return list(lam.list_function_url_configs(FunctionName=name).get("FunctionUrlConfigs", []))
    except Exception:  # noqa: BLE001 -- fall back below; failures there are recorded
        pass
    one = _call(col, "AWS-LMB-004", arn, lam.get_function_url_config, {"ResourceNotFoundException"}, FunctionName=name)
    if one is None:
        return []
    if one is UNKNOWN:
        return UNKNOWN
    col.ctx.record("AWS-LMB-004", arn, "skipped", "function URLs on aliases could not be listed; only the unqualified function was checked")
    return [one]


# ---------------------------------------------------------------- Secrets Manager / SSM
def run_secrets(sess: AwsSession, ctx: ScanContext) -> None:
    col = Collector(sess, ctx, sess.account_id)
    def _scan_region(region: str) -> None:
        sm = sess.client("secretsmanager", region)
        ctx.set_current(f"Secrets Manager {region}")
        secs = _all(col, "secrets.list", f"aws:{region}", sm, "list_secrets", "SecretList")
        if _ok(secs):
            for s in secs["SecretList"]:
                arn, name = s["ARN"], s["Name"]
                ctx.add_asset(AssetRecord("AWS::SecretsManager::Secret", arn, name, region, "private",
                                          {"rotation": s.get("RotationEnabled", False)}))
                if not s.get("RotationEnabled"):
                    emit(ctx, CHECKS, "AWS-SEC-001", arn, "AWS::SecretsManager::Secret", region,
                         f"Secret '{name}' has no automatic rotation.", "", {"RotationEnabled": False})
                else:
                    passed(ctx, "AWS-SEC-001", arn)
                la = s.get("LastAccessedDate")
                d = _days_since(la) if la else None
                created = _days_since(s.get("CreatedDate"))
                if (d is not None and d > 90) or (la is None and created is not None and created > 90):
                    emit(ctx, CHECKS, "AWS-SEC-004", arn, "AWS::SecretsManager::Secret", region,
                         f"Secret '{name}' was {'never accessed' if la is None else f'last accessed {d} days ago'}.",
                         "", {"LastAccessedDate": la})
                else:
                    passed(ctx, "AWS-SEC-004", arn)
                pol = _call(col, "AWS-SEC-002", arn, sm.get_resource_policy, SecretId=arn)
                if _ok(pol):
                    if not _policy_exposure(ctx, "AWS-SEC-002", "AWS-SEC-003", arn, "AWS::SecretsManager::Secret",
                                            region, f"secret '{name}'", pol.get("ResourcePolicy"), sess.account_id):
                        passed(ctx, "AWS-SEC-002", arn)
        ssm = sess.client("ssm", region)
        ctx.set_current(f"SSM {region}")
        params = _all(col, "ssm.parameters", f"aws:{region}", ssm, "describe_parameters", "Parameters")
        if _ok(params):
            for p in params["Parameters"]:
                name = p["Name"]
                arn = p.get("ARN") or f"arn:aws:ssm:{region}:{sess.account_id}:parameter{name if name.startswith('/') else '/' + name}"
                if p.get("Type") != "SecureString" and secret_like(name.rsplit("/", 1)[-1]):
                    emit(ctx, CHECKS, "AWS-SSM-001", arn, "AWS::SSM::Parameter", region,
                         f"Parameter '{name}' is of type {p.get('Type')}.", "Only the name and type were examined.",
                         {"Name": name, "Type": p.get("Type")})
                else:
                    passed(ctx, "AWS-SSM-001", arn)
        docs = _all(col, "ssm.documents", f"aws:{region}", ssm, "list_documents", "DocumentIdentifiers",
                    Filters=[{"Key": "Owner", "Values": ["Self"]}])
        if _ok(docs):
            for d in docs["DocumentIdentifiers"]:
                name = d["Name"]
                arn = f"arn:aws:ssm:{region}:{sess.account_id}:document/{name}"
                perm = _call(col, "AWS-SSM-002", arn, ssm.describe_document_permission, Name=name, PermissionType="Share")
                if _ok(perm):
                    if "all" in [a.lower() for a in perm.get("AccountIds", [])]:
                        emit(ctx, CHECKS, "AWS-SSM-002", arn, "AWS::SSM::Document", region,
                             f"Document '{name}' is shared with 'all'.", "", {"AccountIds": perm.get("AccountIds")})
                    else:
                        passed(ctx, "AWS-SSM-002", arn)
        setting = _call(col, "AWS-SSM-003", f"aws:{region}", ssm.get_service_setting,
                        SettingId="/ssm/documents/console/public-sharing-permission")
        if _ok(setting):
            val = (setting.get("ServiceSetting") or {}).get("SettingValue")
            if val == "Enable":
                emit(ctx, CHECKS, "AWS-SSM-003", f"aws:account:{sess.account_id}:{region}", "AWS::Account", region,
                     f"Public sharing of SSM documents is allowed in {region}.", "", {"SettingValue": val})
            else:
                passed(ctx, "AWS-SSM-003", f"aws:account:{sess.account_id}:{region}")
    for_each_region(sess, ctx, _scan_region)


# ---------------------------------------------------------------- containers
def run_containers(sess: AwsSession, ctx: ScanContext) -> None:
    col = Collector(sess, ctx, sess.account_id)
    def _scan_region(region: str) -> None:
        ecr = sess.client("ecr", region)
        ctx.set_current(f"ECR {region}")
        reg = _call(col, "AWS-ECR-002", f"aws:{region}", ecr.get_registry_scanning_configuration)
        enhanced = _ok(reg) and (reg.get("scanningConfiguration") or {}).get("scanType") == "ENHANCED"
        repos = _all(col, "ecr.repos", f"aws:{region}", ecr, "describe_repositories", "repositories")
        if _ok(repos):
            for r in repos["repositories"]:
                arn, name = r["repositoryArn"], r["repositoryName"]
                ctx.add_asset(AssetRecord("AWS::ECR::Repository", arn, name, region, "unknown", {}))
                if not (r.get("imageScanningConfiguration") or {}).get("scanOnPush") and not enhanced:
                    emit(ctx, CHECKS, "AWS-ECR-002", arn, "AWS::ECR::Repository", region,
                         f"Repository '{name}' does not scan images on push.",
                         "" if _ok(reg) else "The registry-level scanning setting could not be read; if enhanced "
                         "scanning is on for this registry, this finding does not apply.",
                         {"scanOnPush": False})
                else:
                    passed(ctx, "AWS-ECR-002", arn)
                if r.get("imageTagMutability", "MUTABLE") == "MUTABLE":
                    emit(ctx, CHECKS, "AWS-ECR-003", arn, "AWS::ECR::Repository", region,
                         f"Repository '{name}' allows tags to be overwritten.", "", {"imageTagMutability": "MUTABLE"})
                else:
                    passed(ctx, "AWS-ECR-003", arn)
                pol = _call(col, "AWS-ECR-001", arn, ecr.get_repository_policy, {"RepositoryPolicyNotFoundException"},
                            repositoryName=name)
                if pol is None:
                    passed(ctx, "AWS-ECR-001", arn)
                elif _ok(pol):
                    if not _policy_exposure(ctx, "AWS-ECR-001", None, arn, "AWS::ECR::Repository", region,
                                            f"repository '{name}'", pol.get("policyText"), sess.account_id):
                        passed(ctx, "AWS-ECR-001", arn)

        ecs = sess.client("ecs", region)
        ctx.set_current(f"ECS {region}")
        fams = _all(col, "ecs.families", f"aws:{region}", ecs, "list_task_definition_families", "families",
                    status="ACTIVE")
        if _ok(fams):
            for fam in fams["families"]:
                td = _call(col, "ecs.taskdef", fam, ecs.describe_task_definition, taskDefinition=fam)
                if not _ok(td):
                    continue
                t = td.get("taskDefinition", {})
                arn = t.get("taskDefinitionArn", fam)
                containers = t.get("containerDefinitions", [])
                priv = [c.get("name") for c in containers if c.get("privileged")]
                plain = {c.get("name"): [e.get("name") for e in c.get("environment", []) if secret_like(e.get("name", ""))]
                         for c in containers}
                plain = {k: v for k, v in plain.items() if v}
                for c in containers:  # drop values: never keep them in memory longer than needed
                    c.pop("environment", None)
                if priv:
                    emit(ctx, CHECKS, "AWS-ECS-001", arn, "AWS::ECS::TaskDefinition", region,
                         f"Task definition '{fam}' runs privileged container(s): {', '.join(priv)}.", "",
                         {"privileged_containers": priv})
                else:
                    passed(ctx, "AWS-ECS-001", arn)
                if plain:
                    emit(ctx, CHECKS, "AWS-ECS-002", arn, "AWS::ECS::TaskDefinition", region,
                         f"Task definition '{fam}' sets secret-like environment variables in plain text.",
                         "Only variable names were examined; values were not stored.", {"variable_names": plain})
                else:
                    passed(ctx, "AWS-ECS-002", arn)
                if t.get("networkMode") == "host" or t.get("pidMode") == "host":
                    emit(ctx, CHECKS, "AWS-ECS-003", arn, "AWS::ECS::TaskDefinition", region,
                         f"Task definition '{fam}' uses networkMode={t.get('networkMode')} pidMode={t.get('pidMode')}.",
                         "", {"networkMode": t.get("networkMode"), "pidMode": t.get("pidMode")})
                else:
                    passed(ctx, "AWS-ECS-003", arn)

        eks = sess.client("eks", region)
        ctx.set_current(f"EKS {region}")
        clusters = _all(col, "eks.clusters", f"aws:{region}", eks, "list_clusters", "clusters")
        if _ok(clusters):
            for cname in clusters["clusters"]:
                d = _call(col, "eks.cluster", cname, eks.describe_cluster, name=cname)
                if not _ok(d):
                    continue
                c = d.get("cluster", {})
                arn = c.get("arn", cname)
                vpc = c.get("resourcesVpcConfig", {})
                ctx.add_asset(AssetRecord("AWS::EKS::Cluster", arn, cname, region,
                                          "public" if vpc.get("endpointPublicAccess") else "private",
                                          {"version": c.get("version")}))
                cidrs = vpc.get("publicAccessCidrs") or (["0.0.0.0/0"] if vpc.get("endpointPublicAccess") else [])
                if vpc.get("endpointPublicAccess") and ("0.0.0.0/0" in cidrs or "::/0" in cidrs):
                    emit(ctx, CHECKS, "AWS-EKS-001", arn, "AWS::EKS::Cluster", region,
                         f"Cluster '{cname}' has a public API endpoint open to {', '.join(cidrs)}.",
                         "Access still requires valid Kubernetes credentials.",
                         {"endpointPublicAccess": True, "publicAccessCidrs": cidrs})
                else:
                    passed(ctx, "AWS-EKS-001", arn)
                enabled = {t for lg in (c.get("logging") or {}).get("clusterLogging", []) if lg.get("enabled")
                           for t in lg.get("types", [])}
                missing = [t for t in ("api", "audit", "authenticator") if t not in enabled]
                if missing:
                    emit(ctx, CHECKS, "AWS-EKS-002", arn, "AWS::EKS::Cluster", region,
                         f"Cluster '{cname}' does not send these log types: {', '.join(missing)}.", "",
                         {"enabled_log_types": sorted(enabled)})
                else:
                    passed(ctx, "AWS-EKS-002", arn)
                enc = [e for e in c.get("encryptionConfig") or [] if "secrets" in e.get("resources", [])]
                if not enc:
                    emit(ctx, CHECKS, "AWS-EKS-003", arn, "AWS::EKS::Cluster", region,
                         f"Cluster '{cname}' has no KMS envelope encryption for secrets.", "", {"encryptionConfig": []})
                else:
                    passed(ctx, "AWS-EKS-003", arn)
    for_each_region(sess, ctx, _scan_region)


# ---------------------------------------------------------------- detection services
def run_detection(sess: AwsSession, ctx: ScanContext) -> None:
    col = Collector(sess, ctx, sess.account_id)
    acct = sess.account_id
    def _scan_region(region: str) -> None:
        res = f"aws:account:{acct}:{region}"
        ctx.set_current(f"Detection services {region}")
        gd = sess.client("guardduty", region)
        dets = _call(col, "AWS-DET-001", res, gd.list_detectors)
        if _ok(dets):
            enabled = []
            unread = False
            for did in dets.get("DetectorIds", []):
                d = _call(col, "AWS-DET-001", res, gd.get_detector, DetectorId=did)
                if not _ok(d):
                    unread = True
                elif d.get("Status") == "ENABLED":
                    enabled.append(did)
            if not enabled and unread:
                pass  # the unreadable detector is already recorded as an error; do not claim it is off
            elif not enabled:
                emit(ctx, CHECKS, "AWS-DET-001", res, "AWS::Account", region,
                     f"No enabled GuardDuty detector in {region}.", "", {"DetectorIds": dets.get("DetectorIds", [])})
            else:
                passed(ctx, "AWS-DET-001", res)
            for did in enabled:
                ids = _call(col, "AWS-DET-006", res, gd.list_findings, DetectorId=did, MaxResults=50,
                            FindingCriteria={"Criterion": {"severity": {"Gte": 7},
                                                           "service.archived": {"Eq": ["false"]}}})
                if not _ok(ids):
                    continue
                fids = ids.get("FindingIds", [])
                if not fids:
                    passed(ctx, "AWS-DET-006", res)
                    continue
                det = _call(col, "AWS-DET-006", res, gd.get_findings, DetectorId=did, FindingIds=fids[:50])
                types = sorted({f.get("Type") for f in det.get("Findings", [])}) if _ok(det) else []
                emit(ctx, CHECKS, "AWS-DET-006", res, "AWS::GuardDuty::Detector", region,
                     f"GuardDuty in {region} has {len(fids)}{'+' if len(fids) >= 50 else ''} open finding(s) of "
                     "severity 7 or higher.", "Types: " + (", ".join(types[:20]) or "not readable"),
                     {"count": len(fids), "types": types[:20]}, dedup=did)
        cfg = sess.client("config", region)
        st = _call(col, "AWS-DET-002", res, cfg.describe_configuration_recorder_status)
        if _ok(st):
            if not any(r.get("recording") for r in st.get("ConfigurationRecordersStatus", [])):
                emit(ctx, CHECKS, "AWS-DET-002", res, "AWS::Account", region,
                     f"No AWS Config recorder is recording in {region}.", "",
                     {"recorders": st.get("ConfigurationRecordersStatus", [])})
            else:
                passed(ctx, "AWS-DET-002", res)
        sh = sess.client("securityhub", region)
        hub = _call(col, "AWS-DET-003", res, sh.describe_hub, {"InvalidAccessException", "ResourceNotFoundException"})
        if hub is None:
            emit(ctx, CHECKS, "AWS-DET-003", res, "AWS::Account", region,
                 f"Security Hub is not enabled in {region}.", "DescribeHub returned InvalidAccessException.")
        elif _ok(hub):
            passed(ctx, "AWS-DET-003", res)
        aa = sess.client("accessanalyzer", region)
        an = _call(col, "AWS-DET-004", res, aa.list_analyzers)
        if _ok(an):
            active = [a for a in an.get("analyzers", []) if a.get("status") == "ACTIVE"
                      and a.get("type") in ("ACCOUNT", "ORGANIZATION")]
            if not active:
                emit(ctx, CHECKS, "AWS-DET-004", res, "AWS::Account", region,
                     f"No active external-access analyzer in {region}.", "")
            else:
                passed(ctx, "AWS-DET-004", res)
            for a in active:
                fl = _call(col, "AWS-DET-005", a["arn"], aa.list_findings, analyzerArn=a["arn"],
                           filter={"status": {"eq": ["ACTIVE"]}}, maxResults=100)
                if not _ok(fl):
                    continue
                for f in fl.get("findings", [])[:200]:
                    pub = bool(f.get("isPublic"))
                    emit(ctx, CHECKS, "AWS-DET-005", f.get("resource", a["arn"]), f.get("resourceType", "AWS::Resource"),
                         region, f"Access Analyzer: {f.get('resourceType')} {f.get('resource')} is "
                         f"{'public' if pub else 'shared with ' + json.dumps(f.get('principal'))}.",
                         f"Actions: {', '.join((f.get('action') or [])[:10])}",
                         {"analyzer_finding_id": f.get("id"), "isPublic": pub, "principal": f.get("principal"),
                          "condition": f.get("condition")}, severity=S.HIGH if pub else S.MEDIUM, dedup=f.get("id", ""))
    for_each_region(sess, ctx, _scan_region)


# ---------------------------------------------------------------- EC2 extras (called by ec2_network)
def run_ec2_more(sess: AwsSession, ctx: ScanContext, region: str, sgs: Any) -> None:
    col = Collector(sess, ctx, sess.account_id)
    ec2 = sess.client("ec2", region)
    acct = sess.account_id
    if _ok(sgs):
        for sg in sgs.get("SecurityGroups", []):
            if sg.get("GroupName") != "default":
                continue
            arn = f"arn:aws:ec2:{region}:{acct}:security-group/{sg['GroupId']}"
            if sg.get("IpPermissions") or sg.get("IpPermissionsEgress"):
                emit(ctx, CHECKS, "AWS-EC2-002", arn, "AWS::EC2::SecurityGroup", region,
                     f"Default security group {sg['GroupId']} in VPC {sg.get('VpcId')} has "
                     f"{len(sg.get('IpPermissions', []))} inbound and {len(sg.get('IpPermissionsEgress', []))} outbound rule(s).",
                     "", {"inbound": len(sg.get("IpPermissions", [])), "outbound": len(sg.get("IpPermissionsEgress", []))})
            else:
                passed(ctx, "AWS-EC2-002", arn)
    acls = _all(col, "AWS-EC2-003", f"aws:{region}", ec2, "describe_network_acls", "NetworkAcls")
    if _ok(acls):
        for acl in acls["NetworkAcls"]:
            arn = f"arn:aws:ec2:{region}:{acct}:network-acl/{acl['NetworkAclId']}"
            if not acl.get("Associations"):
                continue
            ports = _nacl_open_mgmt(acl.get("Entries", []))
            if ports:
                emit(ctx, CHECKS, "AWS-EC2-003", arn, "AWS::EC2::NetworkAcl", region,
                     f"Network ACL {acl['NetworkAclId']} allows internet ingress to {', '.join(map(str, ports))}.",
                     "NACLs are stateless; the security group is still the main control.", {"ports": ports})
            else:
                passed(ctx, "AWS-EC2-003", arn)
    vpcs = _all(col, "AWS-EC2-030", f"aws:{region}", ec2, "describe_vpcs", "Vpcs")
    fls = _all(col, "AWS-EC2-030", f"aws:{region}", ec2, "describe_flow_logs", "FlowLogs")
    if _ok(vpcs) and _ok(fls):
        logged = {f.get("ResourceId") for f in fls["FlowLogs"]}
        for v in vpcs["Vpcs"]:
            arn = f"arn:aws:ec2:{region}:{acct}:vpc/{v['VpcId']}"
            if v["VpcId"] not in logged:
                emit(ctx, CHECKS, "AWS-EC2-030", arn, "AWS::EC2::VPC", region,
                     f"VPC {v['VpcId']} has no flow log.", "", {"IsDefault": v.get("IsDefault")})
            else:
                passed(ctx, "AWS-EC2-030", arn)
    imgs = _call(col, "AWS-EC2-040", f"aws:{region}", ec2.describe_images, Owners=["self"])
    if _ok(imgs):
        for im in imgs.get("Images", []):
            arn = f"arn:aws:ec2:{region}::image/{im['ImageId']}"
            if im.get("Public"):
                emit(ctx, CHECKS, "AWS-EC2-040", arn, "AWS::EC2::Image", region,
                     f"Image {im['ImageId']} ({im.get('Name')}) is public.", "", {"Public": True})
            else:
                passed(ctx, "AWS-EC2-040", arn)
    # Ask EC2 for this account's snapshots that any account can restore (one
    # paged call), then confirm each candidate's createVolumePermission so a
    # finding never rests on the filter alone. On a real account the filter
    # returns only public snapshots, so the confirmations stay few; if far more
    # come back the filter was not honoured and the rest are reported unchecked.
    snaps = _all(col, "AWS-EC2-041", f"aws:{region}", ec2, "describe_snapshots", "Snapshots",
                 OwnerIds=["self"], RestorableByUserIds=["all"])
    if _ok(snaps):
        cands = [s for s in snaps["Snapshots"] if s.get("OwnerId") in (None, acct)]
        cands.sort(key=lambda s: str(s.get("StartTime") or ""), reverse=True)
        found = 0
        for s in cands[:SNAPSHOT_CONFIRM_MAX]:
            arn = f"arn:aws:ec2:{region}:{acct}:snapshot/{s['SnapshotId']}"
            attr = _call(col, "AWS-EC2-041", arn, ec2.describe_snapshot_attribute,
                         SnapshotId=s["SnapshotId"], Attribute="createVolumePermission")
            if not _ok(attr):
                continue
            perms = attr.get("CreateVolumePermissions", [])
            if not any(p.get("Group") == "all" for p in perms):
                passed(ctx, "AWS-EC2-041", arn)
                continue
            found += 1
            name = next((t["Value"] for t in s.get("Tags", []) if t.get("Key") == "Name"), "")
            emit(ctx, CHECKS, "AWS-EC2-041", arn, "AWS::EC2::Snapshot", region,
                 f"Snapshot {s['SnapshotId']}{f' ({name})' if name else ''} can be restored by any AWS account.",
                 "DescribeSnapshotAttribute createVolumePermission contains Group=all",
                 {"SnapshotId": s["SnapshotId"], "VolumeSize": s.get("VolumeSize"),
                  "Encrypted": s.get("Encrypted"), "CreateVolumePermissions": perms})
        if len(cands) > SNAPSHOT_CONFIRM_MAX:
            ctx.record("AWS-EC2-041", f"aws:{region}", "skipped",
                       f"{len(cands)} snapshots matched the public filter; the newest "
                       f"{SNAPSHOT_CONFIRM_MAX} were confirmed and the rest were not checked")
        elif not cands:
            passed(ctx, "AWS-EC2-041", f"aws:{region}")


def _nacl_open_mgmt(entries: list[dict]) -> list[int]:
    """Ports 22/3389 that the lowest-numbered matching ingress rule allows from the internet."""
    out = []
    for port in (22, 3389):
        for e in sorted((e for e in entries if not e.get("Egress")), key=lambda e: e.get("RuleNumber", 32767)):
            src = e.get("CidrBlock") or e.get("Ipv6CidrBlock")
            if src not in ("0.0.0.0/0", "::/0"):
                continue
            proto = str(e.get("Protocol"))
            rng = e.get("PortRange") or {}
            covers = proto == "-1" or (proto == "6" and rng.get("From", 0) <= port <= rng.get("To", 65535))
            if not covers:
                continue
            if e.get("RuleAction") == "allow":
                out.append(port)
            break
    return out


# ---------------------------------------------------------------- other exposed services
def run_services(sess: AwsSession, ctx: ScanContext) -> None:
    col = Collector(sess, ctx, sess.account_id)
    acct = sess.account_id
    def _scan_region(region: str) -> None:
        reg = f"aws:{region}"
        ctx.set_current(f"Messaging {region}")
        sns = sess.client("sns", region)
        topics = _all(col, "sns.topics", reg, sns, "list_topics", "Topics")
        if _ok(topics):
            for t in topics["Topics"]:
                arn = t["TopicArn"]
                a = _call(col, "AWS-SNS-001", arn, sns.get_topic_attributes, TopicArn=arn)
                if _ok(a) and not _policy_exposure(ctx, "AWS-SNS-001", None, arn, "AWS::SNS::Topic", region,
                                                   f"topic {arn.split(':')[-1]}", a.get("Attributes", {}).get("Policy"), acct):
                    passed(ctx, "AWS-SNS-001", arn)
        sqs = sess.client("sqs", region)
        queues = _call(col, "sqs.queues", reg, sqs.list_queues)
        if _ok(queues):
            for url in queues.get("QueueUrls", [])[:MAX_ITEMS]:
                a = _call(col, "AWS-SQS-001", url, sqs.get_queue_attributes, QueueUrl=url, AttributeNames=["All"])
                if not _ok(a):
                    continue
                at = a.get("Attributes", {})
                arn = at.get("QueueArn", url)
                if not _policy_exposure(ctx, "AWS-SQS-001", None, arn, "AWS::SQS::Queue", region,
                                        f"queue {url.rsplit('/', 1)[-1]}", at.get("Policy"), acct):
                    passed(ctx, "AWS-SQS-001", arn)
                with ctx.evaluate(arn, "AWS-SQS-002"):
                    if at.get("SqsManagedSseEnabled") != "true" and not at.get("KmsMasterKeyId"):
                        emit(ctx, CHECKS, "AWS-SQS-002", arn, "AWS::SQS::Queue", region,
                             f"Queue {url.rsplit('/', 1)[-1]} has no server-side encryption.", "",
                             {"SqsManagedSseEnabled": at.get("SqsManagedSseEnabled"), "KmsMasterKeyId": None})

        ctx.set_current(f"Data services {region}")
        osc = sess.client("opensearch", region)
        names = _call(col, "opensearch.domains", reg, osc.list_domain_names)
        if _ok(names):
            dn = [d["DomainName"] for d in names.get("DomainNames", [])]
            for i in range(0, len(dn), 5):
                ds = _call(col, "AWS-OS-001", reg, osc.describe_domains, DomainNames=dn[i:i + 5])
                if not _ok(ds):
                    continue
                for d in ds.get("DomainStatusList", []):
                    arn = d.get("ARN", d.get("DomainName"))
                    in_vpc = bool((d.get("VPCOptions") or {}).get("VPCId"))
                    if not in_vpc:
                        doc = _doc(d.get("AccessPolicies"))
                        if doc and any(g.public for g in parse_policy(doc, acct)):
                            emit(ctx, CHECKS, "AWS-OS-001", arn, "AWS::OpenSearchService::Domain", region,
                                 f"Domain '{d.get('DomainName')}' has a public endpoint and an access policy with Principal '*'.",
                                 "Fine-grained access control, if enabled, may still require a login.",
                                 {"Endpoint": d.get("Endpoint"), "AdvancedSecurity": (d.get("AdvancedSecurityOptions") or {}).get("Enabled")})
                        else:
                            passed(ctx, "AWS-OS-001", arn)
                    else:
                        passed(ctx, "AWS-OS-001", arn)
                    with ctx.evaluate(arn, "AWS-OS-002", "AWS-OS-003"):
                        if not (d.get("EncryptionAtRestOptions") or {}).get("Enabled"):
                            emit(ctx, CHECKS, "AWS-OS-002", arn, "AWS::OpenSearchService::Domain", region,
                                 f"Domain '{d.get('DomainName')}' has encryption at rest off.", "")
                        if not (d.get("DomainEndpointOptions") or {}).get("EnforceHTTPS"):
                            emit(ctx, CHECKS, "AWS-OS-003", arn, "AWS::OpenSearchService::Domain", region,
                                 f"Domain '{d.get('DomainName')}' accepts plain HTTP.", "")
        rs = sess.client("redshift", region)
        cl = _all(col, "redshift.clusters", reg, rs, "describe_clusters", "Clusters")
        if _ok(cl):
            for c in cl["Clusters"]:
                arn = f"arn:aws:redshift:{region}:{acct}:cluster:{c['ClusterIdentifier']}"
                with ctx.evaluate(arn, "AWS-RS-001", "AWS-RS-002"):
                    if c.get("PubliclyAccessible"):
                        emit(ctx, CHECKS, "AWS-RS-001", arn, "AWS::Redshift::Cluster", region,
                             f"Cluster '{c['ClusterIdentifier']}' has PubliclyAccessible=true.",
                             "Reachability also depends on its security groups.", {"Endpoint": c.get("Endpoint")})
                    if not c.get("Encrypted"):
                        emit(ctx, CHECKS, "AWS-RS-002", arn, "AWS::Redshift::Cluster", region,
                             f"Cluster '{c['ClusterIdentifier']}' is not encrypted.", "")
        ecc = sess.client("elasticache", region)
        rgs = _all(col, "elasticache.groups", reg, ecc, "describe_replication_groups", "ReplicationGroups")
        if _ok(rgs):
            for g in rgs["ReplicationGroups"]:
                arn = g.get("ARN", g["ReplicationGroupId"])
                with ctx.evaluate(arn, "AWS-ECC-001", "AWS-ECC-002"):
                    if not g.get("TransitEncryptionEnabled"):
                        emit(ctx, CHECKS, "AWS-ECC-001", arn, "AWS::ElastiCache::ReplicationGroup", region,
                             f"Replication group '{g['ReplicationGroupId']}' has in-transit encryption off.", "")
                    if not g.get("AtRestEncryptionEnabled"):
                        emit(ctx, CHECKS, "AWS-ECC-002", arn, "AWS::ElastiCache::ReplicationGroup", region,
                             f"Replication group '{g['ReplicationGroupId']}' has at-rest encryption off.", "")
        efs = sess.client("efs", region)
        fss = _all(col, "efs.filesystems", reg, efs, "describe_file_systems", "FileSystems")
        if _ok(fss):
            for f in fss["FileSystems"]:
                arn = f.get("FileSystemArn", f["FileSystemId"])
                if not f.get("Encrypted"):
                    emit(ctx, CHECKS, "AWS-EFS-001", arn, "AWS::EFS::FileSystem", region,
                         f"File system {f['FileSystemId']} is not encrypted.", "")
                else:
                    passed(ctx, "AWS-EFS-001", arn)
        ddb = sess.client("dynamodb", region)
        tables = _all(col, "dynamodb.tables", reg, ddb, "list_tables", "TableNames")
        if _ok(tables):
            for t in tables["TableNames"]:
                arn = f"arn:aws:dynamodb:{region}:{acct}:table/{t}"
                b = _call(col, "AWS-DDB-001", arn, ddb.describe_continuous_backups, TableName=t)
                if not _ok(b):
                    continue
                st = ((b.get("ContinuousBackupsDescription") or {}).get("PointInTimeRecoveryDescription") or {}).get(
                    "PointInTimeRecoveryStatus")
                if st != "ENABLED":
                    emit(ctx, CHECKS, "AWS-DDB-001", arn, "AWS::DynamoDB::Table", region,
                         f"Table '{t}' has point-in-time recovery {st or 'off'}.", "")
                else:
                    passed(ctx, "AWS-DDB-001", arn)

        ctx.set_current(f"Edge and APIs {region}")
        elb = sess.client("elbv2", region)
        lbs = _all(col, "elb.lbs", reg, elb, "describe_load_balancers", "LoadBalancers")
        if _ok(lbs):
            for lb in lbs["LoadBalancers"]:
                arn = lb["LoadBalancerArn"]
                ls = _all(col, "AWS-ELB-001", arn, elb, "describe_listeners", "Listeners", LoadBalancerArn=arn)
                if not _ok(ls):
                    continue
                with ctx.evaluate(arn, "AWS-ELB-001", "AWS-ELB-002"):
                    for li in ls["Listeners"]:
                        if li.get("Protocol") == "HTTP" and lb.get("Scheme") == "internet-facing":
                            redirect = any(a.get("Type") == "redirect" and (a.get("RedirectConfig") or {}).get("Protocol") == "HTTPS"
                                           for a in li.get("DefaultActions", []))
                            if not redirect:
                                emit(ctx, CHECKS, "AWS-ELB-001", arn, "AWS::ElasticLoadBalancingV2::LoadBalancer", region,
                                     f"Load balancer '{lb.get('LoadBalancerName')}' serves HTTP on port {li.get('Port')} without redirecting to HTTPS.",
                                     "", {"Port": li.get("Port")}, dedup=str(li.get("Port")))
                        if li.get("Protocol") in ("HTTPS", "TLS"):
                            pol = li.get("SslPolicy") or ""
                            if pol in WEAK_ELB_POLICIES:
                                emit(ctx, CHECKS, "AWS-ELB-002", arn, "AWS::ElasticLoadBalancingV2::LoadBalancer", region,
                                     f"Listener on port {li.get('Port')} of '{lb.get('LoadBalancerName')}' uses {pol}.",
                                     "", {"SslPolicy": pol}, dedup=str(li.get("Port")))
        agw = sess.client("apigateway", region)
        apis = _all(col, "apigw.rest", reg, agw, "get_rest_apis", "items")
        if _ok(apis):
            for api in apis["items"]:
                if "PRIVATE" in ((api.get("endpointConfiguration") or {}).get("types") or []):
                    continue
                arn = f"arn:aws:apigateway:{region}::/restapis/{api['id']}"
                res = _all(col, "AWS-APIGW-001", arn, agw, "get_resources", "items", restApiId=api["id"], embed=["methods"])
                if not _ok(res):
                    continue
                open_m = [f"{m} {r.get('path')}" for r in res["items"]
                          for m, md in (r.get("resourceMethods") or {}).items()
                          if m != "OPTIONS" and md.get("authorizationType", "NONE") == "NONE" and not md.get("apiKeyRequired")]
                if open_m:
                    emit(ctx, CHECKS, "AWS-APIGW-001", arn, "AWS::ApiGateway::RestApi", region,
                         f"REST API '{api.get('name')}' has {len(open_m)} method(s) with no authorisation and no API key.",
                         ", ".join(open_m[:20]), {"methods": open_m[:50]})
                else:
                    passed(ctx, "AWS-APIGW-001", arn)
        agw2 = sess.client("apigatewayv2", region)
        apis2 = _all(col, "apigw.http", reg, agw2, "get_apis", "Items")
        if _ok(apis2):
            for api in apis2["Items"]:
                arn = f"arn:aws:apigateway:{region}::/apis/{api['ApiId']}"
                routes = _all(col, "AWS-APIGW-002", arn, agw2, "get_routes", "Items", ApiId=api["ApiId"])
                if not _ok(routes):
                    continue
                open_r = [r.get("RouteKey") for r in routes["Items"]
                          if r.get("AuthorizationType", "NONE") == "NONE" and not r.get("ApiKeyRequired")
                          and not str(r.get("RouteKey", "")).startswith("OPTIONS")]
                if open_r:
                    emit(ctx, CHECKS, "AWS-APIGW-002", arn, "AWS::ApiGatewayV2::Api", region,
                         f"API '{api.get('Name')}' ({api.get('ProtocolType')}) has {len(open_r)} route(s) with no authorisation.",
                         ", ".join(open_r[:20]), {"routes": open_r[:50]})
                else:
                    passed(ctx, "AWS-APIGW-002", arn)
        acm = sess.client("acm", region)
        certs = _all(col, "acm.certs", reg, acm, "list_certificates", "CertificateSummaryList")
        if _ok(certs):
            now = datetime.now(timezone.utc)
            for c in certs["CertificateSummaryList"]:
                d = _call(col, "AWS-ACM-001", c["CertificateArn"], acm.describe_certificate, CertificateArn=c["CertificateArn"])
                if not _ok(d):
                    continue
                cert = d.get("Certificate", {})
                na = cert.get("NotAfter")
                if not na or not cert.get("InUseBy"):
                    continue
                try:
                    left = (datetime.fromisoformat(na.replace("Z", "+00:00")) - now).days
                except ValueError:
                    continue
                if left <= 30:
                    emit(ctx, CHECKS, "AWS-ACM-001", c["CertificateArn"], "AWS::CertificateManager::Certificate", region,
                         f"Certificate for {cert.get('DomainName')} {'expired' if left < 0 else 'expires'} "
                         f"{abs(left)} day(s) {'ago' if left < 0 else 'from now'} and is in use.",
                         f"RenewalEligibility={cert.get('RenewalEligibility')}", {"NotAfter": na, "InUseBy": cert.get("InUseBy")[:5]})
                else:
                    passed(ctx, "AWS-ACM-001", c["CertificateArn"])
    for_each_region(sess, ctx, _scan_region)

    # CloudFront is global
    cf = sess.client("cloudfront", "us-east-1")
    ctx.set_current("CloudFront")
    dl = _call(col, "cloudfront.distributions", f"aws:account:{acct}", cf.list_distributions)
    if _ok(dl):
        for d in (dl.get("DistributionList") or {}).get("Items", []) or []:
            arn = d.get("ARN", d.get("Id"))
            with ctx.evaluate(arn, "AWS-CF-001", "AWS-CF-002"):
                behaviours = [d.get("DefaultCacheBehavior", {})] + ((d.get("CacheBehaviors") or {}).get("Items") or [])
                if any(b.get("ViewerProtocolPolicy") == "allow-all" for b in behaviours):
                    emit(ctx, CHECKS, "AWS-CF-001", arn, "AWS::CloudFront::Distribution", "global",
                         f"Distribution {d.get('DomainName')} allows HTTP for at least one path.", "")
                vc = d.get("ViewerCertificate") or {}
                mp = vc.get("MinimumProtocolVersion", "")
                if not vc.get("CloudFrontDefaultCertificate") and mp in ("SSLv3", "TLSv1", "TLSv1_2016", "TLSv1.1_2016"):
                    emit(ctx, CHECKS, "AWS-CF-002", arn, "AWS::CloudFront::Distribution", "global",
                         f"Distribution {d.get('DomainName')} accepts {mp}.", "", {"MinimumProtocolVersion": mp})
