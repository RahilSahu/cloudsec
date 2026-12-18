"""AWS adapter against moto (a local AWS emulator). No real AWS account is used."""
import json

import boto3
import pytest
from botocore.exceptions import ClientError
from moto import mock_aws

from app.core.plugin import AuthError
from app.providers.aws import policy
from app.providers.aws.plugin import PLUGIN
from tests.conftest import make_ctx

KEYS = {"access_key_id": "AKIAIOSFODNN7EXAMPLE", "secret_access_key": "testing-secret", "region": "us-east-1"}


class FakeAnon:
    """Stands in for unsigned S3 requests: moto ignores auth, so real unsigned calls would always 'succeed'."""

    def __init__(self, public: set[str]):
        self.public = public

    def __call__(self, region):
        return self

    def _deny(self, op):
        raise ClientError({"Error": {"Code": "AccessDenied", "Message": "denied"}}, op)

    def list_objects_v2(self, Bucket, MaxKeys):
        if Bucket in self.public:
            return {"KeyCount": 1, "Contents": [{"Key": "backup/prod.sql"}]}
        self._deny("ListObjectsV2")

    def head_object(self, Bucket, Key):
        if Bucket in self.public:
            return {"ContentLength": 42}
        self._deny("HeadObject")

    def get_bucket_acl(self, Bucket):
        self._deny("GetBucketAcl")


# ---- policy parser ---------------------------------------------------------------
def test_policy_public_without_conditions():
    g = policy.parse_policy({"Statement": [{"Effect": "Allow", "Principal": "*", "Action": "s3:GetObject",
                                            "Resource": "arn:aws:s3:::b/*"}]}, "123456789012")
    assert g[0].public and "read" in g[0].classes and not g[0].restricting_keys


def test_policy_restricted_by_org_condition_not_public_exposure():
    g = policy.parse_policy({"Statement": [{"Effect": "Allow", "Principal": "*", "Action": "s3:GetObject",
                                            "Resource": "arn:aws:s3:::b/*",
                                            "Condition": {"StringEquals": {"aws:PrincipalOrgID": "o-abc"}}}]}, "1")
    assert g[0].restricting_keys


def test_policy_tls_enforcement_detected():
    g = policy.parse_policy({"Statement": [{"Effect": "Deny", "Principal": "*", "Action": "s3:*",
                                            "Resource": ["arn:aws:s3:::b", "arn:aws:s3:::b/*"],
                                            "Condition": {"Bool": {"aws:SecureTransport": "false"}}}]}, "1")
    assert policy.enforces_tls(g)


# ---- auth ----------------------------------------------------------------------------
@mock_aws
def test_auth_success_and_long_term_key_warning():
    sess = PLUGIN.connect("access_keys", KEYS)
    ident = PLUGIN.verify(sess)
    assert ident.account_ref == "123456789012"
    assert any("Long-term" in w for w in ident.warnings)


@pytest.mark.parametrize("vals", [
    {**KEYS, "access_key_id": "not-a-key"},
    {**KEYS, "region": "mars-1"},
    {"access_key_id": KEYS["access_key_id"], "region": "us-east-1"},
])
def test_auth_rejects_bad_input(vals):
    with pytest.raises(AuthError):
        PLUGIN.connect("access_keys", vals)


def test_auth_failure_reports_without_secret(monkeypatch):
    # No moto here; point STS at a closed local port so the call fails fast without touching AWS.
    monkeypatch.setenv("AWS_ENDPOINT_URL_STS", "http://127.0.0.1:9")
    sess = PLUGIN.connect("access_keys", KEYS)
    with pytest.raises(AuthError) as ei:
        PLUGIN.verify(sess)
    assert "testing-secret" not in str(ei.value)


def test_profile_method_disabled_by_default():
    with pytest.raises(AuthError):
        PLUGIN.connect("profile", {"profile_name": "default"})


def test_permission_template_read_only():
    tpl = json.dumps(PLUGIN.permission_template(["s3", "iam", "ec2_network", "rds", "cloudtrail"]))
    for bad in ('"s3:PutObject"', '"s3:DeleteObject"', '"iam:Put', '"s3:*"', '"*"', '"s3:GetObject"'):
        assert bad not in tpl


# ---- S3 engine ---------------------------------------------------------------------
def _setup_buckets():
    s3 = boto3.client("s3", region_name="us-east-1")
    s3.create_bucket(Bucket="good-bkt")
    s3.put_public_access_block(Bucket="good-bkt", PublicAccessBlockConfiguration={
        "BlockPublicAcls": True, "IgnorePublicAcls": True, "BlockPublicPolicy": True, "RestrictPublicBuckets": True})
    s3.put_bucket_versioning(Bucket="good-bkt", VersioningConfiguration={"Status": "Enabled"})
    s3.put_bucket_encryption(Bucket="good-bkt", ServerSideEncryptionConfiguration={"Rules": [
        {"ApplyServerSideEncryptionByDefault": {"SSEAlgorithm": "aws:kms"}, "BucketKeyEnabled": True}]})
    s3.create_bucket(Bucket="open-bkt")
    s3.put_bucket_policy(Bucket="open-bkt", Policy=json.dumps({"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Principal": "*", "Action": ["s3:GetObject", "s3:ListBucket"],
         "Resource": ["arn:aws:s3:::open-bkt", "arn:aws:s3:::open-bkt/*"]}]}))
    s3.put_object(Bucket="open-bkt", Key="backup/prod.sql", Body=b"not read by the scanner")
    s3.put_object(Bucket="open-bkt", Key=".env", Body=b"x")
    s3.create_bucket(Bucket="out-of-scope")


def _run(options=None, flags=None, rf=None):
    from app.providers.aws.s3 import run_s3
    ctx = make_ctx(options=options or {}, scope_flags=flags or {}, resource_filter=rf or (lambda t, n: True))
    sess = PLUGIN.connect("access_keys", KEYS)
    PLUGIN.verify(sess)
    run_s3(sess, ctx, anon_factory=FakeAnon({"open-bkt"}))
    return ctx, ctx.drain()


@mock_aws
def test_s3_findings_on_public_bucket():
    _setup_buckets()
    ctx, (assets, findings, cov) = _run()
    by = {(f.check_id, f.resource_id.split(":")[-1]) for f in findings}
    assert ("AWS-S3-004", "open-bkt") in by
    pub = [f for f in findings if f.check_id == "AWS-S3-004"][0]
    assert pub.severity.value in ("high", "critical")
    assert not any(c[0] == "AWS-S3-030" for c in by)  # anonymous probes did not run without opt-in
    exp = {a.name: a.exposure for a in assets}
    assert exp["open-bkt"] == "public" and exp["good-bkt"] != "public"
    assert not [c for c in cov if c[2] == "error"], cov


@mock_aws
def test_s3_good_bucket_has_no_high_findings():
    _setup_buckets()
    _, (_, findings, _) = _run()
    good = [f for f in findings if f.resource_id.endswith(":good-bkt")]
    assert all(f.severity.value not in ("high", "critical") for f in good), [(f.check_id, f.severity) for f in good]


@mock_aws
def test_s3_anonymous_verification_needs_scope_and_option():
    _setup_buckets()
    _, (_, findings, _) = _run(options={"anonymous_verification": True}, flags={})
    assert not [f for f in findings if f.validation.value == "confirmed" and f.check_id.startswith("AWS-S3-03")]
    _, (_, findings, _) = _run(options={"anonymous_verification": True}, flags={"allow_anonymous_verification": True})
    conf = [f for f in findings if f.validation.value == "confirmed" and f.resource_id.endswith(":open-bkt")]
    assert conf, "anonymous listing of open-bkt should be confirmed"
    assert not [f for f in findings if f.validation.value == "confirmed" and f.resource_id.endswith(":good-bkt")
                and f.check_id.startswith("AWS-S3-03")]


@mock_aws
def test_s3_data_inspection_names_only():
    _setup_buckets()
    _, (_, findings, _) = _run(options={"data_inspection": True}, flags={"allow_data_inspection": True})
    sens = [f for f in findings if f.check_id == "AWS-S3-040"]
    assert sens and all("not read by the scanner" not in json.dumps(f.evidence, default=str) for f in sens)


@mock_aws
def test_s3_scope_exclusion():
    _setup_buckets()
    _, (assets, findings, _) = _run(rf=lambda t, n: n != "out-of-scope")
    assert "out-of-scope" not in {a.name for a in assets}
    assert not [f for f in findings if f.resource_id.endswith(":out-of-scope")]


@mock_aws
def test_s3_insufficient_permissions_recorded_as_errors(monkeypatch):
    _setup_buckets()
    from app.providers.aws import s3 as s3mod
    orig = s3mod.Collector.call

    def denied(self, check, arn, fn, *a, **kw):
        if getattr(fn, "__name__", "") == "get_bucket_encryption":
            raise_exc = ClientError({"Error": {"Code": "AccessDenied", "Message": "no"}}, "GetBucketEncryption")
            return orig(self, check, arn, lambda *a, **k: (_ for _ in ()).throw(raise_exc), *a, **kw)
        return orig(self, check, arn, fn, *a, **kw)
    monkeypatch.setattr(s3mod.Collector, "call", denied)
    _, (_, findings, cov) = _run()
    errs = [c for c in cov if c[2] == "error"]
    assert errs, "denied calls must surface as coverage errors"
    # a denied read must not be reported as 'no encryption'
    assert not [f for f in findings if f.check_id in ("AWS-S3-008", "AWS-S3-009") and f.resource_id.endswith(":good-bkt")]
    assert any(c[0] == "AWS-S3-008" and c[2] == "error" for c in cov)


# ---- general baselines (smoke) -------------------------------------------------------
@mock_aws
def test_general_modules_run_without_errors():
    iam = boto3.client("iam")
    iam.create_user(UserName="alice")
    iam.create_access_key(UserName="alice")
    ec2 = boto3.client("ec2", region_name="us-east-1")
    sg = ec2.create_security_group(GroupName="wide", Description="d")["GroupId"]
    ec2.authorize_security_group_ingress(GroupId=sg, IpPermissions=[
        {"IpProtocol": "tcp", "FromPort": 22, "ToPort": 22, "IpRanges": [{"CidrIp": "0.0.0.0/0"}]}])
    sess = PLUGIN.connect("access_keys", KEYS)
    PLUGIN.verify(sess)
    for mod in ("iam", "ec2_network", "rds", "cloudtrail"):
        ctx = make_ctx()
        PLUGIN.run_module(sess, mod, ctx)
        _, findings, cov = ctx.drain()
        if mod == "ec2_network":
            assert any(f.check_id == "AWS-EC2-001" and sg in f.resource_id for f in findings)
        if mod == "cloudtrail":
            assert any(f.check_id == "AWS-CT-001" for f in findings)


@mock_aws
def test_iam_key_age_limit_is_a_run_option(monkeypatch):
    from app.providers.aws import general
    boto3.client("iam").create_user(UserName="bob")
    boto3.client("iam").create_access_key(UserName="bob")
    monkeypatch.setattr(general, "_days_since", lambda v: 40 if v and v not in ("N/A", "no_information") else None)
    sess = PLUGIN.connect("access_keys", KEYS)
    PLUGIN.verify(sess)

    def iam004(options):
        ctx = make_ctx(options=options)
        PLUGIN.run_module(sess, "iam", ctx)
        return [f for f in ctx.drain()[1] if f.check_id == "AWS-IAM-004"]

    assert iam004({}) == []                                    # 40 days is inside the default 90
    hits = iam004({"access_key_max_age_days": 30})
    assert hits and "30 days" in hits[0].title


@mock_aws
def test_iam_credential_report_is_parsed():
    # Regression: the report's bytes Content used to be replaced by a placeholder,
    # so no per-user IAM check ever ran.
    iam = boto3.client("iam")
    iam.create_user(UserName="carol")
    iam.create_login_profile(UserName="carol", Password="Example-Passw0rd!")
    sess = PLUGIN.connect("access_keys", KEYS)
    PLUGIN.verify(sess)
    ctx = make_ctx()
    PLUGIN.run_module(sess, "iam", ctx)
    findings = ctx.drain()[1]
    assert any(f.check_id == "AWS-IAM-003" and f.resource_id.endswith("user/carol") for f in findings)


@mock_aws
def test_iam_policies_roles_and_rds_produce_findings():
    iam = boto3.client("iam")
    iam.create_user(UserName="dave")
    for name, stmt in (("admin-all", {"Effect": "Allow", "Action": "*", "Resource": "*"}),
                       ("escalate", {"Effect": "Allow", "Action": ["iam:CreatePolicyVersion"], "Resource": "*"}),
                       ("unattached-admin", {"Effect": "Allow", "Action": "*", "Resource": "*"})):
        arn = iam.create_policy(PolicyName=name, PolicyDocument=json.dumps(
            {"Version": "2012-10-17", "Statement": [stmt]}))["Policy"]["Arn"]
        if name != "unattached-admin":
            iam.attach_user_policy(UserName="dave", PolicyArn=arn)
    iam.create_role(RoleName="open-trust", AssumeRolePolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Principal": {"AWS": "*"}, "Action": "sts:AssumeRole"}]}))
    rds = boto3.client("rds", region_name="us-east-1")
    rds.create_db_instance(DBInstanceIdentifier="pubdb", DBInstanceClass="db.t3.micro", Engine="postgres",
                           MasterUsername="u", MasterUserPassword="Example-Passw0rd", AllocatedStorage=20,
                           PubliclyAccessible=True, StorageEncrypted=False)
    sess = PLUGIN.connect("access_keys", KEYS)
    PLUGIN.verify(sess)
    got, resources = set(), set()
    for mod in ("iam", "rds"):
        ctx = make_ctx()
        PLUGIN.run_module(sess, mod, ctx)
        for f in ctx.drain()[1]:
            got.add(f.check_id)
            resources.add(f.resource_id)
    assert not any("unattached-admin" in r for r in resources)
    assert {"AWS-IAM-020", "AWS-IAM-022", "AWS-IAM-010"} <= got
    assert {"AWS-RDS-001", "AWS-RDS-002"} <= got


@mock_aws
def test_root_user_credentials_are_refused(monkeypatch):
    sess = PLUGIN.connect("access_keys", KEYS)
    real_client = sess.client

    class RootSts:
        def get_caller_identity(self):
            return {"Account": "123456789012", "Arn": "arn:aws:iam::123456789012:root", "UserId": "123456789012"}

    monkeypatch.setattr(sess, "client", lambda name, **kw: RootSts() if name == "sts" else real_client(name, **kw))
    with pytest.raises(AuthError) as ei:
        PLUGIN.verify(sess)
    assert "root" in str(ei.value)
