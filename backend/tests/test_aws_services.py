"""moto-backed tests for the wider AWS checks (IAM inline/managed, KMS, Lambda,
secrets, containers, detection, EC2 extras and other services)."""
import io
import json
import zipfile

import boto3
from moto import mock_aws

from app.providers.aws.plugin import PLUGIN
from app.providers.aws.services import secret_like, _nacl_open_mgmt
from tests.conftest import make_ctx

KEYS = {"access_key_id": "AKIAIOSFODNN7EXAMPLE", "secret_access_key": "testing-secret", "region": "us-east-1"}
R = "us-east-1"
PUBLIC = lambda action, res: json.dumps({"Version": "2012-10-17", "Statement": [  # noqa: E731
    {"Sid": "open", "Effect": "Allow", "Principal": "*", "Action": action, "Resource": res}]})
SECRET_VALUE = "sup3r-s3cret-value-never-stored"


def _session():
    sess = PLUGIN.connect("access_keys", KEYS)
    PLUGIN.verify(sess)
    return sess


def _run(module):
    ctx = make_ctx()
    PLUGIN.run_module(_session(), module, ctx)
    assets, findings, cov = ctx.drain()
    return assets, findings, cov


def _ids(findings):
    return {f.check_id for f in findings}


def _zip():
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        z.writestr("lambda_function.py", "def handler(e, c):\n    return 1\n")
    return buf.getvalue()


def _role():
    iam = boto3.client("iam")
    return iam.create_role(RoleName="lambda-exec", AssumeRolePolicyDocument=json.dumps({
        "Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
                                                "Action": "sts:AssumeRole"}]}))["Role"]["Arn"]


def test_secret_like_names():
    assert secret_like("DB_PASSWORD") and secret_like("stripe_api_key") and secret_like("GITHUB_TOKEN")
    assert not secret_like("DB_PASSWORD_ARN") and not secret_like("LOG_LEVEL") and not secret_like("SECRET_NAME")


def test_nacl_rule_order_is_respected():
    deny_first = [{"RuleNumber": 50, "Protocol": "6", "PortRange": {"From": 22, "To": 22}, "CidrBlock": "0.0.0.0/0",
                   "RuleAction": "deny", "Egress": False},
                  {"RuleNumber": 100, "Protocol": "-1", "CidrBlock": "0.0.0.0/0", "RuleAction": "allow", "Egress": False}]
    assert _nacl_open_mgmt(deny_first) == [3389]


def test_iam_inline_and_managed_admin_policies(monkeypatch):
    monkeypatch.setenv("MOTO_IAM_LOAD_MANAGED_POLICIES", "true")
    with mock_aws():
        _iam_inline_and_managed()


def _iam_inline_and_managed():
    iam = boto3.client("iam")
    iam.create_user(UserName="erin")
    iam.put_user_policy(UserName="erin", PolicyName="inline-admin", PolicyDocument=json.dumps(
        {"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}]}))
    iam.create_group(GroupName="ops")
    iam.put_group_policy(GroupName="ops", PolicyName="escalate", PolicyDocument=json.dumps(
        {"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": ["iam:PassRole", "ec2:RunInstances"],
                                                 "Resource": "*"}]}))
    iam.create_user(UserName="frank")
    iam.attach_user_policy(UserName="frank", PolicyArn="arn:aws:iam::aws:policy/AdministratorAccess")
    _, findings, _ = _run("iam")
    by = {(f.check_id, f.resource_id.split("#")[0].rsplit("/", 1)[-1]) for f in findings}
    assert ("AWS-IAM-025", "erin") in by
    assert ("AWS-IAM-027", "ops") in by
    assert ("AWS-IAM-023", "frank") in by
    assert ("AWS-IAM-024", "frank") in by
    adm = next(f for f in findings if f.check_id == "AWS-IAM-023")
    assert adm.severity.value == "high"


@mock_aws
def test_kms_rotation_and_public_key_policy():
    kms = boto3.client("kms", region_name=R)
    k = kms.create_key(Description="app")["KeyMetadata"]["KeyId"]
    kms.put_key_policy(KeyId=k, PolicyName="default", Policy=PUBLIC("kms:*", "*"))
    good = kms.create_key(Description="good")["KeyMetadata"]["KeyId"]
    kms.enable_key_rotation(KeyId=good)
    _, findings, cov = _run("kms")
    assert any(f.check_id == "AWS-KMS-001" and k in f.resource_id for f in findings)
    assert not any(f.check_id == "AWS-KMS-001" and good in f.resource_id for f in findings)
    assert any(f.check_id == "AWS-KMS-002" and k in f.resource_id for f in findings)


@mock_aws
def test_lambda_checks_and_env_values_never_stored():
    lam = boto3.client("lambda", region_name=R)
    lam.create_function(FunctionName="legacy", Runtime="python3.8", Role=_role(), Handler="lambda_function.handler",
                        Code={"ZipFile": _zip()}, Environment={"Variables": {"DB_PASSWORD": SECRET_VALUE, "LOG_LEVEL": "info"}})
    lam.create_function_url_config(FunctionName="legacy", AuthType="NONE")
    lam.add_permission(FunctionName="legacy", StatementId="open", Action="lambda:InvokeFunction", Principal="*")
    assets, findings, _ = _run("lambda")
    assert {"AWS-LMB-001", "AWS-LMB-002", "AWS-LMB-003", "AWS-LMB-004"} <= _ids(findings)
    blob = json.dumps([f.__dict__ for f in findings] + [a.__dict__ for a in assets], default=str)
    assert SECRET_VALUE not in blob and "DB_PASSWORD" in blob


@mock_aws
def test_secrets_manager_and_ssm():
    sm = boto3.client("secretsmanager", region_name=R)
    arn = sm.create_secret(Name="prod/db", SecretString=SECRET_VALUE)["ARN"]
    sm.put_resource_policy(SecretId=arn, ResourcePolicy=PUBLIC("secretsmanager:GetSecretValue", "*"))
    ssm = boto3.client("ssm", region_name=R)
    ssm.put_parameter(Name="/app/db_password", Value=SECRET_VALUE, Type="String")
    ssm.put_parameter(Name="/app/api_key", Value=SECRET_VALUE, Type="SecureString")
    ssm.create_document(Name="shared-doc", DocumentType="Command", Content=json.dumps(
        {"schemaVersion": "2.2", "description": "d", "mainSteps": [
            {"action": "aws:runShellScript", "name": "s", "inputs": {"runCommand": ["echo hi"]}}]}))
    ssm.modify_document_permission(Name="shared-doc", PermissionType="Share", AccountIdsToAdd=["all"])
    assets, findings, _ = _run("secrets")
    ids = _ids(findings)
    assert {"AWS-SEC-001", "AWS-SEC-002", "AWS-SSM-001", "AWS-SSM-002"} <= ids
    ssm_hits = [f.resource_id for f in findings if f.check_id == "AWS-SSM-001"]
    assert any("db_password" in r for r in ssm_hits) and not any("api_key" in r for r in ssm_hits)
    blob = json.dumps([f.__dict__ for f in findings] + [a.__dict__ for a in assets], default=str)
    assert SECRET_VALUE not in blob


@mock_aws
def test_containers():
    ecr = boto3.client("ecr", region_name=R)
    ecr.create_repository(repositoryName="app")
    ecr.set_repository_policy(repositoryName="app", policyText=PUBLIC(["ecr:BatchGetImage"], "*").replace(
        ', "Resource": "*"', ""))
    ecs = boto3.client("ecs", region_name=R)
    ecs.register_task_definition(family="web", containerDefinitions=[{
        "name": "web", "image": "nginx", "memory": 128, "privileged": True,
        "environment": [{"name": "API_TOKEN", "value": SECRET_VALUE}]}])
    eks = boto3.client("eks", region_name=R)
    eks.create_cluster(name="prod", roleArn="arn:aws:iam::123456789012:role/eks",
                       resourcesVpcConfig={"subnetIds": [], "endpointPublicAccess": True})
    assets, findings, _ = _run("eks_ecs_ecr")
    ids = _ids(findings)
    assert {"AWS-ECR-001", "AWS-ECR-002", "AWS-ECR-003", "AWS-ECS-001", "AWS-ECS-002", "AWS-EKS-001"} <= ids
    blob = json.dumps([f.__dict__ for f in findings] + [a.__dict__ for a in assets], default=str)
    assert SECRET_VALUE not in blob


@mock_aws
def test_detection_services_missing():
    _, findings, cov = _run("detection")
    ids = _ids(findings)
    assert "AWS-DET-001" in ids and "AWS-DET-002" in ids
    # every detection check is either a finding, a pass or a recorded error: never silently skipped
    seen = ids | {c[0] for c in cov}
    for cid in ("AWS-DET-001", "AWS-DET-002", "AWS-DET-003", "AWS-DET-004"):
        assert cid in seen, cid


@mock_aws
def test_ec2_extras():
    ec2 = boto3.client("ec2", region_name=R)
    vol = ec2.create_volume(AvailabilityZone="us-east-1a", Size=1)["VolumeId"]
    snap = ec2.create_snapshot(VolumeId=vol)["SnapshotId"]
    ec2.modify_snapshot_attribute(SnapshotId=snap, Attribute="createVolumePermission", OperationType="add",
                                  GroupNames=["all"])
    _, findings, _ = _run("ec2_network")
    ids = _ids(findings)
    assert any(f.check_id == "AWS-EC2-041" and snap in f.resource_id for f in findings)
    assert "AWS-EC2-030" in ids          # default VPC has no flow logs
    assert "AWS-EC2-002" in ids          # default SG keeps its default rules


@mock_aws
def test_other_services():
    sns = boto3.client("sns", region_name=R)
    t = sns.create_topic(Name="alerts")["TopicArn"]
    sns.set_topic_attributes(TopicArn=t, AttributeName="Policy", AttributeValue=PUBLIC("sns:Publish", t))
    sqs = boto3.client("sqs", region_name=R)
    q = sqs.create_queue(QueueName="jobs")["QueueUrl"]
    qarn = sqs.get_queue_attributes(QueueUrl=q, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]
    sqs.set_queue_attributes(QueueUrl=q, Attributes={"Policy": PUBLIC("sqs:SendMessage", qarn)})
    boto3.client("efs", region_name=R).create_file_system(CreationToken="t", Encrypted=False)
    boto3.client("dynamodb", region_name=R).create_table(
        TableName="orders", KeySchema=[{"AttributeName": "id", "KeyType": "HASH"}],
        AttributeDefinitions=[{"AttributeName": "id", "AttributeType": "S"}], BillingMode="PAY_PER_REQUEST")
    boto3.client("redshift", region_name=R).create_cluster(
        ClusterIdentifier="dw", NodeType="dc2.large", MasterUsername="u", MasterUserPassword="Example-Passw0rd",
        PubliclyAccessible=True, Encrypted=False)
    agw = boto3.client("apigateway", region_name=R)
    api = agw.create_rest_api(name="public-api")["id"]
    root = agw.get_resources(restApiId=api)["items"][0]["id"]
    agw.put_method(restApiId=api, resourceId=root, httpMethod="GET", authorizationType="NONE")
    _, findings, _ = _run("services")
    ids = _ids(findings)
    assert {"AWS-SNS-001", "AWS-SQS-001", "AWS-EFS-001", "AWS-DDB-001", "AWS-RS-001", "AWS-RS-002",
            "AWS-APIGW-001"} <= ids


@mock_aws
def test_unsupported_api_is_recorded_not_raised(monkeypatch):
    sess = _session()
    real = sess.client

    def client(service, region=None):
        c = real(service, region)
        if service == "guardduty":
            def boom(**kw):
                raise NotImplementedError("emulator gap")
            c.list_detectors = boom
        return c
    monkeypatch.setattr(sess, "client", client)
    ctx = make_ctx()
    PLUGIN.run_module(sess, "detection", ctx)
    _, findings, cov = ctx.drain()
    assert any(c[0] == "AWS-DET-001" and c[2] == "error" for c in cov)
    assert not any(f.check_id == "AWS-DET-001" for f in findings)


def test_permission_template_denies_secret_reads():
    doc = json.loads(PLUGIN.permission_template([m.id for m in PLUGIN.modules()])["documents"][0]["content"])
    allow = [a for s in doc["Statement"] if s["Effect"] == "Allow" for a in s["Action"]]
    deny = [a for s in doc["Statement"] if s["Effect"] == "Deny" for a in s["Action"]]
    assert all(any(a.split(":")[1].startswith(p) for p in ("Get", "List", "Describe", "Generate", "GET"))
               or a == "s3:ListBucket" for a in allow), allow
    assert "secretsmanager:GetSecretValue" in deny and "ssm:GetParameter" in deny and "kms:Decrypt" in deny
    gw = next(s for s in doc["Statement"] if "apigateway:GET" in s["Action"])
    assert gw["Resource"] != "*" and not any("apikeys" in r for r in gw["Resource"])
