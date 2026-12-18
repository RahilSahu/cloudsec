"""Plant a deliberately misconfigured AWS lab in a LOCAL emulator.

Only ever point this at a moto or LocalStack server you started yourself:

    moto_server -H 127.0.0.1 -p 5055
    python scripts/lab/aws_lab.py http://127.0.0.1:5055

It refuses any endpoint that is not on localhost, so it cannot create
resources in a real AWS account. Resources whose names start with ``lab-``
carry planted mistakes; resources whose names start with ``clean-`` are
hardened and should produce no resource-level findings beyond the ones
listed in CLEAN_ALLOWED.

``EXPECTED`` maps each check ID that must fire to the resource names it must
fire on. ``run_lab.py`` compares a real scan with this list.
"""
from __future__ import annotations

import io
import json
import sys
import zipfile
from urllib.parse import urlparse

import boto3

ACCOUNT = "123456789012"
OUTSIDE = "999999999999"
REGION = "us-east-1"

# check ID -> resource name fragments that must appear in a finding's resource
EXPECTED: dict[str, list[str]] = {
    # S3
    "AWS-S3-003": ["lab-public-bucket"],
    "AWS-S3-004": ["lab-public-bucket"],
    "AWS-S3-005": ["lab-xacct-bucket"],
    "AWS-S3-006": ["lab-xacct-bucket"],
    "AWS-S3-021": ["lab-public-bucket"],
    "AWS-S3-022": ["lab-public-bucket"],
    # IAM
    "AWS-IAM-003": ["lab-admin-user"],
    "AWS-IAM-007": [""],
    "AWS-IAM-010": ["lab-open-trust"],
    "AWS-IAM-011": ["lab-xacct-role"],
    "AWS-IAM-020": ["lab-admin-policy"],
    "AWS-IAM-022": ["lab-escalation"],
    "AWS-IAM-025": ["lab-admin-user"],
    # EC2 / network
    "AWS-EC2-001": ["lab-open-ssh", "lab-open-all"],
    "AWS-EC2-010": ["lab-imdsv1"],
    "AWS-EC2-020": ["lab-unencrypted-vol"],
    "AWS-EC2-021": [""],
    "AWS-EC2-041": ["lab-public-snap"],
    # RDS
    "AWS-RDS-001": ["lab-public-db"],
    "AWS-RDS-002": ["lab-public-db"],
    "AWS-RDS-003": ["lab-public-db"],
    "AWS-RDS-004": ["lab-public-db"],
    # CloudTrail
    "AWS-CT-001": [""],
    "AWS-CT-002": ["lab-trail"],
    "AWS-CT-003": ["lab-trail"],
    "AWS-CT-004": ["lab-trail"],
    # KMS
    "AWS-KMS-001": ["lab-norotate-key"],
    "AWS-KMS-002": ["lab-open-key"],
    # Lambda
    "AWS-LMB-001": ["lab-old-runtime"],
    "AWS-LMB-002": ["lab-old-runtime"],
    "AWS-LMB-003": ["lab-open-fn"],
    "AWS-LMB-004": ["lab-open-fn"],
    "AWS-LMB-005": ["lab-xacct-fn"],
    # Secrets / SSM
    "AWS-SEC-002": ["lab-open-secret"],
    "AWS-SSM-001": ["/lab/db_password"],
    # Containers
    "AWS-ECR-001": ["lab-open-repo"],
    "AWS-ECR-002": ["lab-open-repo"],
    "AWS-ECR-003": ["lab-open-repo"],
    "AWS-ECS-001": ["lab-task"],
    "AWS-ECS-002": ["lab-task"],
    "AWS-ECS-003": ["lab-task"],
    "AWS-EKS-001": ["lab-eks"],
    "AWS-EKS-002": ["lab-eks"],
    "AWS-EKS-003": ["lab-eks"],
    # Messaging / data
    "AWS-SNS-001": ["lab-open-topic"],
    "AWS-SQS-001": ["lab-open-queue"],
    "AWS-SQS-002": ["lab-open-queue"],
    "AWS-DDB-001": ["lab-table"],
}

# Checks that are still true of a "clean-" resource in this lab, because the
# lab cannot fully harden it in an emulator (no MFA device for MFA Delete, no
# Object Lock, no CloudTrail data events, no organisation). Anything else on a
# clean- resource is a false positive.
CLEAN_ALLOWED = {
    "AWS-S3-013", "AWS-S3-014", "AWS-S3-018", "AWS-S3-025", "AWS-S3-029",
    "AWS-SEC-001", "AWS-SEC-004", "AWS-IAM-012",
}


def _guard(endpoint: str) -> None:
    host = urlparse(endpoint).hostname or ""
    if host not in ("127.0.0.1", "localhost", "::1", "host.docker.internal", "moto"):
        sys.exit(f"refusing to seed a non-local endpoint: {host}")


def _zip() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        z.writestr("index.py", "def handler(e, c):\n    return 1\n")
    return buf.getvalue()


def fix(endpoint: str) -> None:
    """Remediate two planted flaws so a re-scan can show them closed as fixed."""
    _guard(endpoint)
    s = boto3.Session(aws_access_key_id="AKIALABLAB0000000001", aws_secret_access_key="lab-secret",
                      region_name=REGION)
    kms = s.client("kms", endpoint_url=endpoint)
    key = next(a["TargetKeyId"] for a in kms.list_aliases()["Aliases"] if a["AliasName"] == "alias/lab-norotate-key")
    kms.enable_key_rotation(KeyId=key)
    ec2 = s.client("ec2", endpoint_url=endpoint)
    res = ec2.describe_instances(Filters=[{"Name": "tag:Name", "Values": ["lab-imdsv1"]}])["Reservations"]
    for inst in (i for r in res for i in r["Instances"]):
        ec2.modify_instance_metadata_options(InstanceId=inst["InstanceId"], HttpTokens="required")


def seed(endpoint: str) -> None:
    _guard(endpoint)
    s = boto3.Session(aws_access_key_id="AKIALABLAB0000000001", aws_secret_access_key="lab-secret",
                      region_name=REGION)
    c = lambda svc: s.client(svc, endpoint_url=endpoint)  # noqa: E731

    # ---------------------------------------------------------------- S3
    s3 = c("s3")
    s3.create_bucket(Bucket="lab-public-bucket", ObjectOwnership="ObjectWriter")
    s3.put_public_access_block(Bucket="lab-public-bucket", PublicAccessBlockConfiguration={
        "BlockPublicAcls": False, "IgnorePublicAcls": False, "BlockPublicPolicy": False,
        "RestrictPublicBuckets": False})
    s3.put_bucket_acl(Bucket="lab-public-bucket", ACL="public-read")
    s3.put_bucket_policy(Bucket="lab-public-bucket", Policy=json.dumps({"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Principal": "*", "Action": "s3:GetObject",
         "Resource": "arn:aws:s3:::lab-public-bucket/*"}]}))
    s3.put_bucket_website(Bucket="lab-public-bucket",
                          WebsiteConfiguration={"IndexDocument": {"Suffix": "index.html"}})
    s3.put_bucket_cors(Bucket="lab-public-bucket", CORSConfiguration={"CORSRules": [
        {"AllowedMethods": ["GET", "PUT"], "AllowedOrigins": ["*"]}]})
    s3.put_object(Bucket="lab-public-bucket", Key="index.html", Body=b"lab")

    s3.create_bucket(Bucket="lab-xacct-bucket")
    s3.put_bucket_policy(Bucket="lab-xacct-bucket", Policy=json.dumps({"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Principal": {"AWS": f"arn:aws:iam::{OUTSIDE}:root"}, "Action": "s3:*",
         "Resource": ["arn:aws:s3:::lab-xacct-bucket", "arn:aws:s3:::lab-xacct-bucket/*"]}]}))

    kms = c("kms")
    clean_key = kms.create_key(Description="clean-s3-key")["KeyMetadata"]["KeyId"]
    kms.enable_key_rotation(KeyId=clean_key)
    kms.create_alias(AliasName="alias/clean-s3-key", TargetKeyId=clean_key)

    s3.create_bucket(Bucket="clean-logs", ObjectOwnership="BucketOwnerEnforced")
    s3.create_bucket(Bucket="clean-bucket", ObjectOwnership="BucketOwnerEnforced")
    s3.put_object(Bucket="clean-bucket", Key="data.csv", Body=b"a,b")   # before the TLS-only policy
    # Logging is set before the bucket policies: the emulator's logging
    # permission check cannot parse a "Principal": "*" statement.
    log_stmt = {"Sid": "S3ServerAccessLogs", "Effect": "Allow", "Principal": {"Service": "logging.s3.amazonaws.com"},
                "Action": "s3:PutObject", "Resource": "arn:aws:s3:::clean-logs/*",
                "Condition": {"StringEquals": {"aws:SourceAccount": ACCOUNT}}}
    s3.put_bucket_policy(Bucket="clean-logs", Policy=json.dumps({"Version": "2012-10-17", "Statement": [log_stmt]}))
    s3.put_bucket_logging(Bucket="clean-bucket", BucketLoggingStatus={"LoggingEnabled": {
        "TargetBucket": "clean-logs", "TargetPrefix": "clean-bucket/"}})
    s3.put_bucket_logging(Bucket="clean-logs", BucketLoggingStatus={"LoggingEnabled": {
        "TargetBucket": "clean-logs", "TargetPrefix": "self/"}})
    for b in ("clean-bucket", "clean-logs"):
        s3.put_public_access_block(Bucket=b, PublicAccessBlockConfiguration={
            "BlockPublicAcls": True, "IgnorePublicAcls": True, "BlockPublicPolicy": True,
            "RestrictPublicBuckets": True})
        s3.put_bucket_versioning(Bucket=b, VersioningConfiguration={"Status": "Enabled"})
        s3.put_bucket_encryption(Bucket=b, ServerSideEncryptionConfiguration={"Rules": [
            {"ApplyServerSideEncryptionByDefault": {"SSEAlgorithm": "aws:kms", "KMSMasterKeyID": clean_key},
             "BucketKeyEnabled": True}]})
        s3.put_bucket_lifecycle_configuration(Bucket=b, LifecycleConfiguration={"Rules": [
            {"ID": "expire-old", "Status": "Enabled", "Filter": {"Prefix": ""},
             "NoncurrentVersionExpiration": {"NoncurrentDays": 90}}]})
        s3.put_bucket_policy(Bucket=b, Policy=json.dumps({"Version": "2012-10-17", "Statement": [
            {"Sid": "TlsOnly", "Effect": "Deny", "Principal": "*", "Action": "s3:*",
             "Resource": [f"arn:aws:s3:::{b}", f"arn:aws:s3:::{b}/*"],
             "Condition": {"Bool": {"aws:SecureTransport": "false"}}}] + ([log_stmt] if b == "clean-logs" else [])}))

    # ---------------------------------------------------------------- IAM
    iam = c("iam")
    iam.create_user(UserName="lab-admin-user")
    iam.create_login_profile(UserName="lab-admin-user", Password="Lab-Passw0rd-not-real!")
    iam.put_user_policy(UserName="lab-admin-user", PolicyName="lab-inline-admin", PolicyDocument=json.dumps(
        {"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}]}))
    admin = iam.create_policy(PolicyName="lab-admin-policy", PolicyDocument=json.dumps(
        {"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}]}))["Policy"]
    esc = iam.create_policy(PolicyName="lab-escalation", PolicyDocument=json.dumps(
        {"Version": "2012-10-17", "Statement": [{"Effect": "Allow",
                                                 "Action": ["iam:CreatePolicyVersion", "iam:SetDefaultPolicyVersion"],
                                                 "Resource": "*"}]}))["Policy"]
    ec2_trust = {"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Principal": {"Service": "ec2.amazonaws.com"},
                                                         "Action": "sts:AssumeRole"}]}
    iam.create_role(RoleName="lab-open-trust", AssumeRolePolicyDocument=json.dumps(
        {"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Principal": {"AWS": "*"},
                                                 "Action": "sts:AssumeRole"}]}))
    iam.create_role(RoleName="lab-xacct-role", AssumeRolePolicyDocument=json.dumps(
        {"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Principal": {"AWS": f"arn:aws:iam::{OUTSIDE}:root"},
                                                 "Action": "sts:AssumeRole"}]}))
    iam.create_role(RoleName="lab-escalation-role", AssumeRolePolicyDocument=json.dumps(ec2_trust))
    iam.attach_role_policy(RoleName="lab-escalation-role", PolicyArn=esc["Arn"])
    iam.attach_role_policy(RoleName="lab-open-trust", PolicyArn=admin["Arn"])
    lambda_trust = {"Version": "2012-10-17", "Statement": [{"Effect": "Allow",
                                                            "Principal": {"Service": "lambda.amazonaws.com"},
                                                            "Action": "sts:AssumeRole"}]}
    fn_role = iam.create_role(RoleName="clean-lambda-role",
                              AssumeRolePolicyDocument=json.dumps(lambda_trust))["Role"]["Arn"]
    iam.create_user(UserName="clean-user")
    clean_pol = iam.create_policy(PolicyName="clean-readonly-logs", PolicyDocument=json.dumps(
        {"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": ["logs:GetLogEvents"],
                                                 "Resource": f"arn:aws:logs:{REGION}:{ACCOUNT}:log-group:/clean/*"}]}))
    iam.create_group(GroupName="clean-group")
    iam.attach_group_policy(GroupName="clean-group", PolicyArn=clean_pol["Policy"]["Arn"])
    iam.add_user_to_group(GroupName="clean-group", UserName="clean-user")

    # ---------------------------------------------------------------- EC2
    ec2 = c("ec2")
    vpc = ec2.describe_vpcs(Filters=[{"Name": "isDefault", "Values": ["true"]}])["Vpcs"][0]["VpcId"]
    sg_ssh = ec2.create_security_group(GroupName="lab-open-ssh", Description="lab", VpcId=vpc)["GroupId"]
    ec2.authorize_security_group_ingress(GroupId=sg_ssh, IpPermissions=[
        {"IpProtocol": "tcp", "FromPort": 22, "ToPort": 22, "IpRanges": [{"CidrIp": "0.0.0.0/0"}]}])
    sg_all = ec2.create_security_group(GroupName="lab-open-all", Description="lab", VpcId=vpc)["GroupId"]
    ec2.authorize_security_group_ingress(GroupId=sg_all, IpPermissions=[
        {"IpProtocol": "-1", "IpRanges": [{"CidrIp": "0.0.0.0/0"}]}])
    sg_clean = ec2.create_security_group(GroupName="clean-sg", Description="clean", VpcId=vpc)["GroupId"]
    ec2.authorize_security_group_ingress(GroupId=sg_clean, IpPermissions=[
        {"IpProtocol": "tcp", "FromPort": 443, "ToPort": 443, "IpRanges": [{"CidrIp": "10.0.0.0/8"}]}])
    imgs = ec2.describe_images(Owners=["amazon"])["Images"]
    ami = imgs[0]["ImageId"] if imgs else ec2.register_image(Name="clean-base-ami", RootDeviceName="/dev/xvda")["ImageId"]
    ec2.run_instances(ImageId=ami, MinCount=1, MaxCount=1, InstanceType="t3.micro", SecurityGroupIds=[sg_ssh],
                      MetadataOptions={"HttpTokens": "optional", "HttpEndpoint": "enabled"},
                      TagSpecifications=[{"ResourceType": "instance", "Tags": [{"Key": "Name", "Value": "lab-imdsv1"}]}])
    ec2.run_instances(ImageId=ami, MinCount=1, MaxCount=1, InstanceType="t3.micro", SecurityGroupIds=[sg_clean],
                      MetadataOptions={"HttpTokens": "required", "HttpEndpoint": "enabled"},
                      BlockDeviceMappings=[{"DeviceName": "/dev/xvda", "Ebs": {"VolumeSize": 8, "Encrypted": True}}],
                      TagSpecifications=[{"ResourceType": "instance", "Tags": [{"Key": "Name", "Value": "clean-instance"}]}])
    vol = ec2.create_volume(AvailabilityZone=f"{REGION}a", Size=1, Encrypted=False, TagSpecifications=[
        {"ResourceType": "volume", "Tags": [{"Key": "Name", "Value": "lab-unencrypted-vol"}]}])["VolumeId"]
    snap = ec2.create_snapshot(VolumeId=vol, TagSpecifications=[
        {"ResourceType": "snapshot", "Tags": [{"Key": "Name", "Value": "lab-public-snap"}]}])["SnapshotId"]
    ec2.modify_snapshot_attribute(SnapshotId=snap, Attribute="createVolumePermission", OperationType="add",
                                  GroupNames=["all"])
    ec2.create_volume(AvailabilityZone=f"{REGION}a", Size=1, Encrypted=True, TagSpecifications=[
        {"ResourceType": "volume", "Tags": [{"Key": "Name", "Value": "clean-vol"}]}])

    # ---------------------------------------------------------------- RDS
    rds = c("rds")
    rds.create_db_instance(DBInstanceIdentifier="lab-public-db", Engine="postgres", DBInstanceClass="db.t3.micro",
                           MasterUsername="labadmin", MasterUserPassword="lab-pass-not-real", AllocatedStorage=20,
                           PubliclyAccessible=True, StorageEncrypted=False, BackupRetentionPeriod=0,
                           DeletionProtection=False)
    rds.create_db_instance(DBInstanceIdentifier="clean-db", Engine="postgres", DBInstanceClass="db.t3.micro",
                           MasterUsername="cleanadmin", MasterUserPassword="clean-pass-not-real", AllocatedStorage=20,
                           PubliclyAccessible=False, StorageEncrypted=True, BackupRetentionPeriod=7,
                           DeletionProtection=True)

    # ---------------------------------------------------------------- CloudTrail
    s3.create_bucket(Bucket="lab-trail-logs")
    c("cloudtrail").create_trail(Name="lab-trail", S3BucketName="lab-trail-logs", IsMultiRegionTrail=False,
                                 EnableLogFileValidation=False)

    # ---------------------------------------------------------------- KMS
    k1 = kms.create_key(Description="lab-norotate-key")["KeyMetadata"]["KeyId"]
    kms.create_alias(AliasName="alias/lab-norotate-key", TargetKeyId=k1)
    k2 = kms.create_key(Description="lab-open-key", Policy=json.dumps({"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Principal": {"AWS": f"arn:aws:iam::{ACCOUNT}:root"}, "Action": "kms:*", "Resource": "*"},
        {"Effect": "Allow", "Principal": "*", "Action": ["kms:Decrypt"], "Resource": "*"}]}))["KeyMetadata"]["KeyId"]
    kms.enable_key_rotation(KeyId=k2)
    kms.create_alias(AliasName="alias/lab-open-key", TargetKeyId=k2)

    # ---------------------------------------------------------------- Lambda
    lam = c("lambda")
    lam.create_function(FunctionName="lab-old-runtime", Runtime="python2.7", Role=fn_role, Handler="index.handler",
                        Code={"ZipFile": _zip()}, Environment={"Variables": {"DB_PASSWORD": "not-a-real-secret"}})
    lam.create_function(FunctionName="lab-open-fn", Runtime="python3.12", Role=fn_role, Handler="index.handler",
                        Code={"ZipFile": _zip()})
    lam.add_permission(FunctionName="lab-open-fn", StatementId="anyone", Action="lambda:InvokeFunction",
                       Principal="*")
    lam.create_function_url_config(FunctionName="lab-open-fn", AuthType="NONE")
    lam.create_function(FunctionName="lab-xacct-fn", Runtime="python3.12", Role=fn_role, Handler="index.handler",
                        Code={"ZipFile": _zip()})
    lam.add_permission(FunctionName="lab-xacct-fn", StatementId="outside", Action="lambda:InvokeFunction",
                       Principal=OUTSIDE)
    lam.create_function(FunctionName="clean-fn", Runtime="python3.12", Role=fn_role, Handler="index.handler",
                        Code={"ZipFile": _zip()}, Environment={"Variables": {"LOG_LEVEL": "info"}})

    # ---------------------------------------------------------------- Secrets / SSM
    sm = c("secretsmanager")
    arn = sm.create_secret(Name="lab-open-secret", SecretString="not-a-real-secret")["ARN"]
    sm.put_resource_policy(SecretId=arn, ResourcePolicy=json.dumps({"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Principal": "*", "Action": "secretsmanager:GetSecretValue", "Resource": "*"}]}))
    ssm = c("ssm")
    ssm.put_parameter(Name="/lab/db_password", Value="not-a-real-secret", Type="String")
    ssm.put_parameter(Name="/clean/db_password", Value="not-a-real-secret", Type="SecureString")
    ssm.put_parameter(Name="/clean/log_level", Value="info", Type="String")

    # ---------------------------------------------------------------- containers
    ecr = c("ecr")
    ecr.create_repository(repositoryName="lab-open-repo", imageTagMutability="MUTABLE",
                          imageScanningConfiguration={"scanOnPush": False})
    ecr.set_repository_policy(repositoryName="lab-open-repo", policyText=json.dumps({"Version": "2012-10-17",
        "Statement": [{"Sid": "all", "Effect": "Allow", "Principal": "*", "Action": ["ecr:BatchGetImage"]}]}))
    ecr.create_repository(repositoryName="clean-repo", imageTagMutability="IMMUTABLE",
                          imageScanningConfiguration={"scanOnPush": True})
    ecs = c("ecs")
    ecs.register_task_definition(family="lab-task", networkMode="host", pidMode="host", containerDefinitions=[
        {"name": "app", "image": "nginx", "memory": 128, "privileged": True,
         "environment": [{"name": "AWS_SECRET_ACCESS_KEY", "value": "not-a-real-secret"}]}])
    ecs.register_task_definition(family="clean-task", networkMode="awsvpc", requiresCompatibilities=["FARGATE"],
                                 cpu="256", memory="512", containerDefinitions=[
        {"name": "app", "image": "nginx", "essential": True,
         "secrets": [{"name": "DB_PASSWORD", "valueFrom": "arn:aws:ssm:us-east-1:123456789012:parameter/clean/db_password"}],
         "environment": [{"name": "LOG_LEVEL", "value": "info"}]}])
    subnets = [x["SubnetId"] for x in ec2.describe_subnets(Filters=[{"Name": "vpc-id", "Values": [vpc]}])["Subnets"]][:2]
    eks_role = iam.create_role(RoleName="clean-eks-role", AssumeRolePolicyDocument=json.dumps(
        {"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Principal": {"Service": "eks.amazonaws.com"},
                                                 "Action": "sts:AssumeRole"}]}))["Role"]["Arn"]
    eks = c("eks")
    eks.create_cluster(name="lab-eks", roleArn=eks_role, resourcesVpcConfig={
        "subnetIds": subnets, "endpointPublicAccess": True, "publicAccessCidrs": ["0.0.0.0/0"]})
    eks.create_cluster(name="clean-eks", roleArn=eks_role, resourcesVpcConfig={
        "subnetIds": subnets, "endpointPublicAccess": False, "endpointPrivateAccess": True},
        logging={"clusterLogging": [{"types": ["api", "audit", "authenticator"], "enabled": True}]},
        encryptionConfig=[{"resources": ["secrets"], "provider": {"keyArn": f"arn:aws:kms:{REGION}:{ACCOUNT}:key/{clean_key}"}}])

    # ---------------------------------------------------------------- messaging / data
    sns = c("sns")
    t = sns.create_topic(Name="lab-open-topic")["TopicArn"]
    sns.set_topic_attributes(TopicArn=t, AttributeName="Policy", AttributeValue=json.dumps({"Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": "*", "Action": "sns:Publish", "Resource": t}]}))
    sns.create_topic(Name="clean-topic")
    sqs = c("sqs")
    q = sqs.create_queue(QueueName="lab-open-queue", Attributes={"SqsManagedSseEnabled": "false"})["QueueUrl"]
    qarn = sqs.get_queue_attributes(QueueUrl=q, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]
    sqs.set_queue_attributes(QueueUrl=q, Attributes={"Policy": json.dumps({"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Principal": "*", "Action": "sqs:SendMessage", "Resource": qarn}]})})
    sqs.create_queue(QueueName="clean-queue", Attributes={"SqsManagedSseEnabled": "true"})
    ddb = c("dynamodb")
    for name in ("lab-table", "clean-table"):
        ddb.create_table(TableName=name, KeySchema=[{"AttributeName": "id", "KeyType": "HASH"}],
                         AttributeDefinitions=[{"AttributeName": "id", "AttributeType": "S"}],
                         BillingMode="PAY_PER_REQUEST")
    ddb.update_continuous_backups(TableName="clean-table",
                                  PointInTimeRecoverySpecification={"PointInTimeRecoveryEnabled": True})
    print("lab seeded")


if __name__ == "__main__":
    seed(sys.argv[1] if len(sys.argv) > 1 else "http://127.0.0.1:5055")
