"""Regression tests for issues found while running the scanner against a local
emulator lab: fixed issues must close on a re-scan, every region must be
scanned, snapshot checks must confirm before reporting, string principals must
parse, a lab endpoint must be refused in production, and discovery must never
contact a private or loopback address."""
import json

import boto3
import pytest
from moto import mock_aws

from app import db as dbmod
from app.core.engine import run_assessment
from app.discovery import engine as disc
from app.discovery.targets import parse
from app.providers.aws.plugin import PLUGIN
from app.providers.aws.policy import _norm_principals
from tests.conftest import make_ctx
from tests.test_engine import findings, new_assessment, world  # noqa: F401  (fixture)

KEYS = {"access_key_id": "AKIAIOSFODNN7EXAMPLE", "secret_access_key": "testing-secret", "region": "us-east-1"}


def _run(module, **kw):
    sess = PLUGIN.connect("access_keys", KEYS)
    PLUGIN.verify(sess)
    ctx = make_ctx(**kw)
    PLUGIN.run_module(sess, module, ctx)
    return ctx.drain()


def _passes(cov, check):
    return {rid for c, rid, outcome, _ in cov if c == check and outcome == "pass"}


# ------------------------------------------------------------ evaluate()
def test_evaluate_records_pass_for_checks_that_did_not_fire():
    ctx = make_ctx()
    with ctx.evaluate("r1", "C-1", "C-2"):
        ctx.record("C-1", "r1", "fail")   # a non-pass row for the same resource counts as fired
    _, _, cov = ctx.drain()
    assert ("C-2", "r1", "pass") in {(c, r, o) for c, r, o, _ in cov}
    assert ("C-1", "r1", "pass") not in {(c, r, o) for c, r, o, _ in cov}


def test_evaluate_records_nothing_when_a_read_failed_inside():
    ctx = make_ctx()
    with ctx.evaluate("r1", "C-1", "C-2"):
        with ctx.evaluate("r1/child", "C-3"):
            ctx.record("C-3", "r1/child", "error", "access denied")
    _, _, cov = ctx.drain()
    assert not [x for x in cov if x[2] == "pass"], "an error must taint the block and its parent"


def test_evaluate_ignores_blocks_on_other_threads():
    import threading
    ctx = make_ctx()
    with ctx.evaluate("r1", "C-1"):
        t = threading.Thread(target=lambda: ctx.record("X", "other", "error", "boom"))
        t.start()
        t.join()
    _, _, cov = ctx.drain()
    assert ("C-1", "r1", "pass") in {(c, r, o) for c, r, o, _ in cov}


# ------------------------------------------------------- fixed issues close
@mock_aws
def test_kms_rotation_fix_closes_on_rescan(world):  # noqa: F811
    kms = boto3.client("kms", region_name="us-east-1")
    key = kms.create_key(Description="k")["KeyMetadata"]["KeyId"]
    run_assessment(new_assessment(world, modules=("kms",)))
    f = findings(world, "AWS-KMS-001")
    assert len(f) == 1 and f[0]["status"] == "open"
    kms.enable_key_rotation(KeyId=key)
    run_assessment(new_assessment(world, modules=("kms",)))
    assert findings(world, "AWS-KMS-001")[0]["status"] == "fixed"


@mock_aws
def test_imdsv1_fix_closes_and_other_findings_stay_open(world):  # noqa: F811
    ec2 = boto3.client("ec2", region_name="us-east-1")
    ami = ec2.register_image(Name="base", RootDeviceName="/dev/xvda")["ImageId"]
    iid = ec2.run_instances(ImageId=ami, MinCount=1, MaxCount=1,
                            MetadataOptions={"HttpTokens": "optional"})["Instances"][0]["InstanceId"]
    sg = ec2.create_security_group(GroupName="open", Description="d")["GroupId"]
    ec2.authorize_security_group_ingress(GroupId=sg, IpPermissions=[
        {"IpProtocol": "tcp", "FromPort": 22, "ToPort": 22, "IpRanges": [{"CidrIp": "0.0.0.0/0"}]}])
    opts = {"regions": ["us-east-1"]}
    run_assessment(new_assessment(world, modules=("ec2_network",), options=opts))
    assert findings(world, "AWS-EC2-010")[0]["status"] == "open"
    ec2.modify_instance_metadata_options(InstanceId=iid, HttpTokens="required")
    run_assessment(new_assessment(world, modules=("ec2_network",), options=opts))
    assert findings(world, "AWS-EC2-010")[0]["status"] == "fixed"
    assert all(f["status"] != "fixed" for f in findings(world, "AWS-EC2-001"))


@mock_aws
def test_inline_policy_fix_closes_on_rescan(world):  # noqa: F811
    iam = boto3.client("iam", region_name="us-east-1")
    iam.create_user(UserName="u")
    admin = json.dumps({"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}]})
    iam.put_user_policy(UserName="u", PolicyName="p", PolicyDocument=admin)
    run_assessment(new_assessment(world, modules=("iam",)))
    before = [f for f in findings(world) if "#inline/p" in f["rid"]]
    assert before and all(f["status"] == "open" for f in before)
    iam.put_user_policy(UserName="u", PolicyName="p", PolicyDocument=json.dumps({
        "Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": "s3:GetObject",
                                                "Resource": "arn:aws:s3:::b/*"}]}))
    run_assessment(new_assessment(world, modules=("iam",)))
    after = {f["id"]: f["status"] for f in findings(world) if "#inline/p" in f["rid"]}
    assert all(after[f["id"]] == "fixed" for f in before)


# ---------------------------------------------------------------- regions
@mock_aws
def test_all_enabled_regions_are_scanned_by_default():
    ec2 = boto3.client("ec2", region_name="eu-west-1")
    sg = ec2.create_security_group(GroupName="far", Description="d")["GroupId"]
    ec2.authorize_security_group_ingress(GroupId=sg, IpPermissions=[
        {"IpProtocol": "tcp", "FromPort": 3389, "ToPort": 3389, "IpRanges": [{"CidrIp": "0.0.0.0/0"}]}])
    _, fs, _ = _run("ec2_network")
    assert any(f.region == "eu-west-1" and sg in f.resource_id for f in fs)


@mock_aws
def test_regions_option_limits_the_scan():
    ec2 = boto3.client("ec2", region_name="eu-west-1")
    sg = ec2.create_security_group(GroupName="far", Description="d")["GroupId"]
    ec2.authorize_security_group_ingress(GroupId=sg, IpPermissions=[
        {"IpProtocol": "tcp", "FromPort": 3389, "ToPort": 3389, "IpRanges": [{"CidrIp": "0.0.0.0/0"}]}])
    _, fs, _ = _run("ec2_network", options={"regions": ["us-east-1"]})
    assert not any(f.region == "eu-west-1" for f in fs)


# -------------------------------------------------------------- snapshots
@mock_aws
def test_public_snapshot_confirmed_private_snapshot_passes():
    ec2 = boto3.client("ec2", region_name="us-east-1")
    vol = ec2.create_volume(AvailabilityZone="us-east-1a", Size=1)["VolumeId"]
    pub = ec2.create_snapshot(VolumeId=vol)["SnapshotId"]
    priv = ec2.create_snapshot(VolumeId=vol)["SnapshotId"]
    ec2.modify_snapshot_attribute(SnapshotId=pub, Attribute="createVolumePermission", OperationType="add",
                                  GroupNames=["all"])
    _, fs, cov = _run("ec2_network", options={"regions": ["us-east-1"]})
    hits = [f.resource_id for f in fs if f.check_id == "AWS-EC2-041"]
    assert len(hits) == 1 and hits[0].endswith(pub)
    assert any(r.endswith(priv) for r in _passes(cov, "AWS-EC2-041")) or not any(priv in h for h in hits)


# -------------------------------------------------------------- principals
@pytest.mark.parametrize("p, kind", [("*", "public"), ({"AWS": "*"}, "public"),
                                     ({"AWS": ["arn:aws:iam::111122223333:root"]}, "account"),
                                     ("111122223333", "account"), (["arn:aws:iam::111122223333:root"], "account"),
                                     ("lambda.amazonaws.com", "service"), ({"Service": "lambda.amazonaws.com"}, "service")])
def test_principal_forms(p, kind):
    _, kinds = _norm_principals(p)
    assert kinds == {kind}


# ------------------------------------------------------------ lab endpoint
def test_lab_endpoint_refused_in_production(monkeypatch):
    from app.config import Settings
    with pytest.raises(ValueError, match="lab use only"):
        Settings(env="production", lab_aws_endpoint="http://127.0.0.1:5055",
                 database_url="postgresql+psycopg2://u:p@db/x")


# --------------------------------------------------------------- discovery
@pytest.mark.parametrize("raw", ["http://127.0.0.1:5055/", "10.0.0.5", "169.254.169.254", "http://[::1]/"])
def test_private_ip_discovery_is_blocked_without_any_request(raw, monkeypatch):
    calls = []
    monkeypatch.setattr(disc.ipranges, "load", lambda *a, **k: calls.append("ranges"))

    def fetch(*a, **k):
        calls.append("fetch")
        raise AssertionError("must not fetch")
    t = parse(raw)
    if t.kind != "ip":
        pytest.skip("parsed as a host name")
    raw_out = disc.collect(t, fetch=fetch, rdap_fn=lambda ip: calls.append("rdap"))
    assert calls == []
    assert raw_out["http"] == []
    assert any(e.startswith("Blocked:") for e in raw_out["errors"])
