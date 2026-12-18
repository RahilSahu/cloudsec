"""General AWS security modules: IAM, EC2/VPC network exposure, RDS, CloudTrail baseline."""
from __future__ import annotations

import csv
import io
import json
import re
import time
from typing import Callable
from datetime import datetime, timezone
from urllib.parse import unquote

from botocore.exceptions import BotoCoreError, ClientError

from ...core.plugin import (AssetRecord, CancelledError, FindingDraft, ScanContext, Severity as S, Validation as V,
                            run_parallel)
from .policy import parse_policy
from .s3 import UNKNOWN, Collector, _json_safe
from .session import AwsSession, error_code

def _text_report(iam) -> Callable[..., dict]:
    """get_credential_report with Content decoded: the collector replaces raw
    bytes with a placeholder, which would silently drop the report."""
    def call(**kw) -> dict:
        r = dict(iam.get_credential_report(**kw))
        if isinstance(r.get("Content"), bytes):
            r["Content"] = r["Content"].decode("utf-8", "replace")
        return r
    return call


def _max_key_age(ctx) -> int:
    """Run option ``access_key_max_age_days`` (default 90, bounded 1..3650)."""
    try:
        v = int(ctx.options.get("access_key_max_age_days", 90))
    except (TypeError, ValueError):
        return 90
    return min(max(v, 1), 3650)


MGMT_PORTS = {22: "SSH", 3389: "RDP", 23: "Telnet", 21: "FTP", 445: "SMB", 5900: "VNC", 2375: "Docker API",
              2379: "etcd", 6443: "Kubernetes API", 10250: "Kubelet"}
DB_PORTS = {3306: "MySQL", 5432: "PostgreSQL", 1433: "MSSQL", 1521: "Oracle", 27017: "MongoDB", 6379: "Redis",
            9200: "Elasticsearch", 5601: "Kibana", 11211: "Memcached", 9042: "Cassandra"}
ESCALATION_ACTIONS = {
    "iam:createpolicyversion", "iam:setdefaultpolicyversion", "iam:attachuserpolicy", "iam:attachrolepolicy",
    "iam:attachgrouppolicy", "iam:putuserpolicy", "iam:putrolepolicy", "iam:putgrouppolicy", "iam:createaccesskey",
    "iam:createloginprofile", "iam:updateloginprofile", "iam:updateassumerolepolicy", "iam:addusertogroup",
}
PASSROLE_COMBOS = {"ec2:runinstances", "lambda:createfunction", "glue:createdevendpoint", "cloudformation:createstack",
                   "ecs:runtask", "sagemaker:createnotebookinstance", "datapipeline:createpipeline"}


REGION_RE = re.compile(r"^[a-z]{2}(-gov|-iso[a-z]*)?-[a-z]+-\d$")


def _regions(sess: AwsSession, ctx: ScanContext) -> list[str]:
    """Regions to assess: the run option ``regions`` if given, otherwise every
    region enabled for the account (ec2:DescribeRegions). Worked out once per
    session; if the list cannot be read, only the connection's default region
    is assessed and that is recorded, never silently."""
    with sess._lock:
        cached = getattr(sess, "_scan_regions", None)
    if cached is not None:
        return cached
    acct = f"aws:account:{sess.account_id}"
    want = [r for r in (ctx.options.get("regions") or []) if isinstance(r, str) and REGION_RE.match(r)]
    if want:
        regs = sorted(set(want))
        ctx.record("aws.regions", acct, "pass", f"regions chosen for this run: {', '.join(regs)}")
    else:
        try:
            ctx.throttle()
            resp = sess.client("ec2").describe_regions(
                Filters=[{"Name": "opt-in-status", "Values": ["opt-in-not-required", "opted-in"]}])
            regs = sorted(r["RegionName"] for r in resp.get("Regions", []) if REGION_RE.match(r.get("RegionName", "")))
            if not regs:
                raise ValueError("empty region list")
            ctx.record("aws.regions", acct, "pass", f"{len(regs)} enabled regions assessed: {', '.join(regs)}")
        except (ClientError, BotoCoreError, ValueError) as exc:
            code = error_code(exc) if isinstance(exc, ClientError) else type(exc).__name__
            regs = [sess.default_region]
            ctx.record("aws.regions", acct, "error",
                       f"could not list enabled regions ({code}); only {sess.default_region} was assessed")
    with sess._lock:
        sess._scan_regions = regs
    return regs


def for_each_region(sess: AwsSession, ctx: ScanContext, fn: Callable[[str], None]) -> None:
    """Run fn for every region in parallel. An unexpected failure in one
    region is recorded as an error for that region, never dropped."""
    def guarded(region: str) -> None:
        try:
            fn(region)
        except CancelledError:
            raise
        except Exception as exc:  # noqa: BLE001 - recorded, not swallowed
            ctx.record("aws.region", f"aws:{region}", "error",
                       f"{getattr(fn, '__name__', 'module')} stopped in {region} ({type(exc).__name__})")
    run_parallel(ctx, _regions(sess, ctx), guarded)


def _fd(check, title, sev, val, rid, rtype, region, **kw) -> FindingDraft:
    return FindingDraft(check_id=check, title=title, severity=sev, validation=val, resource_id=rid,
                        resource_type=rtype, region=region, **kw)


def _days_since(ts: str | None) -> int | None:
    if not ts or ts in ("N/A", "no_information", "not_supported"):
        return None
    try:
        dt = datetime.fromisoformat(ts.replace("Z", "+00:00"))
    except ValueError:
        return None
    return (datetime.now(timezone.utc) - dt).days


# ------------------------------------------------------------------ IAM
def run_iam(sess: AwsSession, ctx: ScanContext) -> None:
    col = Collector(sess, ctx, sess.account_id)
    iam = sess.client("iam")
    acct = sess.account_id
    acc_res = f"aws:account:{acct}"
    ctx.set_current("IAM credential report")
    gen = col.call("iam.report", acc_res, iam.generate_credential_report)
    rows: list[dict] | None = None
    if gen is not UNKNOWN:
        for _ in range(10):
            rep = col.call("iam.report", acc_res, _text_report(iam),
                           {"ReportNotPresent", "ReportInProgress", "ReportExpired"})
            if rep is UNKNOWN:
                break
            if rep:
                content = rep.get("Content")
                if isinstance(content, bytes):
                    content = content.decode()
                rows = list(csv.DictReader(io.StringIO(content or "")))
                break
            time.sleep(1)
    if rows is not None and not rows:
        # A real report always has at least the root row; an empty one means
        # we could not read it, and the per-user checks must not look clean.
        ctx.record("AWS-IAM-001", acc_res, "error", "credential report empty or unreadable")
        rows = None
    if rows is not None:
        for r in rows:
            user = r.get("user")
            if user == "<root_account>":
                rid = f"arn:aws:iam::{acct}:root"
                if r.get("mfa_active") != "true":
                    ctx.add_finding(_fd("AWS-IAM-001", "Root user does not have MFA enabled", S.CRITICAL, V.CONFIRMED, rid,
                                        "AWS::IAM::Root", "global", category="identity", cwe="CWE-308",
                                        description="The AWS account root user has no MFA device.",
                                        technical_details="Credential report field mfa_active=false for <root_account>.",
                                        impact="A phished or leaked root password gives unrestricted control of the account.",
                                        remediation="Enable a hardware or virtual MFA device for the root user and lock the root credentials away.",
                                        references=["https://docs.aws.amazon.com/IAM/latest/UserGuide/enable-mfa-for-root.html"],
                                        evidence={"credential_report": {"mfa_active": r.get("mfa_active")}},
                                        reproduction=["aws iam generate-credential-report && aws iam get-credential-report"]))
                else:
                    ctx.record("AWS-IAM-001", rid, "pass")
                if "true" in (r.get("access_key_1_active"), r.get("access_key_2_active")):
                    ctx.add_finding(_fd("AWS-IAM-002", "Root user has active access keys", S.CRITICAL, V.CONFIRMED, rid,
                                        "AWS::IAM::Root", "global", category="identity", cwe="CWE-250",
                                        description="Programmatic access keys exist for the root user.",
                                        technical_details="Credential report: access_key_1_active/access_key_2_active=true for <root_account>.",
                                        impact="Leaked root keys grant unrestricted, non-restrictable API access.",
                                        remediation="Delete the root access keys; use IAM roles instead.",
                                        references=["https://docs.aws.amazon.com/IAM/latest/UserGuide/id_root-user.html"],
                                        evidence={"access_key_1_active": r.get("access_key_1_active"), "access_key_2_active": r.get("access_key_2_active")}))
                else:
                    ctx.record("AWS-IAM-002", rid, "pass")
                continue
            rid = r.get("arn") or f"arn:aws:iam::{acct}:user/{user}"
            with ctx.evaluate(rid, "AWS-IAM-003", "AWS-IAM-004", "AWS-IAM-005", "AWS-IAM-006"):
                ctx.add_asset(AssetRecord("AWS::IAM::User", rid, user, "global", "unknown",
                                          {"mfa": r.get("mfa_active"), "password": r.get("password_enabled")}))
                if r.get("password_enabled") == "true" and r.get("mfa_active") != "true":
                    ctx.add_finding(_fd("AWS-IAM-003", "IAM user with console password has no MFA", S.HIGH, V.CONFIRMED, rid,
                                        "AWS::IAM::User", "global", category="identity", cwe="CWE-308",
                                        description=f"User '{user}' can sign in to the console without MFA.",
                                        technical_details="Credential report: password_enabled=true, mfa_active=false.",
                                        impact="A stolen password alone grants console access.",
                                        remediation="Require MFA (attach a deny-without-MFA policy) and enrol a device, or move the user to IAM Identity Center.",
                                        references=["https://docs.aws.amazon.com/IAM/latest/UserGuide/id_credentials_mfa.html"],
                                        evidence={"password_enabled": "true", "mfa_active": r.get("mfa_active"),
                                                  "password_last_used": r.get("password_last_used")}))
                for n in ("1", "2"):
                    if r.get(f"access_key_{n}_active") != "true":
                        continue
                    age = _days_since(r.get(f"access_key_{n}_last_rotated"))
                    used = _days_since(r.get(f"access_key_{n}_last_used_date"))
                    max_age = _max_key_age(ctx)
                    if age is not None and age > max_age:
                        ctx.add_finding(_fd("AWS-IAM-004", f"IAM access key not rotated in over {max_age} days", S.MEDIUM, V.CONFIRMED, rid,
                                            "AWS::IAM::User", "global", category="identity", cwe="CWE-324", dedup_extra=n,
                                            description=f"Access key {n} of '{user}' is {age} days old (limit {max_age}).",
                                            technical_details=f"access_key_{n}_last_rotated={r.get(f'access_key_{n}_last_rotated')}",
                                            impact="Old long-term keys are more likely to have leaked (repos, laptops, CI logs).",
                                            remediation="Rotate the key, or replace it with role-based temporary credentials.",
                                            references=["https://docs.aws.amazon.com/IAM/latest/UserGuide/id_credentials_access-keys.html#Using_RotateAccessKey"],
                                            evidence={"age_days": age, "last_used_days": used}))
                    if used is None or used > 90:
                        ctx.add_finding(_fd("AWS-IAM-005", "Active IAM access key unused for over 90 days", S.LOW, V.CONFIRMED, rid,
                                            "AWS::IAM::User", "global", category="identity", cwe="CWE-262", dedup_extra=n,
                                            description=f"Access key {n} of '{user}' is active but {'never used' if used is None else f'unused for {used} days'}.",
                                            technical_details=f"access_key_{n}_last_used_date={r.get(f'access_key_{n}_last_used_date')}",
                                            impact="Dormant credentials widen the attack surface without business value.",
                                            remediation="Deactivate and delete unused keys.",
                                            references=["https://docs.aws.amazon.com/IAM/latest/UserGuide/id_credentials_finding-unused.html"],
                                            evidence={"last_used_days": used}))
                pw_used = _days_since(r.get("password_last_used"))
                if r.get("password_enabled") == "true" and (pw_used is None or pw_used > 90):
                    ctx.add_finding(_fd("AWS-IAM-006", "Dormant IAM user with console access", S.LOW, V.CONFIRMED, rid, "AWS::IAM::User",
                                        "global", category="identity", cwe="CWE-262",
                                        description=f"User '{user}' has a console password that has {'never been used' if pw_used is None else f'not been used for {pw_used} days'}.",
                                        technical_details=f"password_last_used={r.get('password_last_used')}",
                                        impact="Unused accounts are rarely monitored and are attractive takeover targets.",
                                        remediation="Remove the login profile or delete the user.",
                                        references=["https://docs.aws.amazon.com/IAM/latest/UserGuide/id_credentials_finding-unused.html"],
                                        evidence={"password_last_used": r.get("password_last_used")}))
    pp = col.call("iam.password_policy", acc_res, iam.get_account_password_policy, {"NoSuchEntity"})
    if pp is None:
        ctx.add_finding(_fd("AWS-IAM-007", "No IAM account password policy", S.MEDIUM, V.CONFIRMED, acc_res, "AWS::Account", "global",
                            category="identity", cwe="CWE-521", description="The account has no custom IAM password policy.",
                            technical_details="GetAccountPasswordPolicy returned NoSuchEntity.",
                            impact="IAM users can set short, never-expiring passwords.",
                            remediation="Set a password policy (min length 14, reuse prevention 24) or move humans to IAM Identity Center.",
                            references=["https://docs.aws.amazon.com/IAM/latest/UserGuide/id_credentials_passwords_account-policy.html"]))
    elif pp is not UNKNOWN:
        p = pp.get("PasswordPolicy", {})
        if (p.get("MinimumPasswordLength") or 0) < 14:
            ctx.add_finding(_fd("AWS-IAM-007", "Weak IAM password policy (minimum length below 14)", S.LOW, V.CONFIRMED, acc_res,
                                "AWS::Account", "global", category="identity", cwe="CWE-521",
                                description=f"Minimum password length is {p.get('MinimumPasswordLength')}.",
                                technical_details=json.dumps(p, default=str), impact="Short passwords are easier to guess.",
                                remediation="Set MinimumPasswordLength to at least 14.",
                                references=["https://docs.aws.amazon.com/IAM/latest/UserGuide/id_credentials_passwords_account-policy.html"],
                                evidence={"PasswordPolicy": p}))
        else:
            ctx.record("AWS-IAM-007", acc_res, "pass")

    # customer-managed policies: admin, wildcard, escalation
    ctx.set_current("IAM policies")
    pols = []
    marker = None
    while True:
        kw = {"Scope": "Local", "OnlyAttached": True, "MaxItems": 100}
        if marker:
            kw["Marker"] = marker
        r = col.call("iam.policies", acc_res, iam.list_policies, **kw)
        if r in (None, UNKNOWN):
            break
        pols += r.get("Policies", [])
        if not r.get("IsTruncated"):
            break
        marker = r.get("Marker")
    for p in pols:
        v = col.call("iam.policies", p["Arn"], iam.get_policy_version, PolicyArn=p["Arn"],
                     VersionId=p["DefaultVersionId"])
        if v in (None, UNKNOWN):
            continue
        doc = v.get("PolicyVersion", {}).get("Document")
        if isinstance(doc, str):
            doc = json.loads(unquote(doc))
        with ctx.evaluate(p["Arn"], "AWS-IAM-020", "AWS-IAM-021", "AWS-IAM-022"):
            _evaluate_identity_policy(ctx, p["Arn"], p["PolicyName"], doc, p.get("AttachmentCount", 0))

    # role trust policies
    ctx.set_current("IAM roles")
    roles = []
    marker = None
    while True:
        kw = {"MaxItems": 100}
        if marker:
            kw["Marker"] = marker
        r = col.call("iam.roles", acc_res, iam.list_roles, **kw)
        if r in (None, UNKNOWN):
            break
        roles += r.get("Roles", [])
        if not r.get("IsTruncated"):
            break
        marker = r.get("Marker")
    for role in roles:
        if role.get("Path", "").startswith("/aws-service-role/"):
            continue
        doc = role.get("AssumeRolePolicyDocument")
        if isinstance(doc, str):
            doc = json.loads(unquote(doc))
        ctx.add_asset(AssetRecord("AWS::IAM::Role", role["Arn"], role["RoleName"], "global", "unknown", {}))
        with ctx.evaluate(role["Arn"], "AWS-IAM-010", "AWS-IAM-011"):
            grants = parse_policy(doc, acct)
            for g in grants:
                if g.effect != "Allow":
                    continue
                if g.public:
                    ctx.add_finding(_fd("AWS-IAM-010", "IAM role can be assumed by any AWS principal", S.CRITICAL, V.POTENTIAL,
                                        role["Arn"], "AWS::IAM::Role", "global", category="identity", cwe="CWE-284",
                                        description=f"Role '{role['RoleName']}' trusts Principal '*' without restricting conditions.",
                                        technical_details=json.dumps(g.raw), impact="Any AWS account can assume this role and use its permissions.",
                                        remediation="Restrict the trust policy to specific principals and add sts:ExternalId / aws:PrincipalOrgID conditions.",
                                        references=["https://docs.aws.amazon.com/IAM/latest/UserGuide/id_roles_create_for-user_externalid.html"],
                                        evidence={"statement": g.raw}, dedup_extra=g.sid))
                elif g.external_accounts and "sts:externalid" not in json.dumps(g.conditions).lower() and \
                        "aws:principalorgid" not in json.dumps(g.conditions).lower():
                    ctx.add_finding(_fd("AWS-IAM-011", "IAM role trusts an external account without an ExternalId", S.MEDIUM,
                                        V.POTENTIAL, role["Arn"], "AWS::IAM::Role", "global", category="identity", cwe="CWE-441",
                                        description=f"Role '{role['RoleName']}' trusts account(s) {', '.join(g.external_accounts)} without sts:ExternalId.",
                                        technical_details=json.dumps(g.raw),
                                        impact="If the trusted account is a third-party service, other customers of that service may trick it into assuming this role (confused deputy).",
                                        remediation="Add a StringEquals sts:ExternalId condition with a unique value per integration.",
                                        references=["https://docs.aws.amazon.com/IAM/latest/UserGuide/id_roles_create_for-user_externalid.html"],
                                        evidence={"statement": g.raw}, dedup_extra=",".join(g.external_accounts)))

    from .services import run_iam_more
    run_iam_more(sess, ctx, rows, pp)


def _evaluate_identity_policy(ctx: ScanContext, arn: str, name: str, doc: dict, attachments: int) -> None:
    grants = parse_policy(doc, "")
    admin = [g for g in grants if g.effect == "Allow" and "*" in [a.lower() for a in g.actions] and "*" in g.resources and not g.conditions]
    if admin:
        ctx.add_finding(_fd("AWS-IAM-020", "Customer-managed policy grants full administrator access", S.HIGH, V.CONFIRMED, arn,
                            "AWS::IAM::Policy", "global", category="identity", cwe="CWE-250",
                            description=f"Policy '{name}' allows Action '*' on Resource '*' and is attached {attachments} time(s).",
                            technical_details=json.dumps([g.raw for g in admin]),
                            impact="Every principal with this policy can do anything in the account, including disabling logging and deleting data.",
                            remediation="Replace with least-privilege policies; reserve admin rights for break-glass roles with MFA.",
                            references=["https://docs.aws.amazon.com/IAM/latest/UserGuide/best-practices.html#grant-least-privilege"],
                            evidence={"statements": [g.raw for g in admin], "attachments": attachments}))
        return
    svc_wild = [g for g in grants if g.effect == "Allow" and any(a.endswith(":*") for a in g.actions) and "*" in g.resources]
    if svc_wild:
        ctx.add_finding(_fd("AWS-IAM-021", "Customer-managed policy grants service-wide wildcard actions on all resources",
                            S.MEDIUM, V.POTENTIAL, arn, "AWS::IAM::Policy", "global", category="identity", cwe="CWE-732",
                            description=f"Policy '{name}' allows service:* on '*'.",
                            technical_details=", ".join(sorted({a for g in svc_wild for a in g.actions if a.endswith(':*')})),
                            impact="Principals receive destructive and permission-management actions they likely don't need.",
                            remediation="Enumerate required actions (use IAM Access Analyzer policy generation from CloudTrail).",
                            references=["https://docs.aws.amazon.com/IAM/latest/UserGuide/access-analyzer-policy-generation.html"],
                            evidence={"statements": [g.raw for g in svc_wild]}))
    acts = {a.lower() for g in grants if g.effect == "Allow" and ("*" in g.resources) for a in g.actions}
    esc = sorted(a for a in acts if a in ESCALATION_ACTIONS or a == "iam:*")
    passrole = "iam:passrole" in acts and sorted(a for a in acts if a in PASSROLE_COMBOS)
    if esc or passrole:
        ctx.add_finding(_fd("AWS-IAM-022", "Policy enables IAM privilege escalation", S.HIGH, V.POTENTIAL, arn, "AWS::IAM::Policy",
                            "global", category="identity", cwe="CWE-269",
                            description=f"Policy '{name}' grants actions that allow a principal to raise its own privileges.",
                            technical_details=("Escalation actions on '*': " + ", ".join(esc) if esc else "")
                            + (("; iam:PassRole on '*' combined with " + ", ".join(passrole)) if passrole else ""),
                            impact="A principal with this policy can obtain administrator access (e.g. by attaching AdministratorAccess to itself or passing a privileged role to new compute).",
                            remediation="Remove the escalation actions or scope them to specific resources; restrict iam:PassRole to named roles with iam:PassedToService.",
                            references=["https://docs.aws.amazon.com/IAM/latest/UserGuide/id_roles_use_passrole.html"],
                            evidence={"escalation_actions": esc, "passrole_with": passrole or []}))


# ------------------------------------------------------------------ EC2 / network
def _open_world(perm: dict) -> list[str]:
    srcs = [r.get("CidrIp") for r in perm.get("IpRanges", []) if r.get("CidrIp") == "0.0.0.0/0"]
    srcs += [r.get("CidrIpv6") for r in perm.get("Ipv6Ranges", []) if r.get("CidrIpv6") == "::/0"]
    return srcs


def run_ec2_network(sess: AwsSession, ctx: ScanContext) -> None:
    col = Collector(sess, ctx, sess.account_id)
    def _scan_region(region: str) -> None:
        ec2 = sess.client("ec2", region)
        ctx.set_current(f"EC2 {region}")
        sgs = col.call("ec2.sg", f"aws:{region}", ec2.describe_security_groups)
        inst = col.call("ec2.instances", f"aws:{region}", ec2.describe_instances)
        used_sgs: dict[str, list[str]] = {}
        public_instances: set[str] = set()
        if inst not in (None, UNKNOWN):
            for res in inst.get("Reservations", []):
                for i in res.get("Instances", []):
                    iid = i["InstanceId"]
                    arn = f"arn:aws:ec2:{region}:{sess.account_id}:instance/{iid}"
                    pub = i.get("PublicIpAddress")
                    if pub:
                        public_instances.add(iid)
                    for sg in i.get("SecurityGroups", []):
                        used_sgs.setdefault(sg["GroupId"], []).append(iid)
                    name = next((t["Value"] for t in i.get("Tags", []) if t["Key"] == "Name"), iid)
                    ctx.add_asset(AssetRecord("AWS::EC2::Instance", arn, name, region, "public" if pub else "private",
                                              {"state": i.get("State", {}).get("Name"), "public_ip": pub, "image": i.get("ImageId"),
                                               "imds_tokens": i.get("MetadataOptions", {}).get("HttpTokens")}))
                    mo = i.get("MetadataOptions", {})
                    if i.get("State", {}).get("Name") != "terminated" and mo.get("HttpTokens") != "required" and mo.get("HttpEndpoint", "enabled") == "enabled":
                        ctx.add_finding(_fd("AWS-EC2-010", "EC2 instance allows IMDSv1", S.MEDIUM if pub else S.LOW, V.CONFIRMED, arn,
                                            "AWS::EC2::Instance", region, category="compute", cwe="CWE-918",
                                            description=f"Instance {iid} does not require IMDSv2 session tokens.",
                                            technical_details=f"MetadataOptions={json.dumps(mo)}",
                                            impact="An SSRF in software on the instance can read the instance-role credentials from IMDSv1.",
                                            remediation="Set HttpTokens=required (aws ec2 modify-instance-metadata-options --http-tokens required).",
                                            references=["https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/configuring-IMDS-existing-instances.html"],
                                            evidence={"MetadataOptions": mo}))
                    else:
                        ctx.record("AWS-EC2-010", arn, "pass")
        if sgs not in (None, UNKNOWN):
            for sg in sgs.get("SecurityGroups", []):
                gid = sg["GroupId"]
                arn = f"arn:aws:ec2:{region}:{sess.account_id}:security-group/{gid}"
                attached = used_sgs.get(gid, [])
                exposed_public = [i for i in attached if i in public_instances]
                ctx.add_asset(AssetRecord("AWS::EC2::SecurityGroup", arn, sg.get("GroupName", gid), region,
                                          "unknown", {"vpc": sg.get("VpcId"), "attached_instances": len(attached)}))
                hit = False
                for perm in sg.get("IpPermissions", []):
                    srcs = _open_world(perm)
                    if not srcs:
                        continue
                    proto = perm.get("IpProtocol")
                    lo, hi = perm.get("FromPort", 0), perm.get("ToPort", 65535)
                    all_ports = proto == "-1" or (lo == 0 and hi == 65535)
                    exposed = [f"{p}/{n}" for p, n in {**MGMT_PORTS, **DB_PORTS}.items() if all_ports or lo <= p <= hi]
                    if not exposed and not all_ports:
                        continue
                    hit = True
                    sev = S.CRITICAL if (all_ports or any(int(e.split('/')[0]) in DB_PORTS for e in exposed)) and exposed_public else \
                        S.HIGH if exposed_public or attached else S.MEDIUM
                    ctx.add_finding(_fd("AWS-EC2-001", ("Security group allows all traffic from the internet" if all_ports else
                                                        "Security group exposes management/database ports to the internet"),
                                        sev, V.POTENTIAL, arn, "AWS::EC2::SecurityGroup", region, category="network", cwe="CWE-284",
                                        dedup_extra=f"{proto}:{lo}-{hi}",
                                        description=f"Security group {gid} ({sg.get('GroupName')}) allows {proto} {lo}-{hi} from {', '.join(srcs)}.",
                                        technical_details=f"Exposed services: {', '.join(exposed) or 'all ports'}. Attached to {len(attached)} instance(s), {len(exposed_public)} with a public IP.",
                                        impact="Services are reachable by internet-wide scanners and brute-force attacks; database ports invite direct data theft.",
                                        remediation="Restrict the source to known CIDRs, use SSM Session Manager instead of SSH/RDP, and keep databases in private subnets.",
                                        references=["https://docs.aws.amazon.com/vpc/latest/userguide/vpc-security-groups.html"],
                                        evidence={"rule": perm, "attached_instances": attached[:20], "public_instances": exposed_public[:20]},
                                        reproduction=[f"aws ec2 describe-security-groups --group-ids {gid} --region {region}"]))
                if not hit:
                    ctx.record("AWS-EC2-001", arn, "pass")
        vols = col.call("ec2.volumes", f"aws:{region}", ec2.describe_volumes)
        if vols not in (None, UNKNOWN):
            for v in vols.get("Volumes", []):
                arn = f"arn:aws:ec2:{region}:{sess.account_id}:volume/{v['VolumeId']}"
                vname = next((t["Value"] for t in v.get("Tags", []) if t.get("Key") == "Name"), v["VolumeId"])
                ctx.add_asset(AssetRecord("AWS::EC2::Volume", arn, vname, region, "private",
                                          {"encrypted": bool(v.get("Encrypted")), "size_gib": v.get("Size"),
                                           "attached_to": [a.get("InstanceId") for a in v.get("Attachments", [])]}))
                if not v.get("Encrypted"):
                    ctx.add_finding(_fd("AWS-EC2-020", "EBS volume is not encrypted", S.MEDIUM, V.CONFIRMED, arn, "AWS::EC2::Volume",
                                        region, category="encryption", cwe="CWE-311",
                                        description=f"Volume {v['VolumeId']} is unencrypted.",
                                        technical_details=f"Encrypted=false, attachments={[a.get('InstanceId') for a in v.get('Attachments', [])]}",
                                        impact="Snapshots and the volume can be shared or copied without key-level access control.",
                                        remediation="Create an encrypted snapshot copy and restore; enable EBS encryption by default.",
                                        references=["https://docs.aws.amazon.com/ebs/latest/userguide/ebs-encryption.html"],
                                        evidence={"VolumeId": v["VolumeId"], "Encrypted": False}))
                else:
                    ctx.record("AWS-EC2-020", arn, "pass")
        dflt = col.call("ec2.ebs_default", f"aws:{region}", ec2.get_ebs_encryption_by_default)
        if dflt not in (None, UNKNOWN) and not dflt.get("EbsEncryptionByDefault"):
            ctx.add_finding(_fd("AWS-EC2-021", "EBS encryption by default is disabled", S.LOW, V.CONFIRMED,
                                f"aws:account:{sess.account_id}:{region}", "AWS::Account", region, category="encryption",
                                cwe="CWE-311", description=f"New EBS volumes in {region} are not encrypted by default.",
                                technical_details="GetEbsEncryptionByDefault=false", impact="New volumes may be created unencrypted.",
                                remediation="aws ec2 enable-ebs-encryption-by-default --region " + region,
                                references=["https://docs.aws.amazon.com/ebs/latest/userguide/encryption-by-default.html"]))
        elif dflt not in (None, UNKNOWN):
            ctx.record("AWS-EC2-021", f"aws:account:{sess.account_id}:{region}", "pass")
        from .services import run_ec2_more
        run_ec2_more(sess, ctx, region, sgs)
    for_each_region(sess, ctx, _scan_region)


# ------------------------------------------------------------------ RDS
def run_rds(sess: AwsSession, ctx: ScanContext) -> None:
    col = Collector(sess, ctx, sess.account_id)
    def _scan_region(region: str) -> None:
        rds = sess.client("rds", region)
        ctx.set_current(f"RDS {region}")
        dbs = col.call("rds.instances", f"aws:{region}", rds.describe_db_instances)
        if dbs not in (None, UNKNOWN):
            for d in dbs.get("DBInstances", []):
                arn = d.get("DBInstanceArn")
                ident = d.get("DBInstanceIdentifier")
                ctx.add_asset(AssetRecord("AWS::RDS::DBInstance", arn, ident, region,
                                          "public" if d.get("PubliclyAccessible") else "private",
                                          {"engine": d.get("Engine"), "encrypted": d.get("StorageEncrypted")}))
                with ctx.evaluate(arn, "AWS-RDS-001", "AWS-RDS-002", "AWS-RDS-003", "AWS-RDS-004"):
                    base = dict(category="database")
                    if d.get("PubliclyAccessible"):
                        ctx.add_finding(_fd("AWS-RDS-001", "RDS instance is publicly accessible", S.HIGH, V.POTENTIAL, arn,
                                            "AWS::RDS::DBInstance", region, cwe="CWE-284",
                                            description=f"{ident} has PubliclyAccessible=true and resolves to a public IP.",
                                            technical_details="Reachability also depends on its security groups and subnet route tables.",
                                            impact="The database listener can be reached from the internet for brute force or exploitation.",
                                            remediation="Set PubliclyAccessible=false and place the instance in private subnets.",
                                            references=["https://docs.aws.amazon.com/AmazonRDS/latest/UserGuide/USER_VPC.WorkingWithRDSInstanceinaVPC.html"],
                                            evidence={"PubliclyAccessible": True, "Endpoint": (d.get("Endpoint") or {}).get("Address"),
                                                      "VpcSecurityGroups": d.get("VpcSecurityGroups")}, **base))
                    if not d.get("StorageEncrypted"):
                        ctx.add_finding(_fd("AWS-RDS-002", "RDS storage is not encrypted", S.MEDIUM, V.CONFIRMED, arn,
                                            "AWS::RDS::DBInstance", region, cwe="CWE-311",
                                            description=f"{ident} has StorageEncrypted=false.", technical_details="",
                                            impact="Data, snapshots and backups are stored without encryption at rest.",
                                            remediation="Restore from an encrypted snapshot copy; encryption cannot be enabled in place.",
                                            references=["https://docs.aws.amazon.com/AmazonRDS/latest/UserGuide/Overview.Encryption.html"],
                                            evidence={"StorageEncrypted": False}, **base))
                    if (d.get("BackupRetentionPeriod") or 0) == 0:
                        ctx.add_finding(_fd("AWS-RDS-003", "RDS automated backups are disabled", S.MEDIUM, V.CONFIRMED, arn,
                                            "AWS::RDS::DBInstance", region, cwe="CWE-693", description=f"{ident} has BackupRetentionPeriod=0.",
                                            technical_details="", impact="No point-in-time recovery after data loss.",
                                            remediation="Set a backup retention period (7-35 days).",
                                            references=["https://docs.aws.amazon.com/AmazonRDS/latest/UserGuide/USER_WorkingWithAutomatedBackups.html"],
                                            evidence={"BackupRetentionPeriod": 0}, **base))
                    if not d.get("DeletionProtection"):
                        ctx.add_finding(_fd("AWS-RDS-004", "RDS deletion protection is disabled", S.LOW, V.CONFIRMED, arn,
                                            "AWS::RDS::DBInstance", region, description=f"{ident} can be deleted without first disabling protection.",
                                            technical_details="DeletionProtection=false", impact="Accidental or malicious deletion in one API call.",
                                            remediation="Enable deletion protection.",
                                            references=["https://docs.aws.amazon.com/AmazonRDS/latest/UserGuide/USER_DeleteInstance.html"],
                                            evidence={"DeletionProtection": False}, **base))
        snaps = col.call("rds.snapshots", f"aws:{region}", rds.describe_db_snapshots, SnapshotType="manual")
        if snaps not in (None, UNKNOWN):
            for s in snaps.get("DBSnapshots", []):
                attrs = col.call("rds.snapshots", s["DBSnapshotArn"], rds.describe_db_snapshot_attributes,
                                 DBSnapshotIdentifier=s["DBSnapshotIdentifier"])
                if attrs in (None, UNKNOWN):
                    continue
                public_attr = [a for a in attrs.get("DBSnapshotAttributesResult", {}).get("DBSnapshotAttributes", [])
                               if a.get("AttributeName") == "restore" and "all" in (a.get("AttributeValues") or [])]
                if not public_attr:
                    ctx.record("AWS-RDS-005", s["DBSnapshotArn"], "pass")
                for a in public_attr:
                    ctx.add_finding(_fd("AWS-RDS-005", "RDS snapshot is public", S.CRITICAL, V.CONFIRMED, s["DBSnapshotArn"],
                                        "AWS::RDS::DBSnapshot", region, category="database", cwe="CWE-200",
                                        description=f"Snapshot {s['DBSnapshotIdentifier']} can be restored by any AWS account.",
                                        technical_details="restore attribute includes 'all'.",
                                        impact="Anyone can restore a full copy of the database.",
                                        remediation="Remove 'all' from the restore attribute (modify-db-snapshot-attribute --values-to-remove all).",
                                        references=["https://docs.aws.amazon.com/AmazonRDS/latest/UserGuide/USER_ShareSnapshot.html"],
                                        evidence={"attribute": a}, cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"))
    for_each_region(sess, ctx, _scan_region)


# ------------------------------------------------------------------ CloudTrail
def run_cloudtrail(sess: AwsSession, ctx: ScanContext) -> None:
    col = Collector(sess, ctx, sess.account_id)
    acc_res = f"aws:account:{sess.account_id}"
    ct = sess.client("cloudtrail")
    trails = col.call("ct.trails", acc_res, ct.describe_trails, includeShadowTrails=True)
    if trails in (None, UNKNOWN):
        return
    tl = trails.get("trailList", [])
    logging_multi = False
    multi_unknown = False
    for t in tl:
        home = t.get("HomeRegion") or sess.default_region
        st = col.call("ct.status", t["TrailARN"], sess.client("cloudtrail", home).get_trail_status, Name=t["TrailARN"])
        is_logging = None if st in (None, UNKNOWN) else st.get("IsLogging")
        if t.get("IsMultiRegionTrail") and is_logging:
            logging_multi = True
        elif t.get("IsMultiRegionTrail") and is_logging is None:
            multi_unknown = True
        ctx.add_asset(AssetRecord("AWS::CloudTrail::Trail", t["TrailARN"], t["Name"], home, "private",
                                  {"multi_region": t.get("IsMultiRegionTrail"), "logging": is_logging}))
        if is_logging is False:
            ctx.add_finding(_fd("AWS-CT-002", "CloudTrail trail is not logging", S.HIGH, V.CONFIRMED, t["TrailARN"],
                                "AWS::CloudTrail::Trail", home, category="logging", cwe="CWE-778",
                                description=f"Trail '{t['Name']}' exists but logging is stopped.", technical_details="GetTrailStatus IsLogging=false",
                                impact="API activity is not recorded.", remediation="aws cloudtrail start-logging --name " + t["Name"],
                                references=["https://docs.aws.amazon.com/awscloudtrail/latest/userguide/cloudtrail-turning-off-logging.html"]))
        elif is_logging:
            ctx.record("AWS-CT-002", t["TrailARN"], "pass")
        if not t.get("LogFileValidationEnabled"):
            ctx.add_finding(_fd("AWS-CT-003", "CloudTrail log file validation is disabled", S.LOW, V.CONFIRMED, t["TrailARN"],
                                "AWS::CloudTrail::Trail", home, category="logging", cwe="CWE-354",
                                description=f"Trail '{t['Name']}' does not produce digest files.", technical_details="LogFileValidationEnabled=false",
                                impact="Tampering with log files cannot be detected.", remediation="Enable log file validation.",
                                references=["https://docs.aws.amazon.com/awscloudtrail/latest/userguide/cloudtrail-log-file-validation-intro.html"]))
        else:
            ctx.record("AWS-CT-003", t["TrailARN"], "pass")
        if not t.get("KmsKeyId"):
            ctx.add_finding(_fd("AWS-CT-004", "CloudTrail logs are not encrypted with a KMS key", S.LOW, V.CONFIRMED, t["TrailARN"],
                                "AWS::CloudTrail::Trail", home, category="logging", cwe="CWE-311",
                                description=f"Trail '{t['Name']}' uses SSE-S3 for log files.", technical_details="KmsKeyId not set",
                                impact="Anyone who can read the log bucket can read the logs.", remediation="Configure SSE-KMS for the trail.",
                                references=["https://docs.aws.amazon.com/awscloudtrail/latest/userguide/encrypting-cloudtrail-log-files-with-aws-kms.html"]))
        else:
            ctx.record("AWS-CT-004", t["TrailARN"], "pass")
    if not logging_multi and multi_unknown:
        # A multi-region trail exists but its status could not be read: say so
        # rather than claim that no trail is logging.
        ctx.record("AWS-CT-001", acc_res, "error", "status of a multi-region trail could not be read")
    elif not logging_multi:
        ctx.add_finding(_fd("AWS-CT-001", "No multi-region CloudTrail trail is logging", S.HIGH, V.CONFIRMED, acc_res, "AWS::Account",
                            "global", category="logging", cwe="CWE-778",
                            description="No trail both covers all regions and is currently logging.",
                            technical_details=f"Trails found: {[t.get('Name') for t in tl]}",
                            impact="API activity in some or all regions is not recorded, so attacker actions are invisible.",
                            remediation="Create an organisation or multi-region trail delivering to a protected bucket.",
                            references=["https://docs.aws.amazon.com/awscloudtrail/latest/userguide/receive-cloudtrail-log-files-from-multiple-regions.html"]))
    else:
        ctx.record("AWS-CT-001", acc_res, "pass")
