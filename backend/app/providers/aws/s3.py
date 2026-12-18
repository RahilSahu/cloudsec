"""AWS S3 assessment engine.

Collection (read-only API calls) is separated from evaluation (pure functions
over a configuration snapshot) so every rule is unit-testable and so the
evidence attached to a finding is exactly the API output the rule saw.

Only Get*/List*/Describe* calls are made. Nothing is written, no object body
is ever downloaded. The two opt-in modules are:
  * anonymous verification: unsigned ListObjectsV2(MaxKeys=1), HeadObject and
    GetBucketAcl against in-scope buckets, to *confirm* public exposure;
  * data inspection: authenticated ListObjectsV2 of key *names* (bounded), to
    flag sensitive-looking files. Object contents are never read.
"""
from __future__ import annotations

import re
from datetime import datetime, timezone
from typing import Any, Callable

import botocore
from botocore.config import Config
from botocore.exceptions import ClientError

from ...core.plugin import (FindingDraft, ScanContext, Severity as S, Validation as V, AssetRecord,
                            run_parallel)
from .policy import (Grant, condition_summary, enforces_sse, enforces_tls, parse_policy, wildcard_resource)
from .session import AwsSession, error_code, is_denied
from ...core.sensitive import SENSITIVE_PATTERNS, classify_keys  # noqa: F401

REF = {
    "bpa": "https://docs.aws.amazon.com/AmazonS3/latest/userguide/access-control-block-public-access.html",
    "policy_status": "https://docs.aws.amazon.com/AmazonS3/latest/userguide/access-control-block-public-access.html#access-control-block-public-access-policy-status",
    "acl": "https://docs.aws.amazon.com/AmazonS3/latest/userguide/acl-overview.html",
    "ownership": "https://docs.aws.amazon.com/AmazonS3/latest/userguide/about-object-ownership.html",
    "tls": "https://docs.aws.amazon.com/AmazonS3/latest/userguide/security-best-practices.html#transit",
    "enc": "https://docs.aws.amazon.com/AmazonS3/latest/userguide/default-bucket-encryption.html",
    "kms_rot": "https://docs.aws.amazon.com/kms/latest/developerguide/rotate-keys.html",
    "kms_policy": "https://docs.aws.amazon.com/kms/latest/developerguide/key-policies.html",
    "versioning": "https://docs.aws.amazon.com/AmazonS3/latest/userguide/Versioning.html",
    "mfa_delete": "https://docs.aws.amazon.com/AmazonS3/latest/userguide/MultiFactorAuthenticationDelete.html",
    "object_lock": "https://docs.aws.amazon.com/AmazonS3/latest/userguide/object-lock.html",
    "lifecycle": "https://docs.aws.amazon.com/AmazonS3/latest/userguide/object-lifecycle-mgmt.html",
    "replication": "https://docs.aws.amazon.com/AmazonS3/latest/userguide/replication.html",
    "logging": "https://docs.aws.amazon.com/AmazonS3/latest/userguide/ServerLogs.html",
    "dataevents": "https://docs.aws.amazon.com/awscloudtrail/latest/userguide/logging-data-events-with-cloudtrail.html",
    "website": "https://docs.aws.amazon.com/AmazonS3/latest/userguide/WebsiteHosting.html",
    "cors": "https://docs.aws.amazon.com/AmazonS3/latest/userguide/cors.html",
    "ap": "https://docs.aws.amazon.com/AmazonS3/latest/userguide/access-points.html",
    "deputy": "https://docs.aws.amazon.com/IAM/latest/UserGuide/confused-deputy.html",
    "vpce": "https://docs.aws.amazon.com/AmazonS3/latest/userguide/example-bucket-policies-vpc-endpoint.html",
    "presign": "https://docs.aws.amazon.com/AmazonS3/latest/API/bucket-policy-s3-sigv4-conditions.html",
    "guardduty": "https://docs.aws.amazon.com/guardduty/latest/ug/s3-protection.html",
    "securityhub": "https://docs.aws.amazon.com/securityhub/latest/userguide/s3-controls.html",
    "config": "https://docs.aws.amazon.com/config/latest/developerguide/stop-start-recorder.html",
    "cis_alarm": "https://docs.aws.amazon.com/securityhub/latest/userguide/cloudwatch-controls.html",
    "cross": "https://docs.aws.amazon.com/AmazonS3/latest/userguide/example-walkthroughs-managing-access-example2.html",
}

ALL_USERS = "http://acs.amazonaws.com/groups/global/AllUsers"
AUTH_USERS = "http://acs.amazonaws.com/groups/global/AuthenticatedUsers"

CVSS_PUBLIC_WRITE = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:H/A:H"
CVSS_PUBLIC_READ = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"
CVSS_PUBLIC_LIST = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N"
CVSS_PUBLIC_PERM = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"

MISSING = {
    "policy": {"NoSuchBucketPolicy"},
    "bpa": {"NoSuchPublicAccessBlockConfiguration"},
    "ownership": {"OwnershipControlsNotFoundError"},
    "encryption": {"ServerSideEncryptionConfigurationNotFoundError"},
    "object_lock": {"ObjectLockConfigurationNotFoundError"},
    "lifecycle": {"NoSuchLifecycleConfiguration"},
    "replication": {"ReplicationConfigurationNotFoundError"},
    "website": {"NoSuchWebsiteConfiguration"},
    "cors": {"NoSuchCORSConfiguration"},
    "tags": {"NoSuchTagSet"},
    "policy_status": {"NoSuchBucketPolicy"},
}

UNKNOWN = object()  # marker: could not be read (permission / error)


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _json_safe(o: Any) -> Any:
    if isinstance(o, dict):
        return {k: _json_safe(v) for k, v in o.items() if k != "ResponseMetadata"}
    if isinstance(o, list):
        return [_json_safe(v) for v in o]
    if isinstance(o, datetime):
        return o.isoformat()
    if isinstance(o, bytes):
        return "<bytes>"
    return o


class Collector:
    """Read-only S3 configuration collector."""

    def __init__(self, sess: AwsSession, ctx: ScanContext, account_id: str):
        self.sess, self.ctx, self.account = sess, ctx, account_id

    def call(self, check: str, resource: str, fn: Callable, missing: set[str] | None = None, **kw) -> Any:
        """Throttled call. Returns None for 'not configured', UNKNOWN on denial/error."""
        self.ctx.check_cancel()
        self.ctx.throttle()
        try:
            return _json_safe(fn(**kw))
        except ClientError as exc:
            code = error_code(exc)
            if missing and code in missing:
                return None
            if is_denied(exc):
                self.ctx.record(check, resource, "error", f"permission denied ({code})")
            else:
                self.ctx.record(check, resource, "error", f"API error ({code})")
            return UNKNOWN
        except botocore.exceptions.BotoCoreError as exc:
            self.ctx.record(check, resource, "error", f"client error ({type(exc).__name__})")
            return UNKNOWN

    # ---------------- account level ----------------
    def account_snapshot(self) -> dict:
        res = f"aws:account:{self.account}"
        s3c = self.sess.client("s3control")
        snap: dict[str, Any] = {"account_id": self.account}
        r = self.call("collect.account_bpa", res, s3c.get_public_access_block, MISSING["bpa"], AccountId=self.account)
        snap["account_bpa"] = r if r in (None, UNKNOWN) else r.get("PublicAccessBlockConfiguration", {})

        ct = self.sess.client("cloudtrail")
        trails = self.call("collect.cloudtrail", res, ct.describe_trails, includeShadowTrails=True)
        snap["trails"] = UNKNOWN if trails is UNKNOWN else []
        if trails not in (None, UNKNOWN):
            for t in trails.get("trailList", []):
                arn = t.get("TrailARN")
                home = t.get("HomeRegion") or self.sess.default_region
                ctr = self.sess.client("cloudtrail", home)
                sel = self.call("collect.cloudtrail", res, ctr.get_event_selectors, TrailName=arn)
                status = self.call("collect.cloudtrail", res, ctr.get_trail_status, Name=arn)
                snap["trails"].append({
                    "name": t.get("Name"), "arn": arn, "home_region": home,
                    "multi_region": t.get("IsMultiRegionTrail", False),
                    "log_group": t.get("CloudWatchLogsLogGroupArn"),
                    "is_logging": None if status in (None, UNKNOWN) else status.get("IsLogging"),
                    "selectors": None if sel in (None, UNKNOWN) else {
                        "EventSelectors": sel.get("EventSelectors"),
                        "AdvancedEventSelectors": sel.get("AdvancedEventSelectors")},
                })

        gd = self.sess.client("guardduty")
        dets = self.call("collect.guardduty", res, gd.list_detectors)
        if dets in (None, UNKNOWN):
            snap["guardduty"] = UNKNOWN
        else:
            snap["guardduty"] = []
            for did in dets.get("DetectorIds", []):
                d = self.call("collect.guardduty", res, gd.get_detector, DetectorId=did)
                if d not in (None, UNKNOWN):
                    s3_on = (d.get("DataSources", {}).get("S3Logs", {}).get("Status") == "ENABLED") or any(
                        f.get("Name") == "S3_DATA_EVENTS" and f.get("Status") == "ENABLED"
                        for f in d.get("Features", []) or [])
                    snap["guardduty"].append({"id": did, "status": d.get("Status"), "s3_protection": s3_on})

        sh = self.sess.client("securityhub")
        hub = self.call("collect.securityhub", res, sh.describe_hub, {"InvalidAccessException", "ResourceNotFoundException"})
        snap["securityhub"] = hub if hub is UNKNOWN else (hub is not None)

        cfg = self.sess.client("config")
        rec = self.call("collect.config", res, cfg.describe_configuration_recorder_status)
        snap["config_recording"] = UNKNOWN if rec is UNKNOWN else any(
            r.get("recording") for r in (rec or {}).get("ConfigurationRecordersStatus", []))

        # CIS: metric filter + alarm for bucket policy changes on a trail's log group
        snap["policy_change_alarm"] = UNKNOWN if snap["trails"] is UNKNOWN else self._policy_change_alarm(snap["trails"], res)
        return snap

    def _policy_change_alarm(self, trails: list, res: str) -> bool | object:
        groups = [t for t in trails if t.get("log_group")]
        if not groups:
            return False
        for t in groups:
            lg_arn = t["log_group"]
            region = lg_arn.split(":")[3] if lg_arn.count(":") > 4 else self.sess.default_region
            name = lg_arn.split(":log-group:")[-1].split(":")[0]
            logs = self.sess.client("logs", region)
            mf = self.call("collect.alarms", res, logs.describe_metric_filters, logGroupName=name)
            if mf in (None, UNKNOWN):
                return UNKNOWN if mf is UNKNOWN else False
            for f in mf.get("metricFilters", []):
                if "PutBucketPolicy" in (f.get("filterPattern") or ""):
                    for mt in f.get("metricTransformations", []):
                        cw = self.sess.client("cloudwatch", region)
                        al = self.call("collect.alarms", res, cw.describe_alarms_for_metric,
                                       MetricName=mt["metricName"], Namespace=mt["metricNamespace"])
                        if al not in (None, UNKNOWN) and al.get("MetricAlarms"):
                            return True
        return False

    # ---------------- bucket level ----------------
    def bucket_snapshot(self, name: str, created: str | None) -> dict:
        arn = f"arn:aws:s3:::{name}"
        s3 = self.sess.client("s3")
        loc = self.call("collect.location", arn, s3.get_bucket_location, Bucket=name)
        region = "us-east-1"
        if loc not in (None, UNKNOWN):
            region = loc.get("LocationConstraint") or "us-east-1"
            if region == "EU":
                region = "eu-west-1"
        c = self.sess.client("s3", region)
        snap: dict[str, Any] = {"name": name, "arn": arn, "region": region, "created": created,
                                "location_known": loc not in (None, UNKNOWN)}

        def get(key: str, check: str, fn, **kw):
            snap[key] = self.call(check, arn, fn, MISSING.get(key), Bucket=name, **kw)

        get("acl", "collect.acl", c.get_bucket_acl)
        get("policy", "collect.policy", c.get_bucket_policy)
        if isinstance(snap["policy"], dict):
            snap["policy"] = snap["policy"].get("Policy")
        get("policy_status", "collect.policy_status", c.get_bucket_policy_status)
        if isinstance(snap["policy_status"], dict):
            snap["policy_status"] = bool(snap["policy_status"].get("PolicyStatus", {}).get("IsPublic"))
        get("bpa", "collect.bpa", c.get_public_access_block)
        if isinstance(snap["bpa"], dict):
            snap["bpa"] = snap["bpa"].get("PublicAccessBlockConfiguration", {})
        get("ownership", "collect.ownership", c.get_bucket_ownership_controls)
        if isinstance(snap["ownership"], dict):
            rules = snap["ownership"].get("OwnershipControls", {}).get("Rules", [])
            snap["ownership"] = rules[0].get("ObjectOwnership") if rules else None
        get("encryption", "collect.encryption", c.get_bucket_encryption)
        if isinstance(snap["encryption"], dict):
            snap["encryption"] = snap["encryption"].get("ServerSideEncryptionConfiguration", {}).get("Rules", [])
        get("versioning", "collect.versioning", c.get_bucket_versioning)
        get("object_lock", "collect.object_lock", c.get_object_lock_configuration)
        get("lifecycle", "collect.lifecycle", c.get_bucket_lifecycle_configuration)
        get("replication", "collect.replication", c.get_bucket_replication)
        get("logging", "collect.logging", c.get_bucket_logging)
        get("website", "collect.website", c.get_bucket_website)
        get("cors", "collect.cors", c.get_bucket_cors)
        get("tags", "collect.tags", c.get_bucket_tagging)

        # KMS key behind default encryption
        snap["kms"] = None
        rules = snap["encryption"] if isinstance(snap["encryption"], list) else []
        for rule in rules:
            d = rule.get("ApplyServerSideEncryptionByDefault", {})
            if d.get("SSEAlgorithm", "").startswith("aws:kms") and d.get("KMSMasterKeyID"):
                snap["kms"] = self._kms_info(d["KMSMasterKeyID"], region, arn)

        # Access points attached to this bucket
        s3c = self.sess.client("s3control", region)
        aps = self.call("collect.access_points", arn, s3c.list_access_points, AccountId=self.account, Bucket=name)
        if aps in (None, UNKNOWN):
            snap["access_points"] = aps
        else:
            snap["access_points"] = []
            for ap in aps.get("AccessPointList", []):
                apn = ap.get("Name")
                det = self.call("collect.access_points", arn, s3c.get_access_point, AccountId=self.account, Name=apn)
                pol = self.call("collect.access_points", arn, s3c.get_access_point_policy, {"NoSuchAccessPointPolicy"},
                                AccountId=self.account, Name=apn)
                st = self.call("collect.access_points", arn, s3c.get_access_point_policy_status,
                               {"NoSuchAccessPointPolicy"}, AccountId=self.account, Name=apn)
                snap["access_points"].append({
                    "name": apn, "arn": ap.get("AccessPointArn"), "network_origin": ap.get("NetworkOrigin"),
                    "bpa": None if det in (None, UNKNOWN) else det.get("PublicAccessBlockConfiguration"),
                    "policy": None if pol in (None, UNKNOWN) else pol.get("Policy"),
                    "policy_is_public": None if st in (None, UNKNOWN) else st.get("PolicyStatus", {}).get("IsPublic"),
                })
        return snap

    def _kms_info(self, key_id: str, region: str, arn: str) -> dict:
        if key_id.startswith("arn:aws:kms:"):
            region = key_id.split(":")[3]
        kms = self.sess.client("kms", region)
        info: dict[str, Any] = {"key_id": key_id}
        d = self.call("collect.kms", arn, kms.describe_key, KeyId=key_id)
        if d in (None, UNKNOWN):
            info["describe"] = UNKNOWN
            return info
        meta = d.get("KeyMetadata", {})
        info.update({"arn": meta.get("Arn"), "manager": meta.get("KeyManager"), "state": meta.get("KeyState"),
                     "spec": meta.get("KeySpec") or meta.get("CustomerMasterKeySpec"),
                     "account": (meta.get("Arn") or "").split(":")[4] if meta.get("Arn") else ""})
        if meta.get("KeyManager") == "CUSTOMER":
            rot = self.call("collect.kms", arn, kms.get_key_rotation_status, KeyId=meta["KeyId"])
            info["rotation"] = UNKNOWN if rot is UNKNOWN else (rot or {}).get("KeyRotationEnabled")
            pol = self.call("collect.kms", arn, kms.get_key_policy, KeyId=meta["KeyId"], PolicyName="default")
            info["policy"] = UNKNOWN if pol is UNKNOWN else (pol or {}).get("Policy")
        return info

    # ---------------- opt-in: anonymous verification ----------------
    def anonymous_probe(self, name: str, region: str, anon_client_factory: Callable[[str], Any]) -> dict:
        """Unsigned, read-only requests. Never writes. Never downloads object bodies."""
        arn = f"arn:aws:s3:::{name}"
        c = anon_client_factory(region)
        out: dict[str, Any] = {"list": None, "head_object": None, "get_acl": None, "sample_key_hash": None}

        def attempt(label, fn, **kw):
            self.ctx.check_cancel()
            self.ctx.throttle()
            try:
                return True, fn(**kw)
            except ClientError as exc:
                return False, error_code(exc)
            except botocore.exceptions.BotoCoreError as exc:
                return False, type(exc).__name__

        ok, r = attempt("list", c.list_objects_v2, Bucket=name, MaxKeys=1)
        out["list"] = {"allowed": ok, "detail": "HTTP 200" if ok else r,
                       "key_count": (r.get("KeyCount") if ok else None)}
        key = None
        if ok and r.get("Contents"):
            key = r["Contents"][0]["Key"]
        if key:
            import hashlib
            out["sample_key_hash"] = hashlib.sha256(key.encode()).hexdigest()[:16]
            ok2, r2 = attempt("head", c.head_object, Bucket=name, Key=key)
            out["head_object"] = {"allowed": ok2, "detail": "HTTP 200 (metadata only, body not retrieved)" if ok2 else r2,
                                  "content_length": r2.get("ContentLength") if ok2 else None}
        ok3, r3 = attempt("acl", c.get_bucket_acl, Bucket=name)
        out["get_acl"] = {"allowed": ok3, "detail": "HTTP 200" if ok3 else r3}
        self.ctx.record("anon.verify", arn, "pass", "anonymous probe completed")
        return out

    # ---------------- opt-in: data inspection (key names only) ----------------
    def list_key_names(self, name: str, region: str, limit: int) -> list[dict] | object:
        arn = f"arn:aws:s3:::{name}"
        c = self.sess.client("s3", region)
        keys: list[dict] = []
        token = None
        while len(keys) < limit:
            kw = {"Bucket": name, "MaxKeys": min(1000, limit - len(keys))}
            if token:
                kw["ContinuationToken"] = token
            r = self.call("inspect.list", arn, c.list_objects_v2, **kw)
            if r in (None, UNKNOWN):
                return UNKNOWN if r is UNKNOWN else keys
            for o in r.get("Contents", []):
                keys.append({"key": o["Key"], "size": o.get("Size"), "last_modified": o.get("LastModified"),
                             "storage_class": o.get("StorageClass")})
            if not r.get("IsTruncated"):
                break
            token = r.get("NextContinuationToken")
        return keys


# ======================================================================
#                              EVALUATION
# ======================================================================

def _bpa_effective(bucket_bpa, account_bpa) -> dict:
    keys = ("BlockPublicAcls", "IgnorePublicAcls", "BlockPublicPolicy", "RestrictPublicBuckets")
    out = {}
    for k in keys:
        b = bucket_bpa.get(k) if isinstance(bucket_bpa, dict) else (False if bucket_bpa is None else None)
        a = account_bpa.get(k) if isinstance(account_bpa, dict) else (False if account_bpa is None else None)
        if b is True or a is True:
            out[k] = True
        elif b is None or a is None:
            out[k] = None  # unknown
        else:
            out[k] = False
    return out


def _f(check, title, sev, val, snap, *, cat, desc, tech, impact, rem, refs, cwe="", ev=None, cfg=None,
       repro=None, cvss="", extra="", rtype="AWS::S3::Bucket", rid=None, region=None) -> FindingDraft:
    return FindingDraft(check_id=check, title=title, severity=sev, validation=val,
                        resource_id=rid or snap["arn"], resource_type=rtype, region=region or snap.get("region", ""),
                        category=cat, description=desc, technical_details=tech, impact=impact, remediation=rem,
                        references=refs, cwe=cwe, evidence=ev or {}, affected_config=cfg or {},
                        reproduction=repro or [], cvss_vector=cvss, dedup_extra=extra)


CLASS_TEXT = {
    "write": ("upload or overwrite objects", S.CRITICAL, CVSS_PUBLIC_WRITE,
              "Anyone can upload or overwrite objects: malware hosting, content tampering, cost abuse and data poisoning."),
    "delete": ("delete objects", S.CRITICAL, CVSS_PUBLIC_WRITE,
               "Anyone can delete objects or versions, causing data loss and service outage."),
    "permissions": ("change bucket permissions or protection settings", S.CRITICAL, CVSS_PUBLIC_PERM,
                    "Anyone can rewrite the bucket's access controls and take full control of its data."),
    "read": ("read objects", S.HIGH, CVSS_PUBLIC_READ,
             "Anyone who knows or guesses an object key can download it, exposing the data stored in the bucket."),
    "list": ("list objects", S.HIGH, CVSS_PUBLIC_LIST,
             "Anyone can enumerate every object key, revealing file names and making all readable objects discoverable."),
    "read_acp": ("read access-control configuration", S.MEDIUM, "",
                 "Anyone can read the bucket's ACL or policy, disclosing account identifiers and access design."),
    "all": ("perform any S3 action", S.CRITICAL, CVSS_PUBLIC_PERM,
            "Every S3 action is allowed to anyone: full read, write, delete and permission takeover."),
    "not_action": ("perform all actions except an excluded list (NotAction)", S.HIGH, "",
                   "A NotAction allow grants every action that is not explicitly excluded, which usually includes reads and writes."),
}


def evaluate_bucket(snap: dict, account: dict, anon: dict | None = None,
                    inspection: list | object | None = None) -> tuple[list[FindingDraft], list[tuple], str]:
    """Pure rule evaluation. Returns findings, coverage tuples (check, outcome, msg) and exposure."""
    F: list[FindingDraft] = []
    cov: list[tuple[str, str, str]] = []
    name, arn, region = snap["name"], snap["arn"], snap["region"]
    acct = account.get("account_id", "")

    def unknown(*vals) -> bool:
        return any(v is UNKNOWN for v in vals)

    # ---- Block Public Access (bucket) ----
    bpa, abpa = snap.get("bpa"), account.get("account_bpa")
    eff = _bpa_effective(bpa, abpa)
    if unknown(bpa):
        cov.append(("AWS-S3-002", "error", "bucket BPA unreadable"))
    else:
        missing = [k for k, v in ((bpa or {}).items() if isinstance(bpa, dict) else []) if v is False]
        if bpa is None:
            missing = ["BlockPublicAcls", "IgnorePublicAcls", "BlockPublicPolicy", "RestrictPublicBuckets"]
        acct_covers = isinstance(abpa, dict) and all(abpa.get(k) for k in missing)
        if missing and not acct_covers:
            F.append(_f("AWS-S3-002", "S3 Block Public Access is not fully enabled on bucket", S.MEDIUM, V.POTENTIAL, snap,
                        cat="access-control", cwe="CWE-732",
                        desc=f"Bucket '{name}' does not enforce all four Block Public Access settings, and the account-level settings do not cover the gap.",
                        tech="Missing settings: " + ", ".join(missing) + ". Without them, a future ACL or policy change can make data public.",
                        impact="A single mistaken policy or ACL edit could expose the bucket to the internet.",
                        rem="Enable all four Block Public Access settings on the bucket (or account) unless the bucket intentionally serves public content behind a reviewed exception.",
                        refs=[REF["bpa"]], ev={"bucket_bpa": bpa, "account_bpa": abpa if abpa is not UNKNOWN else "unreadable"},
                        cfg={"PublicAccessBlockConfiguration": bpa},
                        repro=[f"aws s3api get-public-access-block --bucket {name}",
                               f"aws s3control get-public-access-block --account-id {acct}"]))
        else:
            cov.append(("AWS-S3-002", "pass", ""))

    # ---- Object ownership / ACLs ----
    own, acl = snap.get("ownership"), snap.get("acl")
    acls_disabled = own == "BucketOwnerEnforced"
    if unknown(own):
        cov.append(("AWS-S3-019", "error", "ownership controls unreadable"))
    elif not acls_disabled:
        F.append(_f("AWS-S3-019", "S3 ACLs are enabled (Object Ownership not set to BucketOwnerEnforced)", S.LOW,
                    V.INFORMATIONAL, snap, cat="access-control", cwe="CWE-732",
                    desc=f"Bucket '{name}' still evaluates access control lists.",
                    tech=f"ObjectOwnership is '{own or 'not configured (legacy: ObjectWriter)'}'. ACLs add a second, easily overlooked permission path and let other accounts own uploaded objects.",
                    impact="Objects uploaded by other principals may remain owned by them and ACL grants can silently widen access.",
                    rem="Set Object Ownership to BucketOwnerEnforced after confirming no workload depends on ACLs.",
                    refs=[REF["ownership"]], ev={"ObjectOwnership": own}, cfg={"ObjectOwnership": own},
                    repro=[f"aws s3api get-bucket-ownership-controls --bucket {name}"]))
    else:
        cov.append(("AWS-S3-019", "pass", ""))

    acl_public: list[dict] = []
    acl_external: list[dict] = []
    if unknown(acl):
        cov.append(("AWS-S3-003", "error", "ACL unreadable"))
    elif isinstance(acl, dict):
        owner_id = acl.get("Owner", {}).get("ID")
        for g in acl.get("Grants", []):
            gr = g.get("Grantee", {})
            if gr.get("URI") in (ALL_USERS, AUTH_USERS):
                acl_public.append({"grantee": gr.get("URI").rsplit("/", 1)[-1], "permission": g.get("Permission")})
            elif gr.get("Type") == "CanonicalUser" and gr.get("ID") and gr.get("ID") != owner_id:
                acl_external.append({"canonical_id": gr.get("ID"), "permission": g.get("Permission")})
        if acl_public and not acls_disabled:
            ignored = eff.get("IgnorePublicAcls") is True
            perms = sorted({g["permission"] for g in acl_public})
            sev = S.CRITICAL if any(p in ("WRITE", "WRITE_ACP", "FULL_CONTROL") for p in perms) else S.HIGH
            if ignored:
                sev = S.LOW
            F.append(_f("AWS-S3-003", "S3 bucket ACL grants access to all users" + (" (neutralised by IgnorePublicAcls)" if ignored else ""),
                        sev, V.INFORMATIONAL if ignored else V.POTENTIAL, snap, cat="public-exposure", cwe="CWE-732",
                        desc=f"The ACL of bucket '{name}' grants {', '.join(perms)} to AllUsers/AuthenticatedUsers.",
                        tech="Public ACL grants: " + "; ".join(f"{g['grantee']}={g['permission']}" for g in acl_public)
                             + (". Block Public Access IgnorePublicAcls is in effect, so S3 currently ignores these grants." if ignored else "."),
                        impact="Anonymous or any-AWS-account access to the bucket according to the granted permissions." if not ignored
                        else "No current exposure, but the grant becomes effective if IgnorePublicAcls is ever disabled.",
                        rem="Remove the AllUsers/AuthenticatedUsers grants (aws s3api put-bucket-acl --acl private) and set Object Ownership to BucketOwnerEnforced.",
                        refs=[REF["acl"], REF["bpa"]], ev={"public_grants": acl_public, "IgnorePublicAcls": eff.get("IgnorePublicAcls")},
                        cfg={"Grants": acl.get("Grants")}, cvss="" if ignored else (CVSS_PUBLIC_WRITE if sev == S.CRITICAL else CVSS_PUBLIC_READ),
                        repro=[f"aws s3api get-bucket-acl --bucket {name}"]))
        else:
            cov.append(("AWS-S3-003", "pass", ""))
        if acl_external and not acls_disabled:
            F.append(_f("AWS-S3-020", "S3 bucket ACL grants access to another AWS account", S.MEDIUM, V.POTENTIAL, snap,
                        cat="cross-account", cwe="CWE-284",
                        desc=f"The ACL of bucket '{name}' grants permissions to canonical user IDs other than the bucket owner.",
                        tech="External grants: " + "; ".join(f"{g['canonical_id'][:12]}…={g['permission']}" for g in acl_external),
                        impact="Another account can access the bucket outside of IAM/bucket-policy review.",
                        rem="Replace ACL grants with an explicit, reviewed bucket policy and disable ACLs.",
                        refs=[REF["acl"], REF["cross"]], ev={"external_grants": acl_external},
                        repro=[f"aws s3api get-bucket-acl --bucket {name}"]))
    # ---- Bucket policy ----
    pol = snap.get("policy")
    grants: list[Grant] = []
    pstatus = snap.get("policy_status")
    public_classes: set[str] = set()
    if unknown(pol):
        cov.append(("AWS-S3-004", "error", "bucket policy unreadable"))
    else:
        try:
            grants = parse_policy(pol, acct)
        except Exception:  # noqa: BLE001
            cov.append(("AWS-S3-004", "error", "bucket policy could not be parsed"))
            grants = []
        restricted = eff.get("RestrictPublicBuckets") is True
        pub = [g for g in grants if g.public]
        for g in pub:
            public_classes |= g.classes
        if pub:
            aws_says_public = pstatus is True
            for cls in sorted(public_classes, key=lambda c: ["all", "permissions", "write", "delete", "not_action", "read", "list", "read_acp"].index(c) if c in ["all", "permissions", "write", "delete", "not_action", "read", "list", "read_acp"] else 99):
                verb, sev, cvss, imp = CLASS_TEXT.get(cls, (cls, S.HIGH, "", ""))
                stmts = [g for g in pub if cls in g.classes]
                if restricted:
                    sev2, val, cvss2 = S.LOW, V.INFORMATIONAL, ""
                    title = f"S3 bucket policy allows anyone to {verb} (blocked by RestrictPublicBuckets)"
                else:
                    sev2 = sev
                    val = V.CONFIRMED if aws_says_public else V.POTENTIAL
                    cvss2 = cvss
                    title = f"S3 bucket policy allows anyone to {verb}"
                F.append(_f("AWS-S3-004", title, sev2, val, snap, cat="public-exposure", cwe="CWE-732", extra=cls,
                            desc=f"Bucket '{name}' has a policy statement that grants '{verb}' to a wildcard principal without a restricting condition.",
                            tech=("Statements: " + ", ".join(f"{g.sid} ({', '.join(g.actions)} on {', '.join(g.resources)})" for g in stmts)
                                  + f". AWS GetBucketPolicyStatus IsPublic={pstatus if pstatus is not UNKNOWN else 'unreadable'}"
                                  + (". RestrictPublicBuckets is enabled, so S3 restricts access to the bucket owner and AWS services." if restricted else ".")),
                            impact=imp if not restricted else "No current exposure; becomes public if RestrictPublicBuckets is disabled.",
                            rem="Remove the wildcard principal or add a restricting condition (aws:PrincipalOrgID, aws:SourceVpce, aws:SourceArn). Serve public content through CloudFront with Origin Access Control instead of a public bucket policy.",
                            refs=[REF["policy_status"], REF["bpa"]], cvss=cvss2,
                            ev={"statements": [g.raw for g in stmts], "PolicyStatus.IsPublic": pstatus if pstatus is not UNKNOWN else "unreadable",
                                "RestrictPublicBuckets": eff.get("RestrictPublicBuckets"),
                                "validation_basis": "AWS-side policy evaluation (GetBucketPolicyStatus) agrees" if (aws_says_public and not restricted) else "static policy analysis"},
                            cfg={"Policy": pol},
                            repro=[f"aws s3api get-bucket-policy --bucket {name} --query Policy --output text",
                                   f"aws s3api get-bucket-policy-status --bucket {name}",
                                   f"aws s3api get-public-access-block --bucket {name}"]))
        else:
            cov.append(("AWS-S3-004", "pass", ""))

        # cross-account principals
        ext: dict[str, set] = {}
        ext_stmts: dict[str, list] = {}
        for g in grants:
            if g.effect != "Allow" or g.public:
                continue
            for a in g.external_accounts:
                ext.setdefault(a, set()).update(g.classes)
                ext_stmts.setdefault(a, []).append(g.raw)
        for a, classes in sorted(ext.items()):
            writes = classes & {"write", "delete", "permissions", "all", "not_action"}
            sev = S.HIGH if writes else S.MEDIUM
            F.append(_f("AWS-S3-005", f"S3 bucket policy grants {'write' if writes else 'read'} access to external account {a}",
                        sev, V.POTENTIAL, snap, cat="cross-account", cwe="CWE-284", extra=a,
                        desc=f"Bucket '{name}' trusts AWS account {a}, which is not the bucket owner ({acct}).",
                        tech="Granted action classes: " + ", ".join(sorted(classes)) + ". Any principal that account authorises can use these permissions.",
                        impact=("The external account can modify or delete data in this bucket." if writes else
                                "The external account can read data from this bucket.") + " Its own security posture becomes part of yours.",
                        rem="Confirm the external account is a known partner or your own organisation member. Scope the grant to specific role ARNs, required actions and prefixes, and add aws:PrincipalOrgID where applicable.",
                        refs=[REF["cross"]], ev={"external_account": a, "statements": ext_stmts[a]},
                        repro=[f"aws s3api get-bucket-policy --bucket {name} --query Policy --output text"]))
        if not ext:
            cov.append(("AWS-S3-005", "pass", ""))

        # wildcard actions to non-public, non-owner principals (overly permissive)
        broad = [g for g in grants if g.effect == "Allow" and not g.public and ("all" in g.classes or "not_action" in g.classes)
                 and g.principal_kind in ("account", "mixed", "federated")]
        if broad:
            F.append(_f("AWS-S3-006", "S3 bucket policy grants wildcard actions", S.MEDIUM, V.POTENTIAL, snap,
                        cat="access-control", cwe="CWE-732",
                        desc=f"Bucket '{name}' grants s3:* (or NotAction) to named principals.",
                        tech="Statements: " + ", ".join(f"{g.sid} → {', '.join(g.principals)[:200]}" for g in broad)
                             + ("; resource is also wildcarded." if any(wildcard_resource(g) for g in broad) else ""),
                        impact="Principals receive destructive and permission-changing actions they rarely need.",
                        rem="Replace s3:* with the specific actions each principal needs and scope Resource to required prefixes.",
                        refs=[REF["cross"]], ev={"statements": [g.raw for g in broad]},
                        repro=[f"aws s3api get-bucket-policy --bucket {name} --query Policy --output text"]))
        else:
            cov.append(("AWS-S3-006", "pass", ""))

        # confused deputy: service principals without source restriction
        svc = [g for g in grants if g.effect == "Allow" and g.principal_kind == "service" and not g.restricting_keys]
        if svc:
            F.append(_f("AWS-S3-024", "S3 bucket policy grants an AWS service access without source conditions", S.LOW,
                        V.POTENTIAL, snap, cat="access-control", cwe="CWE-441",
                        desc=f"Bucket '{name}' allows AWS service principal(s) without aws:SourceAccount/aws:SourceArn.",
                        tech="Statements: " + ", ".join(f"{g.sid} → {', '.join(g.principals)}" for g in svc),
                        impact="Another customer's resource using the same service could be used to act on this bucket (confused deputy).",
                        rem="Add aws:SourceAccount and aws:SourceArn conditions to every service-principal statement.",
                        refs=[REF["deputy"]], ev={"statements": [g.raw for g in svc]},
                        repro=[f"aws s3api get-bucket-policy --bucket {name} --query Policy --output text"]))

        # TLS enforcement
        if enforces_tls(grants):
            cov.append(("AWS-S3-007", "pass", ""))
        else:
            F.append(_f("AWS-S3-007", "S3 bucket does not enforce encryption in transit (TLS)", S.MEDIUM, V.POTENTIAL, snap,
                        cat="encryption", cwe="CWE-319",
                        desc=f"No bucket-policy statement on '{name}' denies requests made without TLS.",
                        tech="Expected a Deny statement for s3:* with Condition Bool aws:SecureTransport=false (or s3:TlsVersion < 1.2). None found.",
                        impact="Clients can be configured (or downgraded) to send data and credentials-signed requests over plain HTTP.",
                        rem='Add {"Effect":"Deny","Principal":"*","Action":"s3:*","Resource":["arn:aws:s3:::BUCKET","arn:aws:s3:::BUCKET/*"],"Condition":{"Bool":{"aws:SecureTransport":"false"}}}.',
                        refs=[REF["tls"]], ev={"policy_present": bool(pol)},
                        repro=[f"aws s3api get-bucket-policy --bucket {name} --query Policy --output text"]))
        # network / org restriction (informational)
        csum = condition_summary(grants)
        if not (csum["network_restricted"] or csum["org_restricted"]):
            F.append(_f("AWS-S3-025", "S3 bucket access is not restricted by network or organisation", S.INFO,
                        V.INFORMATIONAL, snap, cat="network",
                        desc=f"Bucket '{name}' has no policy conditions on VPC endpoint, source IP or AWS Organization.",
                        tech="Condition keys present: " + (", ".join(csum["condition_keys"]) or "none")
                             + ". Valid credentials or a leaked presigned URL work from any network.",
                        impact="Stolen credentials or presigned URLs can be used from anywhere on the internet.",
                        rem="For internal buckets, add Deny statements requiring aws:SourceVpce / aws:SourceIp and aws:PrincipalOrgID, and consider s3:signatureAge to limit presigned URL lifetime.",
                        refs=[REF["vpce"], REF["presign"]], ev=csum))

    # ---- Encryption ----
    enc = snap.get("encryption")
    if unknown(enc):
        cov.append(("AWS-S3-008", "error", "encryption config unreadable"))
    elif not enc:
        F.append(_f("AWS-S3-008", "S3 bucket has no default encryption configuration", S.MEDIUM, V.POTENTIAL, snap,
                    cat="encryption", cwe="CWE-311",
                    desc=f"GetBucketEncryption returned no configuration for '{name}'.",
                    tech="AWS applies SSE-S3 to new objects in all buckets since Jan 2023, but this bucket reports no explicit configuration; older objects may be unencrypted.",
                    impact="Objects written before default encryption may be stored unencrypted at rest.",
                    rem="Configure default encryption (SSE-KMS with a customer managed key for sensitive data) and re-encrypt legacy objects with S3 Batch Operations.",
                    refs=[REF["enc"]], repro=[f"aws s3api get-bucket-encryption --bucket {name}"]))
    else:
        algos = [r.get("ApplyServerSideEncryptionByDefault", {}).get("SSEAlgorithm") for r in enc]
        kms = snap.get("kms")
        if all(a == "AES256" for a in algos):
            F.append(_f("AWS-S3-008", "S3 bucket uses SSE-S3 instead of a customer-managed KMS key", S.INFO, V.INFORMATIONAL, snap,
                        cat="encryption",
                        desc=f"Bucket '{name}' encrypts with S3-managed keys (SSE-S3).",
                        tech="SSE-S3 protects against physical media loss but key access cannot be restricted or audited separately from S3 access.",
                        impact="Anyone with s3:GetObject can read data; there is no independent key-level control or CloudTrail record of key use.",
                        rem="For sensitive data use SSE-KMS with a customer managed key, enable S3 Bucket Keys, and restrict kms:Decrypt in the key policy.",
                        refs=[REF["enc"]], ev={"rules": enc, "policy_enforces_sse": enforces_sse(grants)},
                        repro=[f"aws s3api get-bucket-encryption --bucket {name}"]))
        else:
            cov.append(("AWS-S3-008", "pass", ""))
        if isinstance(kms, dict) and kms.get("describe") is not UNKNOWN:
            if kms.get("manager") == "AWS":
                F.append(_f("AWS-S3-010", "S3 bucket uses the AWS managed KMS key (aws/s3)", S.INFO, V.INFORMATIONAL, snap,
                            cat="encryption", desc=f"Bucket '{name}' uses SSE-KMS with the AWS managed key.",
                            tech="AWS managed keys cannot have custom key policies, so key access cannot be restricted beyond IAM.",
                            impact="No separation of duties between data access and key access.",
                            rem="Use a customer managed KMS key with a restrictive key policy.",
                            refs=[REF["kms_policy"]], ev={"key": {k: v for k, v in kms.items() if k != "policy"}}))
            if kms.get("manager") == "CUSTOMER":
                if kms.get("rotation") is UNKNOWN:
                    cov.append(("AWS-S3-010", "error", "key rotation status unreadable"))
                elif kms.get("rotation") is False and kms.get("spec") in (None, "SYMMETRIC_DEFAULT"):
                    F.append(_f("AWS-S3-010", "Customer-managed KMS key for S3 bucket has rotation disabled", S.LOW,
                                V.POTENTIAL, snap, cat="encryption", cwe="CWE-320",
                                desc=f"The KMS key used by '{name}' does not rotate automatically.",
                                tech=f"Key {kms.get('arn')} KeyRotationEnabled=false.",
                                impact="Long-lived key material increases the blast radius of a key compromise.",
                                rem="Enable automatic key rotation (aws kms enable-key-rotation).",
                                refs=[REF["kms_rot"]], ev={"key_arn": kms.get("arn"), "KeyRotationEnabled": False},
                                repro=[f"aws kms get-key-rotation-status --key-id {kms.get('arn')}"]))
                else:
                    cov.append(("AWS-S3-010", "pass", ""))
                kp = kms.get("policy")
                if kp is UNKNOWN:
                    cov.append(("AWS-S3-011", "error", "key policy unreadable"))
                elif kp:
                    kg = parse_policy(kp, kms.get("account") or acct)
                    open_kg = [g for g in kg if g.public]
                    if open_kg:
                        F.append(_f("AWS-S3-011", "KMS key protecting S3 bucket allows any principal", S.HIGH, V.POTENTIAL, snap,
                                    cat="encryption", cwe="CWE-732",
                                    desc=f"The key policy of the KMS key used by '{name}' grants actions to '*' without restricting conditions.",
                                    tech="Statements: " + ", ".join(f"{g.sid} ({', '.join(g.actions)})" for g in open_kg),
                                    impact="Any AWS principal may be able to use the key (e.g. kms:Decrypt), removing the protection that SSE-KMS adds.",
                                    rem="Restrict key policy principals to specific roles and add kms:ViaService / kms:CallerAccount conditions.",
                                    refs=[REF["kms_policy"]], ev={"key_arn": kms.get("arn"), "statements": [g.raw for g in open_kg]},
                                    repro=[f"aws kms get-key-policy --key-id {kms.get('arn')} --policy-name default"]))
                    else:
                        cov.append(("AWS-S3-011", "pass", ""))
            if kms.get("account") and kms.get("account") != acct:
                F.append(_f("AWS-S3-010", "S3 bucket is encrypted with a KMS key in another account", S.INFO, V.INFORMATIONAL, snap,
                            cat="encryption", extra="xacct",
                            desc=f"The default encryption key of '{name}' belongs to account {kms.get('account')}.",
                            tech="Availability and access to the data depend on another account's key policy.",
                            impact="The other account can revoke decryption or, depending on its key policy, decrypt your data.",
                            rem="Confirm this is intended; otherwise use a key in the bucket owner's account.", refs=[REF["kms_policy"]],
                            ev={"key_arn": kms.get("arn")}))

    # ---- Data protection ----
    ver = snap.get("versioning")
    if unknown(ver):
        cov.append(("AWS-S3-012", "error", "versioning unreadable"))
    else:
        status = (ver or {}).get("Status")
        if status != "Enabled":
            F.append(_f("AWS-S3-012", "S3 bucket versioning is not enabled", S.LOW if not (public_classes & {"write", "delete", "all"}) else S.MEDIUM,
                        V.POTENTIAL, snap, cat="data-protection", cwe="CWE-693",
                        desc=f"Versioning on '{name}' is {status or 'never enabled'}.",
                        tech="Without versioning, overwritten or deleted objects cannot be recovered (ransomware, accidental deletion).",
                        impact="Permanent data loss from deletion or overwrite.",
                        rem="Enable versioning and add a lifecycle rule to expire noncurrent versions after a retention period.",
                        refs=[REF["versioning"]], ev={"Versioning": ver},
                        repro=[f"aws s3api get-bucket-versioning --bucket {name}"]))
        else:
            cov.append(("AWS-S3-012", "pass", ""))
            if (ver or {}).get("MFADelete") != "Enabled":
                F.append(_f("AWS-S3-013", "S3 MFA Delete is not enabled", S.INFO, V.INFORMATIONAL, snap, cat="data-protection",
                            desc=f"Versioned bucket '{name}' does not require MFA to permanently delete versions or change versioning.",
                            tech="MFADelete can only be enabled by the root user via the API/CLI.",
                            impact="A compromised administrator role can permanently delete object versions.",
                            rem="Enable MFA Delete for buckets holding critical data, or use Object Lock (compliance mode) instead.",
                            refs=[REF["mfa_delete"]], ev={"Versioning": ver}))
    ol = snap.get("object_lock")
    if not unknown(ol):
        enabled = isinstance(ol, dict) and ol.get("ObjectLockConfiguration", {}).get("ObjectLockEnabled") == "Enabled"
        if not enabled:
            F.append(_f("AWS-S3-014", "S3 Object Lock is not enabled", S.INFO, V.INFORMATIONAL, snap, cat="data-protection",
                        desc=f"Bucket '{name}' has no Object Lock (WORM) protection.",
                        tech="Object Lock prevents deletion/overwrite for a retention period even by administrators (compliance mode).",
                        impact="Backups and audit data in this bucket can be deleted by a compromised privileged identity.",
                        rem="For backup, log and compliance buckets enable Object Lock with a default retention.",
                        refs=[REF["object_lock"]], ev={"ObjectLock": ol}))
        else:
            cov.append(("AWS-S3-014", "pass", ""))
    else:
        cov.append(("AWS-S3-014", "error", "object lock unreadable"))
    lc = snap.get("lifecycle")
    if lc is None:
        F.append(_f("AWS-S3-015", "S3 bucket has no lifecycle configuration", S.INFO, V.INFORMATIONAL, snap, cat="data-protection",
                    desc=f"Bucket '{name}' has no lifecycle rules.",
                    tech="Without lifecycle rules, noncurrent versions, incomplete multipart uploads and stale data are kept indefinitely.",
                    impact="Data is retained longer than necessary (privacy/data-minimisation risk) and storage cost grows.",
                    rem="Add lifecycle rules for retention, noncurrent version expiry and AbortIncompleteMultipartUpload.",
                    refs=[REF["lifecycle"]]))
    elif lc is not UNKNOWN:
        cov.append(("AWS-S3-015", "pass", ""))
    rep = snap.get("replication")
    if rep is None and not unknown(ver) and (ver or {}).get("Status") != "Enabled":
        F.append(_f("AWS-S3-016", "S3 bucket has no recovery copy (no versioning, no replication)", S.LOW, V.POTENTIAL, snap,
                    cat="data-protection", cwe="CWE-693",
                    desc=f"Bucket '{name}' is neither versioned nor replicated.",
                    tech="No point-in-time or secondary copy of the data exists at the S3 layer (AWS Backup coverage was not evaluated here).",
                    impact="Deletion, corruption or ransomware results in unrecoverable data loss.",
                    rem="Enable versioning and Cross-Region/Same-Region Replication, or protect the bucket with AWS Backup.",
                    refs=[REF["replication"]]))
    elif rep is not UNKNOWN:
        cov.append(("AWS-S3-016", "pass", ""))

    # ---- Logging ----
    lg = snap.get("logging")
    if unknown(lg):
        cov.append(("AWS-S3-017", "error", "logging unreadable"))
    elif not (lg or {}).get("LoggingEnabled"):
        F.append(_f("AWS-S3-017", "S3 server access logging is disabled", S.LOW, V.POTENTIAL, snap, cat="logging", cwe="CWE-778",
                    desc=f"Server access logging is not enabled for '{name}'.",
                    tech="Server access logs record every request (including anonymous requests that CloudTrail data events may not cover).",
                    impact="Unauthorised access and data exfiltration cannot be investigated.",
                    rem="Enable server access logging to a dedicated, restricted log bucket (or enable CloudTrail data events).",
                    refs=[REF["logging"]], repro=[f"aws s3api get-bucket-logging --bucket {name}"]))
    else:
        cov.append(("AWS-S3-017", "pass", ""))
    trails = account.get("trails")
    if trails is UNKNOWN:
        cov.append(("AWS-S3-018", "error", "CloudTrail unreadable"))
    else:
        covered = data_events_cover(trails or [], name)
        if covered is None:
            cov.append(("AWS-S3-018", "error", "trail event selectors unreadable"))
        elif not covered:
            F.append(_f("AWS-S3-018", "CloudTrail does not record S3 data events for bucket", S.MEDIUM, V.POTENTIAL, snap,
                        cat="logging", cwe="CWE-778",
                        desc=f"No active CloudTrail trail logs object-level (data) events for '{name}'.",
                        tech=f"Trails evaluated: {len(trails or [])}. No basic or advanced event selector matched AWS::S3::Object for this bucket on a logging trail.",
                        impact="GetObject/PutObject/DeleteObject calls are not recorded, so data access cannot be attributed in an incident.",
                        rem="Add a data event selector (or advanced selector resources.type=AWS::S3::Object) covering this bucket on a multi-region trail.",
                        refs=[REF["dataevents"]], ev={"trails": [{"name": t.get("name"), "is_logging": t.get("is_logging"),
                                                                  "selectors": t.get("selectors")} for t in (trails or [])]},
                        repro=["aws cloudtrail describe-trails", "aws cloudtrail get-event-selectors --trail-name TRAIL"]))
        else:
            cov.append(("AWS-S3-018", "pass", ""))

    # ---- Website / CORS ----
    web = snap.get("website")
    if isinstance(web, dict) and (web.get("IndexDocument") or web.get("RedirectAllRequestsTo") or web.get("RoutingRules")):
        is_pub = bool(public_classes & {"read", "all"}) and eff.get("RestrictPublicBuckets") is not True
        F.append(_f("AWS-S3-021", "S3 static website hosting is enabled" + (" on a public bucket" if is_pub else ""),
                    S.LOW if is_pub else S.INFO, V.INFORMATIONAL, snap, cat="web",
                    desc=f"Bucket '{name}' has a website configuration.",
                    tech="S3 website endpoints are HTTP-only and cannot use Origin Access Control."
                         + (" The bucket is publicly readable to serve the site." if is_pub else
                            " The bucket is not public, so the website endpoint will return 403 (misconfiguration or stale config)."),
                    impact="Content is served without TLS from a public bucket; dangling website configs can be confusing or abused after DNS changes.",
                    rem="Serve static sites through CloudFront with Origin Access Control and a private bucket; remove unused website configuration.",
                    refs=[REF["website"]], ev={"Website": web},
                    repro=[f"aws s3api get-bucket-website --bucket {name}"]))
    cors = snap.get("cors")
    if isinstance(cors, dict):
        risky = [r for r in cors.get("CORSRules", []) if "*" in (r.get("AllowedOrigins") or [])
                 and set(r.get("AllowedMethods") or []) & {"PUT", "POST", "DELETE"}]
        if risky:
            F.append(_f("AWS-S3-022", "S3 CORS allows write methods from any origin", S.MEDIUM, V.POTENTIAL, snap, cat="web",
                        cwe="CWE-942", desc=f"A CORS rule on '{name}' allows PUT/POST/DELETE from origin '*'.",
                        tech="Rules: " + str(risky),
                        impact="Any website can drive a victim's browser to send write requests (e.g. with presigned URLs) to the bucket.",
                        rem="Restrict AllowedOrigins to your own domains and AllowedMethods to what is needed.",
                        refs=[REF["cors"]], ev={"rules": risky}, repro=[f"aws s3api get-bucket-cors --bucket {name}"]))
        else:
            cov.append(("AWS-S3-022", "pass", ""))

    # ---- Access points ----
    aps = snap.get("access_points")
    if aps is UNKNOWN:
        cov.append(("AWS-S3-023", "error", "access points unreadable"))
    elif aps:
        for ap in aps:
            pub = ap.get("policy_is_public") is True and not (ap.get("bpa") or {}).get("RestrictPublicBuckets")
            internet = ap.get("network_origin") == "Internet"
            if pub or (internet and ap.get("policy")):
                ag = parse_policy(ap.get("policy"), acct) if ap.get("policy") else []
                ext = sorted({a for g in ag for a in g.external_accounts})
                F.append(_f("AWS-S3-023", f"S3 access point '{ap['name']}' is " + ("public" if pub else "internet-reachable with a resource policy"),
                            S.HIGH if pub else S.LOW, V.CONFIRMED if pub else V.INFORMATIONAL, snap, cat="access-control",
                            cwe="CWE-732", extra=ap["name"], rid=ap.get("arn") or snap["arn"], rtype="AWS::S3::AccessPoint",
                            desc=f"Access point '{ap['name']}' on bucket '{name}' provides an additional access path.",
                            tech=f"NetworkOrigin={ap.get('network_origin')}, PolicyStatus.IsPublic={ap.get('policy_is_public')}, external accounts in policy: {ext or 'none'}.",
                            impact="Access points have their own policies; reviewing only the bucket policy misses this path.",
                            rem="Restrict the access point to a VPC (NetworkOrigin=VPC), enable its Block Public Access, and scope its policy.",
                            refs=[REF["ap"]], ev=ap, repro=[f"aws s3control get-access-point-policy-status --account-id {acct} --name {ap['name']}"]))
    # ---- Opt-in: anonymous verification ----
    confirmed_public = False
    if anon:
        lst, head, gacl = anon.get("list") or {}, anon.get("head_object") or {}, anon.get("get_acl") or {}
        common = dict(cat="public-exposure", cwe="CWE-284", refs=[REF["policy_status"]])
        if lst.get("allowed"):
            confirmed_public = True
            F.append(_f("AWS-S3-030", "Anonymous users can list objects in S3 bucket (verified)", S.HIGH, V.CONFIRMED, snap,
                        desc=f"An unsigned ListObjectsV2 request to '{name}' succeeded.",
                        tech=f"Unsigned request returned HTTP 200 with KeyCount={lst.get('key_count')}. Key names were not stored.",
                        impact="Anyone on the internet can enumerate the bucket's contents.",
                        rem="Remove public list permissions (s3:ListBucket for '*' / AllUsers READ) and enable Block Public Access.",
                        ev={"probe": "ListObjectsV2 MaxKeys=1, unsigned", "result": lst, "probed_at": _now()},
                        repro=[f"aws s3api list-objects-v2 --bucket {name} --max-keys 1 --no-sign-request"],
                        cvss=CVSS_PUBLIC_LIST, **common))
        if head.get("allowed"):
            confirmed_public = True
            F.append(_f("AWS-S3-031", "Anonymous users can read objects in S3 bucket (verified)", S.HIGH, V.CONFIRMED, snap,
                        desc=f"An unsigned HeadObject request for an object in '{name}' succeeded.",
                        tech="HTTP 200 on an unsigned HEAD for a sample key (key name stored only as a hash: "
                             f"{anon.get('sample_key_hash')}). The object body was not downloaded.",
                        impact="Objects in the bucket can be downloaded by anyone who knows or can list their keys.",
                        rem="Remove public read (s3:GetObject for '*', AllUsers READ ACLs) and enable Block Public Access.",
                        ev={"probe": "HeadObject, unsigned", "result": head, "probed_at": _now()},
                        repro=[f"aws s3api head-object --bucket {name} --key <KEY> --no-sign-request"], cvss=CVSS_PUBLIC_READ, **common))
        if gacl.get("allowed"):
            F.append(_f("AWS-S3-032", "Anonymous users can read the S3 bucket ACL (verified)", S.MEDIUM, V.CONFIRMED, snap,
                        desc=f"An unsigned GetBucketAcl request to '{name}' succeeded.",
                        tech="HTTP 200 for unsigned GetBucketAcl.", impact="Discloses owner canonical ID and grant structure to anyone.",
                        rem="Remove READ_ACP from AllUsers/AuthenticatedUsers.",
                        ev={"probe": "GetBucketAcl, unsigned", "result": gacl, "probed_at": _now()},
                        repro=[f"aws s3api get-bucket-acl --bucket {name} --no-sign-request"], **common))
        if not (lst.get("allowed") or head.get("allowed") or gacl.get("allowed")):
            cov.append(("AWS-S3-030", "pass", "anonymous list/read/acl all denied"))

    # ---- Opt-in: sensitive key names ----
    if inspection is UNKNOWN:
        cov.append(("AWS-S3-040", "error", "object listing denied"))
    elif isinstance(inspection, list):
        hits = classify_keys(inspection)
        public_read = confirmed_public or (bool(public_classes & {"read", "all"}) and eff.get("RestrictPublicBuckets") is not True)
        for cat, items in hits.items():
            sev = (S.CRITICAL if cat in ("credentials", "private-keys", "infrastructure-state") else S.HIGH) if public_read else \
                  (S.MEDIUM if cat in ("credentials", "private-keys", "infrastructure-state") else S.LOW)
            F.append(_f("AWS-S3-040", f"Sensitive-looking {cat.replace('-', ' ')} files found in S3 bucket" + (" that is publicly readable" if public_read else ""),
                        sev, V.CONFIRMED if (public_read and confirmed_public) else V.POTENTIAL, snap, cat="sensitive-data",
                        cwe="CWE-538", extra=cat,
                        desc=f"Object key names in '{name}' match patterns for {cat.replace('-', ' ')}. Object contents were not read.",
                        tech=f"{len(items)} matching key(s) among {len(inspection)} listed. Examples: " + ", ".join(i["key"] for i in items[:5]),
                        impact=("Files that commonly contain secrets or full data copies are exposed to the internet." if public_read else
                                "Sensitive files are stored here; anyone with read access to the bucket can retrieve them."),
                        rem="Review the listed objects, delete or move secrets to Secrets Manager, rotate any credentials they contained, and restrict bucket access.",
                        refs=[REF["policy_status"]], ev={"matches": items[:50], "total_matches": len(items), "keys_listed": len(inspection),
                                                         "method": "ListObjectsV2 key names only; no GetObject"},
                        repro=[f"aws s3api list-objects-v2 --bucket {name} --prefix <PREFIX>"]))
        if not hits:
            cov.append(("AWS-S3-040", "pass", f"{len(inspection)} keys listed, none matched"))

    # exposure
    if confirmed_public or (pstatus is True and eff.get("RestrictPublicBuckets") is not True) or \
       (acl_public and not acls_disabled and eff.get("IgnorePublicAcls") is not True):
        exposure = "public"
    elif unknown(pol, acl, bpa):
        exposure = "unknown"
    elif any(g.external_accounts for g in grants) or acl_external or (aps not in (None, UNKNOWN) and aps):
        exposure = "restricted"
    else:
        exposure = "private"
    return F, cov, exposure


def data_events_cover(trails: list[dict], bucket: str) -> bool | None:
    any_unknown = False
    for t in trails:
        if t.get("is_logging") is False:
            continue
        sel = t.get("selectors")
        if sel is None:
            any_unknown = True
            continue
        for es in sel.get("EventSelectors") or []:
            for dr in es.get("DataResources") or []:
                if dr.get("Type") == "AWS::S3::Object":
                    for v in dr.get("Values") or []:
                        if v in ("arn:aws:s3", "arn:aws:s3:::") or v.startswith(f"arn:aws:s3:::{bucket}/"):
                            return True
        for aes in sel.get("AdvancedEventSelectors") or []:
            fs = aes.get("FieldSelectors") or []
            cat = {f["Field"]: f for f in fs}
            if (cat.get("eventCategory", {}).get("Equals") or [None])[0] != "Data":
                continue
            if "AWS::S3::Object" not in (cat.get("resources.type", {}).get("Equals") or []):
                continue
            arnf = cat.get("resources.ARN")
            if not arnf:
                return True
            starts = arnf.get("StartsWith") or []
            eq = arnf.get("Equals") or []
            if any(f"arn:aws:s3:::{bucket}/".startswith(s) or s.startswith(f"arn:aws:s3:::{bucket}/") for s in starts) or \
               any(e.startswith(f"arn:aws:s3:::{bucket}/") for e in eq):
                return True
    return None if any_unknown else False


def evaluate_account(account: dict) -> tuple[list[FindingDraft], list[tuple]]:
    F: list[FindingDraft] = []
    cov: list[tuple] = []
    acct = account.get("account_id", "")
    snap = {"arn": f"aws:account:{acct}", "region": "global", "name": acct}
    common = dict(rtype="AWS::Account")
    abpa = account.get("account_bpa")
    if abpa is UNKNOWN:
        cov.append(("AWS-S3-001", "error", "account BPA unreadable"))
    else:
        missing = [k for k in ("BlockPublicAcls", "IgnorePublicAcls", "BlockPublicPolicy", "RestrictPublicBuckets")
                   if not (abpa or {}).get(k)]
        if missing:
            F.append(_f("AWS-S3-001", "S3 account-level Block Public Access is not fully enabled", S.MEDIUM, V.POTENTIAL, snap,
                        cat="access-control", cwe="CWE-732",
                        desc=f"Account {acct} does not enforce all Block Public Access settings for S3.",
                        tech="Missing at account level: " + ", ".join(missing) + ". Every bucket must then be protected individually.",
                        impact="New or existing buckets can be made public by a single policy or ACL change.",
                        rem="Enable all four settings with aws s3control put-public-access-block for the account; grant reviewed exceptions per access point if needed.",
                        refs=[REF["bpa"]], ev={"account_bpa": abpa},
                        repro=[f"aws s3control get-public-access-block --account-id {acct}"], **common))
        else:
            cov.append(("AWS-S3-001", "pass", ""))
    gd = account.get("guardduty")
    if gd is UNKNOWN:
        cov.append(("AWS-S3-026", "error", "GuardDuty unreadable"))
    elif not any(d.get("status") == "ENABLED" and d.get("s3_protection") for d in gd or []):
        F.append(_f("AWS-S3-026", "GuardDuty S3 Protection is not enabled", S.MEDIUM, V.POTENTIAL, snap, cat="monitoring",
                    cwe="CWE-778", desc="No enabled GuardDuty detector with S3 Protection was found in the assessed region.",
                    tech=f"Detectors: {gd or 'none'}.",
                    impact="Anomalous S3 data access (exfiltration, access from Tor/malicious IPs) is not detected.",
                    rem="Enable GuardDuty with S3 Protection in every region (ideally organisation-wide via a delegated administrator).",
                    refs=[REF["guardduty"]], ev={"detectors": gd}, repro=["aws guardduty list-detectors"], **common))
    else:
        cov.append(("AWS-S3-026", "pass", ""))
    sh = account.get("securityhub")
    if sh is UNKNOWN:
        cov.append(("AWS-S3-027", "error", "Security Hub unreadable"))
    elif not sh:
        F.append(_f("AWS-S3-027", "AWS Security Hub is not enabled", S.INFO, V.INFORMATIONAL, snap, cat="monitoring",
                    desc="Security Hub is not enabled in the assessed region.",
                    tech="DescribeHub returned InvalidAccessException / not subscribed.",
                    impact="No continuous evaluation of S3 controls (S3.1–S3.x) or central findings aggregation.",
                    rem="Enable Security Hub with the AWS Foundational Security Best Practices standard.",
                    refs=[REF["securityhub"]], **common))
    else:
        cov.append(("AWS-S3-027", "pass", ""))
    cr = account.get("config_recording")
    if cr is UNKNOWN:
        cov.append(("AWS-S3-028", "error", "AWS Config unreadable"))
    elif not cr:
        F.append(_f("AWS-S3-028", "AWS Config is not recording", S.LOW, V.POTENTIAL, snap, cat="monitoring", cwe="CWE-778",
                    desc="No AWS Config recorder is recording in the assessed region.",
                    tech="DescribeConfigurationRecorderStatus reported no recorder with recording=true.",
                    impact="Configuration history of buckets (policy/ACL changes) is unavailable for investigation and drift detection.",
                    rem="Enable an AWS Config recorder for all resource types, delivering to a protected bucket.",
                    refs=[REF["config"]], repro=["aws configservice describe-configuration-recorder-status"], **common))
    else:
        cov.append(("AWS-S3-028", "pass", ""))
    al = account.get("policy_change_alarm")
    if al is UNKNOWN:
        cov.append(("AWS-S3-029", "error", "metric filters/alarms unreadable"))
    elif al is False:
        F.append(_f("AWS-S3-029", "No CloudWatch alarm for S3 bucket policy changes", S.LOW, V.POTENTIAL, snap, cat="monitoring",
                    cwe="CWE-778", desc="No CloudTrail log-group metric filter with an alarm for S3 bucket policy/ACL changes was found.",
                    tech="Looked for a metric filter containing 'PutBucketPolicy' on a trail log group, with a CloudWatch alarm on its metric (CIS AWS 4.8).",
                    impact="A bucket being made public would not raise an alert.",
                    rem="Create the CIS 4.8 metric filter and alarm (PutBucketAcl, PutBucketPolicy, PutBucketCors, PutBucketLifecycle, PutBucketReplication, DeleteBucketPolicy, DeleteBucketCors, DeleteBucketLifecycle, DeleteBucketReplication).",
                    refs=[REF["cis_alarm"]], **common))
    else:
        cov.append(("AWS-S3-029", "pass", ""))
    return F, cov


# ======================================================================
#                              MODULE DRIVERS
# ======================================================================

def unsigned_client_factory(sess: AwsSession) -> Callable[[str], Any]:
    import boto3
    from botocore import UNSIGNED

    def make(region: str):
        kw = {"region_name": region, "config": Config(signature_version=UNSIGNED, retries={"max_attempts": 2})}
        if sess.endpoint_url:
            kw["endpoint_url"] = sess.endpoint_url
        return boto3.session.Session().client("s3", **kw)
    return make


def run_s3(sess: AwsSession, ctx: ScanContext, anon_factory: Callable[[str], Any] | None = None) -> None:
    acct = sess.account_id
    col = Collector(sess, ctx, acct)
    ctx.event("info", "Collecting account-level S3 controls (Block Public Access, CloudTrail, GuardDuty, Config, Security Hub)")
    account = col.account_snapshot()
    af, acov = evaluate_account(account)
    for f in af:
        f.region = sess.default_region
        ctx.add_finding(f)
    for c in acov:
        ctx.record(c[0], f"aws:account:{acct}", c[1], c[2])

    s3 = sess.client("s3")
    lb = col.call("collect.list_buckets", f"aws:account:{acct}", s3.list_buckets)
    if lb in (None, UNKNOWN):
        ctx.event("error", "Cannot list buckets (s3:ListAllMyBuckets denied); bucket checks skipped")
        return
    buckets = [b for b in lb.get("Buckets", []) if ctx.in_scope("AWS::S3::Bucket", b["Name"])]
    skipped = len(lb.get("Buckets", [])) - len(buckets)
    ctx.event("info", f"Enumerated {len(lb.get('Buckets', []))} bucket(s); {len(buckets)} in scope"
              + (f", {skipped} excluded by scope" if skipped else ""))
    do_anon = ctx.options.get("anonymous_verification") and ctx.scope_flags.get("allow_anonymous_verification")
    do_inspect = ctx.options.get("data_inspection") and ctx.scope_flags.get("allow_data_inspection")
    limit = int(ctx.options.get("inspection_key_limit", 5000))
    anon_factory = anon_factory or unsigned_client_factory(sess)

    def one(b: dict) -> None:
        ctx.check_cancel()
        name = b["Name"]
        ctx.set_current(f"s3://{name}")
        snap = col.bucket_snapshot(name, b.get("CreationDate"))
        anon = col.anonymous_probe(name, snap["region"], anon_factory) if do_anon else None
        insp = col.list_key_names(name, snap["region"], limit) if do_inspect else None
        findings, cov, exposure = evaluate_bucket(snap, account, anon, insp)
        tags = snap.get("tags")
        ctx.add_asset(AssetRecord("AWS::S3::Bucket", snap["arn"], name, snap["region"], exposure, {
            "created": snap.get("created"), "versioning": (snap.get("versioning") or {}).get("Status") if isinstance(snap.get("versioning"), dict) else None,
            "encryption": [r.get("ApplyServerSideEncryptionByDefault", {}).get("SSEAlgorithm") for r in snap["encryption"]] if isinstance(snap.get("encryption"), list) else None,
            "object_ownership": snap.get("ownership") if snap.get("ownership") is not UNKNOWN else None,
            "website": isinstance(snap.get("website"), dict),
            "access_points": len(snap["access_points"]) if isinstance(snap.get("access_points"), list) else None,
            "tags": {t["Key"]: t["Value"] for t in tags.get("TagSet", [])} if isinstance(tags, dict) else {},
        }))
        for f in findings:
            ctx.add_finding(f)
        for c in cov:
            ctx.record(c[0], snap["arn"], c[1], c[2])
        ctx.event("info", f"Assessed s3://{name} ({snap['region']}): {len(findings)} finding(s), exposure={exposure}")

    run_parallel(ctx, buckets, one)
