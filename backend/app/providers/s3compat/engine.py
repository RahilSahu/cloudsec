"""Assessment engine for S3-compatible object storage (Spaces, Wasabi, B2, R2,
Linode, Vultr, MinIO and others).

These services implement *parts* of the S3 API and differ in semantics, so
every provider declares a capability profile. A check whose API the provider
does not implement is recorded as ``skipped`` (never as a pass), and checks
for controls that the platform enforces unconditionally (e.g. R2 always
encrypts at rest) are recorded as pass with that reason.
"""
from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Callable

from botocore.config import Config
from botocore.exceptions import BotoCoreError, ClientError

from ...core.plugin import (AssetRecord, AuthError, FindingDraft, ProviderSession, ScanContext, Severity as S,
                            Validation as V, run_parallel)
from ...core.sensitive import HIGH_RISK, classify_keys
from ..aws.policy import parse_policy

UNKNOWN = object()
ALL_USERS = "http://acs.amazonaws.com/groups/global/AllUsers"
AUTH_USERS = "http://acs.amazonaws.com/groups/global/AuthenticatedUsers"
REGION_RE = re.compile(r"^[a-z0-9-]{2,32}$")
ACCOUNT_RE = re.compile(r"^[a-f0-9]{32}$")


@dataclass
class Profile:
    id: str
    name: str
    endpoint: str                    # template; {region} / {account_id}
    regions: list[str]
    caps: set[str]                   # acl, policy, cors, versioning, encryption, lifecycle, logging, object_lock
    always_encrypted: bool = False
    notes: str = ""
    docs: dict = field(default_factory=dict)
    path_style: bool = False


PROFILES = {
    "do_spaces": Profile("do_spaces", "DigitalOcean Spaces", "https://{region}.digitaloceanspaces.com",
                         ["nyc3", "sfo2", "sfo3", "ams3", "sgp1", "fra1", "syd1", "blr1", "tor1", "lon1", "atl1"],
                         {"acl", "policy", "cors", "versioning", "lifecycle"}, always_encrypted=True,
                         notes="Spaces encrypts data at rest by default; bucket policies are partially supported.",
                         docs={"acl": "https://docs.digitalocean.com/products/spaces/how-to/manage-access/",
                               "cors": "https://docs.digitalocean.com/products/spaces/how-to/configure-cors/",
                               "versioning": "https://docs.digitalocean.com/products/spaces/reference/s3-compatibility/"}),
    "wasabi": Profile("wasabi", "Wasabi", "https://s3.{region}.wasabisys.com",
                      ["us-east-1", "us-east-2", "us-central-1", "us-west-1", "eu-central-1", "eu-central-2", "eu-west-1",
                       "eu-west-2", "ap-northeast-1", "ap-northeast-2", "ap-southeast-1", "ap-southeast-2", "ca-central-1"],
                      {"acl", "policy", "cors", "versioning", "lifecycle", "logging", "object_lock"}, always_encrypted=True,
                      notes="Wasabi encrypts all data at rest.",
                      docs={"acl": "https://docs.wasabi.com/docs/how-do-i-make-a-bucket-public",
                            "versioning": "https://docs.wasabi.com/docs/versioning"}),
    "backblaze_b2": Profile("backblaze_b2", "Backblaze B2", "https://s3.{region}.backblazeb2.com",
                            ["us-west-000", "us-west-001", "us-west-002", "us-west-004", "us-east-005", "eu-central-003"],
                            {"acl", "cors", "encryption", "object_lock", "lifecycle"},
                            notes="B2 maps bucket type allPublic to a public-read ACL; bucket policies are not supported.",
                            docs={"acl": "https://www.backblaze.com/docs/cloud-storage-s3-compatible-api",
                                  "encryption": "https://www.backblaze.com/docs/cloud-storage-server-side-encryption"}),
    "cloudflare_r2": Profile("cloudflare_r2", "Cloudflare R2", "https://{account_id}.r2.cloudflarestorage.com", ["auto"],
                             {"cors", "lifecycle"}, always_encrypted=True, path_style=True,
                             notes="R2 has no ACLs or bucket policies; public access is via r2.dev or custom domains, "
                                   "which the S3 API does not expose (checked only through anonymous verification).",
                             docs={"public": "https://developers.cloudflare.com/r2/buckets/public-buckets/"}),
    "linode": Profile("linode", "Linode / Akamai Object Storage", "https://{region}.linodeobjects.com",
                      ["us-east-1", "us-southeast-1", "eu-central-1", "ap-south-1", "us-iad-1", "fr-par-1", "se-sto-1",
                       "in-maa-1", "jp-osa-1", "it-mil-1", "us-mia-1", "id-cgk-1", "us-lax-1", "es-mad-1", "nl-ams-1", "us-sea-1", "br-gru-1"],
                      {"acl", "policy", "cors", "versioning", "lifecycle"},
                      docs={"acl": "https://techdocs.akamai.com/cloud-computing/docs/define-access-and-permissions-using-acls-access-control-lists"}),
    "vultr": Profile("vultr", "Vultr Object Storage", "https://{region}.vultrobjects.com",
                     ["ewr1", "sjc1", "ams1", "blr1", "del1", "sgp1"], {"acl", "policy", "cors", "versioning", "lifecycle"}),
    "s3_custom": Profile("s3_custom", "Other S3-compatible (custom endpoint, e.g. MinIO)", "", [],
                         {"acl", "policy", "cors", "versioning", "encryption", "lifecycle"},
                         notes="Capabilities are probed; unsupported APIs are recorded as skipped."),
}


@dataclass
class S3CompatSession(ProviderSession):
    profile: Profile
    endpoint: str
    region: str
    client: Any
    anon_client: Any
    key_hash: str
    owner_id: str = ""

    def close(self) -> None:
        self.client = None
        self.anon_client = None


def build_session(profile: Profile, v: dict, endpoint_override: str | None = None) -> S3CompatSession:
    import boto3
    from botocore import UNSIGNED
    region = str(v.get("region") or (profile.regions[0] if profile.regions else "us-east-1")).strip()
    if not REGION_RE.match(region):
        raise AuthError("Region is not valid")
    if profile.id == "s3_custom":
        from ...config import get_settings
        from ...security.netguard import BlockedDestination, resolve_and_check, validate_url
        ep = str(endpoint_override or v.get("endpoint_url") or "").strip().rstrip("/")
        try:
            scheme, host, port = validate_url(ep)
            if scheme != "https" and get_settings().is_production:
                raise AuthError("Custom endpoints must use HTTPS")
            if not get_settings().allow_private_targets:
                resolve_and_check(host)
        except BlockedDestination as exc:
            raise AuthError(f"Endpoint not allowed: {exc}") from None
        except ValueError as exc:
            raise AuthError(f"Endpoint URL invalid: {exc}") from None
        endpoint = ep
    elif profile.id == "cloudflare_r2":
        acct = str(v.get("account_id") or "").strip().lower()
        if not ACCOUNT_RE.match(acct):
            raise AuthError("Cloudflare account ID must be 32 hex characters")
        endpoint = profile.endpoint.format(account_id=acct)
    else:
        if region not in profile.regions:
            raise AuthError(f"Unknown {profile.name} region '{region}'")
        endpoint = profile.endpoint.format(region=region)
    akid, secret = str(v.get("access_key_id") or "").strip(), str(v.get("secret_access_key") or "")
    if not akid or not secret:
        raise AuthError("Access key and secret are required")
    cfg = Config(retries={"max_attempts": 4, "mode": "standard"}, connect_timeout=10, read_timeout=30,
                 user_agent_extra="CloudSec/1.0 read-only-assessment",
                 s3={"addressing_style": "path" if profile.path_style else "auto"})
    sess = boto3.session.Session(aws_access_key_id=akid, aws_secret_access_key=secret, region_name=region)
    client = sess.client("s3", endpoint_url=endpoint, config=cfg)
    anon = boto3.session.Session().client("s3", endpoint_url=endpoint, region_name=region,
                                          config=Config(signature_version=UNSIGNED, retries={"max_attempts": 2},
                                                        s3={"addressing_style": "path" if profile.path_style else "auto"}))
    return S3CompatSession(profile=profile, endpoint=endpoint, region=region, client=client, anon_client=anon,
                           key_hash=hashlib.sha256(akid.encode()).hexdigest()[:16])


def verify_session(sess: S3CompatSession, account_hint: str = "") -> tuple[str, str]:
    """ListBuckets is the only identity-ish call these services share."""
    try:
        r = sess.client.list_buckets()
    except ClientError as exc:
        code = exc.response.get("Error", {}).get("Code", "")
        raise AuthError(f"{sess.profile.name} rejected the keys ({code})") from None
    except BotoCoreError as exc:
        raise AuthError(f"Could not reach {sess.profile.name} ({type(exc).__name__})") from None
    owner = (r.get("Owner") or {}).get("ID") or ""
    sess.owner_id = owner
    ref = account_hint or owner or f"key:{sess.key_hash}"
    return ref, owner


def _code(exc: Exception) -> str:
    return getattr(exc, "response", {}).get("Error", {}).get("Code", "") if isinstance(exc, ClientError) else type(exc).__name__


NOT_IMPL = {"NotImplemented", "MethodNotAllowed", "UnsupportedOperation", "XNotImplemented"}
MISSING = {"NoSuchBucketPolicy", "NoSuchCORSConfiguration", "NoSuchLifecycleConfiguration",
           "ServerSideEncryptionConfigurationNotFoundError", "ObjectLockConfigurationNotFoundError", "NoSuchTagSet"}


class Collector:
    def __init__(self, sess: S3CompatSession, ctx: ScanContext):
        self.sess, self.ctx = sess, ctx

    def call(self, check, rid, cap, fn, **kw):
        if cap and cap not in self.sess.profile.caps:
            self.ctx.record(check, rid, "skipped", f"{self.sess.profile.name} does not implement this API")
            return "UNSUPPORTED"
        self.ctx.check_cancel()
        self.ctx.throttle()
        try:
            r = fn(**kw)
            r.pop("ResponseMetadata", None)
            return r
        except ClientError as exc:
            code = _code(exc)
            if code in MISSING:
                return None
            if code in NOT_IMPL:
                self.ctx.record(check, rid, "skipped", f"not implemented by provider ({code})")
                return "UNSUPPORTED"
            self.ctx.record(check, rid, "error", "permission denied" if code in ("AccessDenied", "Forbidden") else f"API error ({code})")
            return UNKNOWN
        except BotoCoreError as exc:
            self.ctx.record(check, rid, "error", f"client error ({type(exc).__name__})")
            return UNKNOWN

    def bucket(self, name: str) -> dict:
        c = self.sess.client
        rid = f"{self.sess.profile.id}:{self.sess.endpoint.split('//', 1)[-1]}:{name}"
        return {"id": rid, "name": name, "region": self.sess.region,
                "acl": self.call("S3C-001", rid, "acl", c.get_bucket_acl, Bucket=name),
                "policy": self.call("S3C-002", rid, "policy", c.get_bucket_policy, Bucket=name),
                "cors": self.call("S3C-003", rid, "cors", c.get_bucket_cors, Bucket=name),
                "versioning": self.call("S3C-004", rid, "versioning", c.get_bucket_versioning, Bucket=name),
                "encryption": (None if self.sess.profile.always_encrypted else
                               self.call("S3C-005", rid, "encryption", c.get_bucket_encryption, Bucket=name)),
                "lifecycle": self.call("S3C-006", rid, "lifecycle", c.get_bucket_lifecycle_configuration, Bucket=name)}

    def anonymous_probe(self, snap: dict) -> dict:
        self.ctx.check_cancel()
        self.ctx.throttle()
        try:
            r = self.sess.anon_client.list_objects_v2(Bucket=snap["name"], MaxKeys=1)
            res = {"list": {"allowed": True, "detail": "HTTP 200", "key_count": r.get("KeyCount")}}
        except (ClientError, BotoCoreError) as exc:
            res = {"list": {"allowed": False, "detail": _code(exc)}}
        self.ctx.record("anon.verify", snap["id"], "pass", "anonymous probe completed")
        return res

    def list_names(self, snap: dict, limit: int):
        names, token = [], None
        while len(names) < limit:
            kw = {"Bucket": snap["name"], "MaxKeys": min(1000, limit - len(names))}
            if token:
                kw["ContinuationToken"] = token
            r = self.call("S3C-011", snap["id"], None, self.sess.client.list_objects_v2, **kw)
            if r in (None, UNKNOWN, "UNSUPPORTED"):
                return UNKNOWN if r is UNKNOWN else names
            names += [{"key": o["Key"], "size": o.get("Size"), "last_modified": o.get("LastModified")}
                      for o in r.get("Contents", [])]
            if not r.get("IsTruncated"):
                break
            token = r.get("NextContinuationToken")
        return names


def _f(check, title, sev, val, snap, prof: Profile, *, cat, desc, tech, impact, rem, refs=None, cwe="", ev=None,
       cvss="", extra="") -> FindingDraft:
    return FindingDraft(check_id=check, title=title, severity=sev, validation=val, resource_id=snap["id"],
                        resource_type=f"{prof.id}:bucket", region=snap["region"], category=cat, description=desc,
                        technical_details=tech, impact=impact, remediation=rem, references=refs or [], cwe=cwe,
                        evidence=ev or {}, cvss_vector=cvss, dedup_extra=extra)


def evaluate_bucket(snap: dict, prof: Profile, anon: dict | None = None, inspection: Any = None
                    ) -> tuple[list[FindingDraft], list[tuple], str]:
    F, cov = [], []
    name = snap["name"]
    public = set()
    acl = snap.get("acl")
    if isinstance(acl, dict):
        grants = [(g.get("Grantee", {}).get("URI"), g.get("Permission")) for g in acl.get("Grants", [])]
        pub = [(u, p) for u, p in grants if u in (ALL_USERS, AUTH_USERS)]
        perms = {p for _, p in pub}
        if pub:
            write = bool(perms & {"WRITE", "FULL_CONTROL", "WRITE_ACP"})
            public |= {"read", "list"} if perms & {"READ", "FULL_CONTROL"} else set()
            public |= {"write"} if write else set()
            F.append(_f("S3C-001", f"{prof.name} bucket ACL grants public {'write' if write else 'read/list'} access",
                        S.CRITICAL if write else S.HIGH, V.POTENTIAL, snap, prof, cat="public-exposure", cwe="CWE-284",
                        cvss="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:H/A:H" if write else "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
                        desc=f"Bucket '{name}' grants {sorted(perms)} to everyone through its ACL.",
                        tech=f"Public grants: {pub}. {prof.notes}", impact="Data can be read (or written) without authentication.",
                        rem="Set the bucket ACL to private and share via pre-signed URLs or a CDN with access control.",
                        refs=[prof.docs.get("acl", "")] if prof.docs.get("acl") else [], ev={"public_grants": pub}))
        else:
            cov.append(("S3C-001", "pass", ""))
    pol = snap.get("policy")
    if isinstance(pol, dict) and pol.get("Policy"):
        import json
        try:
            doc = json.loads(pol["Policy"])
            pg = [g for g in parse_policy(doc, "") if g.effect == "Allow" and g.public and not g.restricting_keys]
        except Exception:  # noqa: BLE001
            pg, doc = [], None
            cov.append(("S3C-002", "error", "policy could not be parsed"))
        cls = {c for g in pg for c in g.classes}
        if pg:
            public |= cls
            write = bool(cls & {"write", "delete", "permissions", "all"})
            F.append(_f("S3C-002", f"{prof.name} bucket policy allows anonymous {'write' if write else 'read'} access",
                        S.CRITICAL if write else S.HIGH, V.POTENTIAL, snap, prof, cat="public-exposure", cwe="CWE-284",
                        desc=f"Bucket policy on '{name}' allows Principal '*' without restricting conditions.",
                        tech=f"Action classes granted: {sorted(cls)}; statements: {[g.sid or '(no sid)' for g in pg]}",
                        impact="Anyone can access the bucket as the policy allows.", rem="Remove the public statement or add restricting conditions.",
                        ev={"statements": [g.raw for g in pg][:10]}))
        elif doc is not None:
            cov.append(("S3C-002", "pass", ""))
    elif pol is None:
        cov.append(("S3C-002", "pass", "no bucket policy"))
    cors = snap.get("cors")
    if isinstance(cors, dict):
        risky = [r for r in cors.get("CORSRules", []) if "*" in r.get("AllowedOrigins", [])
                 and set(m.upper() for m in r.get("AllowedMethods", [])) & {"PUT", "POST", "DELETE"}]
        if risky:
            F.append(_f("S3C-003", "Bucket CORS allows any origin to send write requests", S.MEDIUM, V.POTENTIAL, snap, prof,
                        cat="web", cwe="CWE-942", desc=f"CORS on '{name}' allows '*' with write methods.", tech=f"{risky}",
                        impact="Any site can script writes via browsers holding pre-signed URLs.", rem="Restrict origins and methods.",
                        refs=[prof.docs.get("cors", "")] if prof.docs.get("cors") else [], ev={"rules": risky}))
        else:
            cov.append(("S3C-003", "pass", ""))
    elif cors is None:
        cov.append(("S3C-003", "pass", "no CORS configuration"))
    ver = snap.get("versioning")
    if isinstance(ver, dict) or ver is None:
        if (ver or {}).get("Status") != "Enabled":
            F.append(_f("S3C-004", "Bucket versioning is not enabled", S.LOW, V.POTENTIAL, snap, prof, cat="resilience",
                        desc=f"'{name}' does not keep previous object versions.", tech=f"Status={(ver or {}).get('Status')}",
                        impact="Overwrites and deletions cannot be undone.", rem="Enable versioning where the provider supports it.",
                        refs=[prof.docs.get("versioning", "")] if prof.docs.get("versioning") else []))
        else:
            cov.append(("S3C-004", "pass", ""))
    if prof.always_encrypted:
        cov.append(("S3C-005", "pass", f"{prof.name} encrypts all data at rest"))
    else:
        enc = snap.get("encryption")
        if enc is None:
            F.append(_f("S3C-005", "No default server-side encryption configured", S.MEDIUM, V.POTENTIAL, snap, prof,
                        cat="encryption-at-rest", cwe="CWE-311", desc=f"'{name}' has no default encryption.",
                        tech="GetBucketEncryption returned no configuration.", impact="Objects may be stored unencrypted at rest.",
                        rem="Enable default server-side encryption.", refs=[prof.docs.get("encryption", "")] if prof.docs.get("encryption") else []))
        elif isinstance(enc, dict):
            cov.append(("S3C-005", "pass", ""))
    lc = snap.get("lifecycle")
    if lc is None:
        F.append(_f("S3C-006", "No lifecycle rules on bucket", S.INFO, V.INFORMATIONAL, snap, prof, cat="governance",
                    desc=f"'{name}' has no lifecycle rules.", tech="Old versions and incomplete uploads are never expired.",
                    impact="Stale data accumulates.", rem="Add lifecycle rules appropriate to the data."))
    elif isinstance(lc, dict):
        cov.append(("S3C-006", "pass", ""))
    confirmed = False
    if anon:
        if (anon.get("list") or {}).get("allowed"):
            confirmed = True
            F.append(_f("S3C-010", "Anonymous users can list objects in bucket (verified)", S.HIGH, V.CONFIRMED, snap, prof,
                        cat="public-exposure", cwe="CWE-284", cvss="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
                        desc=f"An unsigned ListObjectsV2 request to '{name}' on {prof.name} succeeded.",
                        tech=f"{anon['list']}", impact="Anyone can enumerate the bucket.", rem="Make the bucket private.",
                        refs=[prof.docs.get("public", prof.docs.get("acl", ""))] if prof.docs else [],
                        ev={"probe": "ListObjectsV2 MaxKeys=1, unsigned", "result": anon["list"],
                            "probed_at": datetime.now(timezone.utc).isoformat()}))
        else:
            cov.append(("S3C-010", "pass", "anonymous list denied"))
    if isinstance(inspection, list):
        pubr = confirmed or bool(public & {"read", "list", "all"})
        hits = classify_keys(inspection)
        for cat, items in hits.items():
            hr = cat in HIGH_RISK
            F.append(_f("S3C-011", f"Sensitive-looking {cat.replace('-', ' ')} files in bucket" + (" that is public" if pubr else ""),
                        (S.CRITICAL if hr else S.HIGH) if pubr else (S.MEDIUM if hr else S.LOW),
                        V.CONFIRMED if confirmed else V.POTENTIAL, snap, prof, cat="sensitive-data", cwe="CWE-538", extra=cat,
                        desc=f"Object names in '{name}' match {cat.replace('-', ' ')} patterns. Contents were not read.",
                        tech=f"{len(items)} match(es). Examples: " + ", ".join(i['key'] for i in items[:5]),
                        impact="Files that commonly hold secrets or data copies are stored here.",
                        rem="Review and remove; rotate any exposed credentials.", ev={"matches": items[:50]}))
        if not hits:
            cov.append(("S3C-011", "pass", f"{len(inspection)} names listed, none matched"))
    exposure = "public" if confirmed or public else ("unknown" if acl is UNKNOWN else "private")
    return F, cov, exposure


def run_storage(sess: S3CompatSession, ctx: ScanContext) -> None:
    col = Collector(sess, ctx)
    prof = sess.profile
    try:
        ctx.throttle()
        buckets = [b["Name"] for b in sess.client.list_buckets().get("Buckets", [])]
    except (ClientError, BotoCoreError) as exc:
        ctx.event("error", f"Cannot list buckets on {prof.name} ({_code(exc)}); checks skipped")
        return
    buckets = [b for b in buckets if ctx.in_scope(f"{prof.id}:bucket", b)]
    ctx.event("info", f"Enumerated {len(buckets)} {prof.name} bucket(s) in scope at {sess.endpoint}")
    do_anon = ctx.options.get("anonymous_verification") and ctx.scope_flags.get("allow_anonymous_verification")
    do_insp = ctx.options.get("data_inspection") and ctx.scope_flags.get("allow_data_inspection")
    limit = int(ctx.options.get("inspection_key_limit", 5000))

    def one(name: str) -> None:
        ctx.check_cancel()
        snap = col.bucket(name)
        anon = col.anonymous_probe(snap) if do_anon else None
        insp = col.list_names(snap, limit) if do_insp else None
        findings, cov, exposure = evaluate_bucket(snap, prof, anon, insp)
        ctx.add_asset(AssetRecord(f"{prof.id}:bucket", snap["id"], name, sess.region, exposure,
                                  {"endpoint": sess.endpoint, "provider": prof.name}))
        for f in findings:
            ctx.add_finding(f)
        for c in cov:
            ctx.record(c[0], snap["id"], c[1], c[2])
        ctx.event("info", f"Assessed {prof.name} bucket {name}: {len(findings)} finding(s), exposure={exposure}")

    run_parallel(ctx, buckets, one)
