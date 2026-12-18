"""Google Cloud Storage assessment engine.

Collector reads bucket metadata (``projection=full`` so legacy ACLs are
visible), bucket IAM policies (v3), the project's audit-log configuration and
HMAC key metadata. Evaluation is pure. Nothing is written; object bodies are
never downloaded.
"""
from __future__ import annotations

import hashlib
import os
from datetime import datetime, timezone
from typing import Any, Callable

from ...core.plugin import (AssetRecord, FindingDraft, ScanContext, Severity as S, Validation as V,
                            run_parallel)
from ...core.sensitive import HIGH_RISK, classify_keys
from .session import GcpHttpError, GcpSession

# google-cloud-storage >= 3.x starts background bucket GETs to fill an
# observability metadata cache. That is traffic the operator did not ask for
# (it also spends quota on the audited project), so switch it off.
os.environ.setdefault("DISABLE_GCS_PYTHON_CLIENT_OTEL_BUCKET_METADATA", "true")

UNKNOWN = object()
PUBLIC_MEMBERS = {"allUsers", "allAuthenticatedUsers"}
REF = {
    "public": "https://cloud.google.com/storage/docs/public-access-prevention",
    "iam": "https://cloud.google.com/storage/docs/access-control/iam-roles",
    "ubla": "https://cloud.google.com/storage/docs/uniform-bucket-level-access",
    "acl": "https://cloud.google.com/storage/docs/access-control/lists",
    "cmek": "https://cloud.google.com/storage/docs/encryption/customer-managed-keys",
    "versioning": "https://cloud.google.com/storage/docs/object-versioning",
    "softdelete": "https://cloud.google.com/storage/docs/soft-delete",
    "retention": "https://cloud.google.com/storage/docs/bucket-lock",
    "usagelogs": "https://cloud.google.com/storage/docs/access-logs",
    "audit": "https://cloud.google.com/storage/docs/audit-logging",
    "cors": "https://cloud.google.com/storage/docs/cross-origin",
    "website": "https://cloud.google.com/storage/docs/hosting-static-website",
    "hmac": "https://cloud.google.com/storage/docs/authentication/hmackeys",
}
CVSS_PUBLIC_WRITE = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:H/A:H"
CVSS_PUBLIC_READ = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"
CVSS_PUBLIC_LIST = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N"
CVSS_PUBLIC_PERM = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"

# role -> capability classes it grants on the bucket
ROLE_CLASSES = {
    "roles/storage.objectViewer": {"read", "list"},
    "roles/storage.legacyObjectReader": {"read"},
    "roles/storage.legacyBucketReader": {"list"},
    "roles/storage.objectCreator": {"write"},
    "roles/storage.objectUser": {"read", "list", "write", "delete"},
    "roles/storage.objectAdmin": {"read", "list", "write", "delete"},
    "roles/storage.legacyObjectOwner": {"read", "permissions"},
    "roles/storage.legacyBucketWriter": {"list", "write", "delete"},
    "roles/storage.legacyBucketOwner": {"list", "write", "delete", "permissions"},
    "roles/storage.admin": {"read", "list", "write", "delete", "permissions"},
    "roles/storage.insightsCollectorService": {"list"},
    "roles/viewer": {"read", "list"},
    "roles/editor": {"read", "list", "write", "delete"},
    "roles/owner": {"read", "list", "write", "delete", "permissions"},
}
CLASS_RANK = [("permissions", S.CRITICAL, CVSS_PUBLIC_PERM, "change bucket permissions"),
              ("write", S.CRITICAL, CVSS_PUBLIC_WRITE, "upload or overwrite objects"),
              ("delete", S.CRITICAL, CVSS_PUBLIC_WRITE, "delete objects"),
              ("read", S.HIGH, CVSS_PUBLIC_READ, "read objects"),
              ("list", S.HIGH, CVSS_PUBLIC_LIST, "list objects"),
              ("custom", S.HIGH, "", "use a custom role whose permissions were not expanded")]
ACL_ROLE_CLASSES = {"READER": {"read", "list"}, "WRITER": {"write", "delete", "list"}, "OWNER": {"read", "list", "write", "delete", "permissions"}}


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _days(ts: str | None) -> int | None:
    if not ts:
        return None
    try:
        t = datetime.fromisoformat(str(ts).replace("Z", "+00:00"))
        return (datetime.now(timezone.utc) - (t if t.tzinfo else t.replace(tzinfo=timezone.utc))).days
    except ValueError:
        return None


class Collector:
    def __init__(self, sess: GcpSession, ctx: ScanContext):
        self.sess, self.ctx = sess, ctx

    def call(self, check: str, resource: str, fn: Callable, *a, missing_ok: bool = False, **kw) -> Any:
        from google.api_core import exceptions as gexc
        self.ctx.check_cancel()
        self.ctx.throttle()
        try:
            return fn(*a, **kw)
        except gexc.NotFound:
            if missing_ok:
                return None
            self.ctx.record(check, resource, "error", "not found")
            return UNKNOWN
        except (gexc.Forbidden, gexc.Unauthorized) as exc:
            self.ctx.record(check, resource, "error", f"permission denied ({type(exc).__name__})")
            return UNKNOWN
        except GcpHttpError as exc:
            self.ctx.record(check, resource, "error", "permission denied" if exc.status in (401, 403) else f"HTTP {exc.status}")
            return UNKNOWN
        except Exception as exc:  # noqa: BLE001
            self.ctx.record(check, resource, "error", f"client error ({type(exc).__name__})")
            return UNKNOWN

    def project_snapshot(self) -> dict:
        pid = self.sess.project_id
        res = f"//cloudresourcemanager.googleapis.com/projects/{pid}"
        out: dict[str, Any] = {"project_id": pid}
        pol = self.call("GCP-GCS-008", res, self.sess.post,
                        f"https://cloudresourcemanager.googleapis.com/v1/projects/{pid}:getIamPolicy",
                        {"options": {"requestedPolicyVersion": 3}})
        out["audit_configs"] = UNKNOWN if pol is UNKNOWN else (pol or {}).get("auditConfigs", [])
        client = self.sess.storage()

        def hmac():
            return [{"access_id": k.access_id, "service_account_email": k.service_account_email, "state": k.state,
                     "time_created": k.time_created.isoformat() if k.time_created else None}
                    for k in client.list_hmac_keys(project_id=pid)]
        out["hmac_keys"] = self.call("GCP-GCS-012", res, hmac)
        return out

    def bucket_snapshot(self, b: Any) -> dict:
        props = dict(getattr(b, "_properties", {}) or {})
        name = props.get("name") or b.name
        rid = f"//storage.googleapis.com/projects/_/buckets/{name}"
        snap = {"id": rid, "name": name, "location": (props.get("location") or "").lower(), "props": props}

        def iam():
            return b.get_iam_policy(requested_policy_version=3).to_api_repr()
        snap["iam"] = self.call("GCP-GCS-001", rid, iam)
        return snap

    def anonymous_probe(self, name: str, factory: Callable[[], Any]) -> dict:
        rid = f"//storage.googleapis.com/projects/_/buckets/{name}"
        client = factory()
        out: dict[str, Any] = {"list": None, "read": None, "sample_hash": None}
        self.ctx.check_cancel()
        self.ctx.throttle()
        try:
            blobs = list(client.bucket(name).list_blobs(max_results=1))
            out["list"] = {"allowed": True, "detail": "HTTP 200", "returned": len(blobs)}
            if blobs:
                out["sample_hash"] = hashlib.sha256(blobs[0].name.encode()).hexdigest()[:16]
                try:
                    self.ctx.throttle()
                    blob = client.bucket(name).blob(blobs[0].name)
                    blob.reload()  # metadata GET only
                    out["read"] = {"allowed": True, "detail": "HTTP 200 (object metadata; body not retrieved)",
                                   "size": blob.size}
                except Exception as exc:  # noqa: BLE001
                    out["read"] = {"allowed": False, "detail": type(exc).__name__}
        except Exception as exc:  # noqa: BLE001
            out["list"] = {"allowed": False, "detail": type(exc).__name__}
        self.ctx.record("anon.verify", rid, "pass", "anonymous probe completed")
        return out

    def list_names(self, name: str, limit: int) -> list | object:
        rid = f"//storage.googleapis.com/projects/_/buckets/{name}"

        def names():
            return [{"key": o.name, "size": o.size, "last_modified": o.updated}
                    for o in self.sess.storage().list_blobs(name, max_results=limit)]
        r = self.call("GCP-GCS-015", rid, names)
        return r


# ======================================================================
#                              EVALUATION
# ======================================================================

def _f(check, title, sev, val, snap, *, cat, desc, tech, impact, rem, refs, cwe="", ev=None, cfg=None, repro=None,
       cvss="", extra="", rid=None, rtype="storage.googleapis.com/Bucket", region=None) -> FindingDraft:
    return FindingDraft(check_id=check, title=title, severity=sev, validation=val, resource_id=rid or snap["id"],
                        resource_type=rtype, region=region if region is not None else snap.get("location", ""),
                        category=cat, description=desc, technical_details=tech, impact=impact, remediation=rem,
                        references=refs, cwe=cwe, evidence=ev or {}, affected_config=cfg or {}, reproduction=repro or [],
                        cvss_vector=cvss, dedup_extra=extra)


def public_grants(iam: dict | None, acl: list | None, ubla: bool) -> dict[str, dict]:
    """member -> {'classes': set, 'via': [...]} for allUsers / allAuthenticatedUsers."""
    out: dict[str, dict] = {}
    for bnd in (iam or {}).get("bindings", []) or []:
        pub = [m for m in bnd.get("members", []) if m in PUBLIC_MEMBERS]
        if not pub:
            continue
        role = bnd.get("role", "")
        classes = ROLE_CLASSES.get(role) or ({"custom"} if role.startswith(("projects/", "organizations/")) else {"custom"})
        for m in pub:
            e = out.setdefault(m, {"classes": set(), "via": []})
            e["classes"] |= classes
            e["via"].append({"role": role, "condition": bnd.get("condition")})
    if not ubla:
        for a in acl or []:
            ent = a.get("entity")
            if ent in PUBLIC_MEMBERS:
                e = out.setdefault(ent, {"classes": set(), "via": []})
                e["classes"] |= ACL_ROLE_CLASSES.get(a.get("role", ""), set())
                e["via"].append({"acl": a.get("role")})
    return out


def evaluate_bucket(snap: dict, project: dict, anon: dict | None = None, inspection: list | object | None = None,
                    org_domains: list[str] | None = None) -> tuple[list[FindingDraft], list[tuple], str]:
    F: list[FindingDraft] = []
    cov: list[tuple] = []
    p = snap["props"]
    name = snap["name"]
    gs = f"gcloud storage buckets describe gs://{name}"
    iamc = p.get("iamConfiguration") or {}
    ubla = bool((iamc.get("uniformBucketLevelAccess") or {}).get("enabled"))
    pap = iamc.get("publicAccessPrevention") or "inherited"
    iam = snap.get("iam")

    # 001 / 003 public IAM and ACL
    if iam is UNKNOWN:
        cov.append(("GCP-GCS-001", "error", "bucket IAM policy unreadable"))
        grants = public_grants(None, p.get("acl"), ubla)
    else:
        grants = public_grants(iam, p.get("acl"), ubla)
    blocked = pap == "enforced"
    public_classes: set[str] = set()
    for member, g in grants.items():
        cls = g["classes"]
        top = next((c for c in CLASS_RANK if c[0] in cls), None)
        if top is None:
            continue
        via_acl = any("acl" in v for v in g["via"])
        check = "GCP-GCS-003" if via_acl and not any("role" in v for v in g["via"]) else "GCP-GCS-001"
        if blocked:
            F.append(_f(check, f"Bucket grants access to {member}, but public access prevention blocks it", S.LOW,
                        V.INFORMATIONAL, snap, cat="access-control", cwe="CWE-732", extra=member,
                        desc=f"'{name}' has a binding for {member} that is currently neutralised by public access prevention.",
                        tech=f"Grants: {g['via']}. publicAccessPrevention=enforced.",
                        impact="Turning off public access prevention would expose the bucket.",
                        rem=f"Remove the {member} binding/ACL.", refs=[REF["public"]], ev={"grants": g["via"]}))
            continue
        public_classes |= cls
        what = ", ".join(c[3] for c in CLASS_RANK if c[0] in cls)
        F.append(_f(check, f"Bucket allows {('anyone on the internet' if member == 'allUsers' else 'any Google account')} to {top[3]}",
                    top[1], V.POTENTIAL, snap, cat="public-exposure", cwe="CWE-284", cvss=top[2], extra=member,
                    desc=f"'{name}' grants {member} permission to {what}.",
                    tech=f"Granted through: {g['via']}. publicAccessPrevention={pap}.",
                    impact=("Anyone can " if member == "allUsers" else "Any authenticated Google user can ") + what + ".",
                    rem=f"Remove {member} from the bucket IAM policy/ACL and set publicAccessPrevention=enforced.",
                    refs=[REF["iam"], REF["public"]], ev={"member": member, "grants": g["via"], "publicAccessPrevention": pap},
                    repro=[f"gcloud storage buckets get-iam-policy gs://{name}"] +
                          ([f"curl -s 'https://storage.googleapis.com/storage/v1/b/{name}/o?maxResults=1'"] if "list" in cls else [])))
    if not public_classes and iam is not UNKNOWN:
        cov.append(("GCP-GCS-001", "pass", ""))
        cov.append(("GCP-GCS-003", "pass", ""))

    # 002 UBLA
    if not ubla:
        F.append(_f("GCP-GCS-002", "Uniform bucket-level access is disabled (object ACLs in use)", S.LOW, V.INFORMATIONAL,
                    snap, cat="access-control", cwe="CWE-732",
                    desc=f"'{name}' still evaluates per-object ACLs.",
                    tech="iamConfiguration.uniformBucketLevelAccess.enabled=false. Object ACLs are not visible in bucket IAM and can make single objects public.",
                    impact="Access cannot be reviewed from IAM alone; individual objects may be shared publicly.",
                    rem="Enable uniform bucket-level access after migrating ACL grants to IAM.", refs=[REF["ubla"]],
                    ev={"uniformBucketLevelAccess": iamc.get("uniformBucketLevelAccess")}, repro=[gs]))
    else:
        cov.append(("GCP-GCS-002", "pass", ""))

    # 004 PAP
    if pap != "enforced":
        F.append(_f("GCP-GCS-004", "Public access prevention is not enforced on bucket", S.MEDIUM if not public_classes else S.LOW,
                    V.POTENTIAL, snap, cat="access-control", cwe="CWE-732",
                    desc=f"'{name}' has publicAccessPrevention='{pap}'.",
                    tech="With 'inherited'/'unspecified', a single IAM or ACL change can make data public unless an org policy enforces prevention.",
                    impact="Accidental public exposure is not prevented.",
                    rem="Set publicAccessPrevention=enforced (or enforce constraints/storage.publicAccessPrevention at org level).",
                    refs=[REF["public"]], ev={"publicAccessPrevention": pap}, repro=[gs]))
    else:
        cov.append(("GCP-GCS-004", "pass", ""))

    # 005 CMEK
    kms = (p.get("encryption") or {}).get("defaultKmsKeyName")
    if not kms:
        F.append(_f("GCP-GCS-005", "Bucket uses Google-managed encryption keys", S.INFO, V.INFORMATIONAL, snap,
                    cat="encryption-at-rest", desc=f"'{name}' has no default Cloud KMS key.",
                    tech="encryption.defaultKmsKeyName is not set.", impact="Key lifecycle and revocation are not under your control.",
                    rem="Set a default customer-managed key if policy requires it.", refs=[REF["cmek"]]))
    else:
        cov.append(("GCP-GCS-005", "pass", ""))

    # 006 versioning / 007 soft delete & retention
    if not (p.get("versioning") or {}).get("enabled"):
        F.append(_f("GCP-GCS-006", "Object versioning is disabled", S.LOW, V.POTENTIAL, snap, cat="resilience",
                    desc=f"Overwritten or deleted objects in '{name}' are not retained as noncurrent versions.",
                    tech="versioning.enabled is false.", impact="Overwrites cannot be rolled back.",
                    rem="Enable versioning with a lifecycle rule for noncurrent versions.", refs=[REF["versioning"]]))
    else:
        cov.append(("GCP-GCS-006", "pass", ""))
    sd = p.get("softDeletePolicy") or {}
    if str(sd.get("retentionDurationSeconds", "0")) in ("0", "") and not p.get("retentionPolicy"):
        F.append(_f("GCP-GCS-007", "Soft delete and retention are both disabled", S.LOW, V.POTENTIAL, snap, cat="resilience",
                    desc=f"Deleted objects in '{name}' are removed immediately and no retention policy protects them.",
                    tech=f"softDeletePolicy={sd or 'none'}, retentionPolicy=none.", impact="Deletion is permanent.",
                    rem="Keep the default 7-day soft delete or add a retention policy for critical data.",
                    refs=[REF["softdelete"], REF["retention"]], ev={"softDeletePolicy": sd}))
    else:
        cov.append(("GCP-GCS-007", "pass", ""))

    # 008 logging
    if not (p.get("logging") or {}).get("logBucket"):
        F.append(_f("GCP-GCS-008", "Usage and storage logs are not configured", S.LOW, V.INFORMATIONAL, snap,
                    cat="logging", extra="usage", desc=f"'{name}' does not write usage logs.",
                    tech="logging.logBucket is not set (Cloud Audit Logs data access is evaluated separately).",
                    impact="Less evidence for request-level investigations.", rem="Prefer Data Access audit logs; enable usage logs where needed.",
                    refs=[REF["usagelogs"]]))
    else:
        cov.append(("GCP-GCS-008", "pass", "usage"))
    ac = project.get("audit_configs")
    if ac is not UNKNOWN:
        svc = [c for c in ac or [] if c.get("service") in ("storage.googleapis.com", "allServices")]
        types = {lc.get("logType") for c in svc for lc in c.get("auditLogConfigs", [])}
        if not {"DATA_READ", "DATA_WRITE"} <= types:
            F.append(_f("GCP-GCS-008", "Cloud Storage Data Access audit logs are not enabled for the project", S.MEDIUM,
                        V.POTENTIAL, snap, cat="logging", cwe="CWE-778", extra="data-access",
                        rid=f"//cloudresourcemanager.googleapis.com/projects/{project['project_id']}",
                        rtype="cloudresourcemanager.googleapis.com/Project", region="global",
                        desc="Reads and writes of object data are not recorded in Cloud Audit Logs.",
                        tech=f"Audit log types configured for storage: {sorted(t for t in types if t) or 'none'}.",
                        impact="Data exfiltration from buckets cannot be reconstructed.",
                        rem="Enable DATA_READ and DATA_WRITE audit logs for storage.googleapis.com (org or project level).",
                        refs=[REF["audit"]], ev={"auditConfigs": svc},
                        repro=[f"gcloud projects get-iam-policy {project['project_id']} --format=json | jq .auditConfigs"]))
        else:
            cov.append(("GCP-GCS-008", "pass", "", f"//cloudresourcemanager.googleapis.com/projects/{project['project_id']}"))

    # 009 CORS
    risky = [c for c in p.get("cors") or [] if "*" in (c.get("origin") or [])
             and {m.upper() for m in c.get("method") or []} & {"PUT", "POST", "DELETE", "PATCH"}]
    if risky:
        F.append(_f("GCP-GCS-009", "Bucket CORS allows any origin to send write requests", S.MEDIUM, V.POTENTIAL, snap,
                    cat="web", cwe="CWE-942", desc=f"CORS on '{name}' allows origin '*' with write methods.",
                    tech=f"{risky}", impact="Any website can script writes through browsers holding signed URLs.",
                    rem="Restrict origins and methods.", refs=[REF["cors"]], ev={"cors": risky}))
    else:
        cov.append(("GCP-GCS-009", "pass", ""))

    # 010 website
    if p.get("website"):
        F.append(_f("GCP-GCS-010", "Bucket is configured as a static website", S.INFO, V.INFORMATIONAL, snap,
                    cat="public-exposure", desc=f"'{name}' has a website configuration.", tech=f"{p.get('website')}",
                    impact="Content is intended to be public; anything placed here may be published.",
                    rem="Confirm the bucket only holds public web assets.", refs=[REF["website"]], ev={"website": p.get("website")}))
    else:
        cov.append(("GCP-GCS-010", "pass", ""))

    # 011 external principals (only when the assessor told us which domains are internal)
    if org_domains and iam not in (None, UNKNOWN):
        ext = []
        for bnd in iam.get("bindings", []) or []:
            for m in bnd.get("members", []):
                if ":" not in m or m in PUBLIC_MEMBERS:
                    continue
                kind, ident = m.split(":", 1)
                dom = ident.split("@")[-1].lower() if kind in ("user", "group", "serviceAccount") else ident.lower() if kind == "domain" else ""
                if dom and not dom.endswith("gserviceaccount.com") and not any(dom == d or dom.endswith("." + d) for d in org_domains):
                    ext.append({"member": m, "role": bnd.get("role")})
        if ext:
            F.append(_f("GCP-GCS-011", "Bucket grants access to principals outside your organisation's domains", S.MEDIUM,
                        V.POTENTIAL, snap, cat="access-control", cwe="CWE-284",
                        desc=f"'{name}' has IAM bindings for {len(ext)} principal(s) outside {', '.join(org_domains)}.",
                        tech=f"{ext[:20]}", impact="External identities can access the data.",
                        rem="Review and remove external principals that are not approved.", refs=[REF["iam"]], ev={"external": ext}))
        else:
            cov.append(("GCP-GCS-011", "pass", ""))

    # 013/014 anonymous verification
    confirmed = False
    if anon:
        if (anon.get("list") or {}).get("allowed"):
            confirmed = True
            F.append(_f("GCP-GCS-013", "Anonymous users can list objects in bucket (verified)", S.HIGH, V.CONFIRMED, snap,
                        cat="public-exposure", cwe="CWE-284", cvss=CVSS_PUBLIC_LIST,
                        desc=f"An unauthenticated objects.list request on '{name}' succeeded.",
                        tech=f"HTTP 200, {anon['list'].get('returned')} item returned (names not stored).",
                        impact="Anyone can enumerate the bucket.", rem="Remove allUsers/allAuthenticatedUsers access; enforce public access prevention.",
                        refs=[REF["public"]], ev={"probe": "objects.list maxResults=1, anonymous", "result": anon["list"], "probed_at": _now()},
                        repro=[f"curl -s 'https://storage.googleapis.com/storage/v1/b/{name}/o?maxResults=1'"]))
        if (anon.get("read") or {}).get("allowed"):
            confirmed = True
            F.append(_f("GCP-GCS-014", "Anonymous users can read objects in bucket (verified)", S.HIGH, V.CONFIRMED, snap,
                        cat="public-exposure", cwe="CWE-284", cvss=CVSS_PUBLIC_READ,
                        desc=f"An unauthenticated objects.get (metadata) request on '{name}' succeeded.",
                        tech=f"HTTP 200 for sample object (name hash {anon.get('sample_hash')}). Body not downloaded.",
                        impact="Object data is downloadable by anyone.", rem="Remove public read; enforce public access prevention.",
                        refs=[REF["public"]], ev={"probe": "objects.get metadata, anonymous", "result": anon["read"], "probed_at": _now()}))
        if anon.get("list") is not None and not (anon.get("list") or {}).get("allowed"):
            cov.append(("GCP-GCS-013", "pass", "anonymous list denied"))
        if anon.get("read") is not None and not (anon.get("read") or {}).get("allowed"):
            cov.append(("GCP-GCS-014", "pass", "anonymous read denied"))

    # 015 sensitive names
    if inspection is UNKNOWN:
        pass
    elif isinstance(inspection, list):
        public = confirmed or bool(public_classes & {"read", "list"})
        hits = classify_keys(inspection)
        for cat, items in hits.items():
            hr = cat in HIGH_RISK
            F.append(_f("GCP-GCS-015", f"Sensitive-looking {cat.replace('-', ' ')} files in bucket" + (" that is publicly readable" if public else ""),
                        (S.CRITICAL if hr else S.HIGH) if public else (S.MEDIUM if hr else S.LOW),
                        V.CONFIRMED if confirmed else V.POTENTIAL, snap, cat="sensitive-data", cwe="CWE-538", extra=cat,
                        desc=f"Object names in '{name}' match patterns for {cat.replace('-', ' ')}. Contents were not read.",
                        tech=f"{len(items)} match(es) among {len(inspection)} names. Examples: " + ", ".join(i['key'] for i in items[:5]),
                        impact="Files that commonly hold secrets or data copies are stored here.",
                        rem="Review, remove or move secrets to Secret Manager, rotate exposed credentials, restrict access.",
                        refs=[REF["iam"]], ev={"matches": items[:50], "names_listed": len(inspection), "method": "objects.list names only"}))
        if not hits:
            cov.append(("GCP-GCS-015", "pass", f"{len(inspection)} names listed, none matched"))

    if confirmed or (public_classes and not blocked):
        exposure = "public"
    elif iam is UNKNOWN:
        exposure = "unknown"
    else:
        exposure = "private"
    return F, cov, exposure


def evaluate_project(project: dict, max_age_days: int = 90) -> tuple[list[FindingDraft], list[tuple]]:
    F: list[FindingDraft] = []
    cov: list[tuple] = []
    rid = f"//cloudresourcemanager.googleapis.com/projects/{project['project_id']}"
    snap = {"id": rid, "location": "global"}
    keys = project.get("hmac_keys")
    if keys is UNKNOWN:
        cov.append(("GCP-GCS-012", "error", "HMAC keys unreadable"))
        return F, cov
    active = [k for k in keys or [] if k.get("state") == "ACTIVE"]
    old = [k for k in active if (_days(k.get("time_created")) or 0) > max_age_days]
    if active:
        F.append(_f("GCP-GCS-012", f"{len(active)} active Cloud Storage HMAC key(s)" + (f", {len(old)} older than {max_age_days} days" if old else ""),
                    S.MEDIUM if old else S.LOW, V.POTENTIAL, snap, cat="identity", cwe="CWE-798",
                    rtype="cloudresourcemanager.googleapis.com/Project",
                    desc="HMAC keys are long-lived secrets that grant the service account's storage access via the XML API.",
                    tech=f"Active keys: {[{'access_id': k['access_id'][:8] + '…', 'sa': k['service_account_email'], 'created': k['time_created']} for k in active]}",
                    impact="A leaked HMAC secret gives persistent access until the key is deactivated.",
                    rem="Rotate or deactivate HMAC keys; prefer OAuth/service account credentials.", refs=[REF["hmac"]],
                    ev={"active": len(active), "older_than_threshold": len(old)},
                    repro=[f"gcloud storage hmac list --project {project['project_id']}"]))
    else:
        cov.append(("GCP-GCS-012", "pass", ""))
    return F, cov


def run_gcs(sess: GcpSession, ctx: ScanContext, anon_factory: Callable[[], Any] | None = None) -> None:
    col = Collector(sess, ctx)
    ctx.event("info", "Collecting project-level storage controls (audit log config, HMAC keys)")
    project = col.project_snapshot()
    pf, pc = evaluate_project(project)
    for f in pf:
        ctx.add_finding(f)
    prid = f"//cloudresourcemanager.googleapis.com/projects/{sess.project_id}"
    for c in pc:
        ctx.record(c[0], prid, c[1], c[2])
    client = sess.storage()
    buckets = col.call("collect.list_buckets", prid, lambda: list(client.list_buckets(projection="full")))
    if buckets is UNKNOWN:
        ctx.event("error", "Cannot list buckets (storage.buckets.list denied); bucket checks skipped")
        return
    buckets = [b for b in buckets if ctx.in_scope("storage.googleapis.com/Bucket", b.name)]
    ctx.event("info", f"Enumerated {len(buckets)} bucket(s) in scope")
    do_anon = ctx.options.get("anonymous_verification") and ctx.scope_flags.get("allow_anonymous_verification")
    do_insp = ctx.options.get("data_inspection") and ctx.scope_flags.get("allow_data_inspection")
    limit = int(ctx.options.get("inspection_key_limit", 5000))
    org_domains = [d.lower() for d in ctx.options.get("org_domains", []) if isinstance(d, str)]

    def anon_client():
        from google.cloud import storage
        return storage.Client.create_anonymous_client()
    anon_factory = anon_factory or anon_client

    def one(b) -> None:
        ctx.check_cancel()
        snap = col.bucket_snapshot(b)
        ctx.set_current(f"gs://{snap['name']}")
        anon = col.anonymous_probe(snap["name"], anon_factory) if do_anon else None
        insp = col.list_names(snap["name"], limit) if do_insp else None
        findings, cov, exposure = evaluate_bucket(snap, project, anon, insp, org_domains)
        p = snap["props"]
        ctx.add_asset(AssetRecord("storage.googleapis.com/Bucket", snap["id"], snap["name"], snap["location"], exposure, {
            "storage_class": p.get("storageClass"), "ubla": ((p.get("iamConfiguration") or {}).get("uniformBucketLevelAccess") or {}).get("enabled"),
            "public_access_prevention": (p.get("iamConfiguration") or {}).get("publicAccessPrevention"),
            "versioning": (p.get("versioning") or {}).get("enabled", False), "labels": p.get("labels") or {},
        }))
        for f in findings:
            ctx.add_finding(f)
        for c in cov:
            ctx.record(c[0], c[3] if len(c) > 3 else snap["id"], c[1], c[2])
        ctx.event("info", f"Assessed gs://{snap['name']}: {len(findings)} finding(s), exposure={exposure}")

    run_parallel(ctx, buckets, one)
