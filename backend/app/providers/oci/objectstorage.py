"""OCI Object Storage assessment engine (read-only collector + pure evaluation)."""
from __future__ import annotations

import hashlib
import re
from datetime import datetime, timezone
from typing import Any, Callable

from ...core.plugin import (AssetRecord, FindingDraft, ScanContext, Severity as S, Validation as V,
                            run_parallel)
from ...core.sensitive import HIGH_RISK, classify_keys

UNKNOWN = object()
NAME_RE = re.compile(r"^[A-Za-z0-9._-]{1,256}$")
REF = {
    "public": "https://docs.oracle.com/iaas/Content/Object/Tasks/managingbuckets.htm#publicbuckets",
    "par": "https://docs.oracle.com/iaas/Content/Object/Tasks/usingpreauthenticatedrequests.htm",
    "kms": "https://docs.oracle.com/iaas/Content/Object/Tasks/encryption.htm",
    "versioning": "https://docs.oracle.com/iaas/Content/Object/Tasks/usingversioning.htm",
    "events": "https://docs.oracle.com/iaas/Content/Object/Tasks/managingbuckets.htm#eventsfeature",
    "retention": "https://docs.oracle.com/iaas/Content/Object/Tasks/usingretentionrules.htm",
    "logging": "https://docs.oracle.com/iaas/Content/Logging/Reference/details_for_objectstorage.htm",
    "cloudguard": "https://docs.oracle.com/iaas/cloud-guard/using/index.htm",
}
CVSS_PUBLIC_READ = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"
CVSS_PUBLIC_WRITE = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:H/A:H"


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _plain(o: Any) -> Any:
    try:
        import oci
        return _clean(oci.util.to_dict(o))
    except Exception:  # noqa: BLE001
        return _clean(o)


def _clean(o: Any) -> Any:
    if isinstance(o, dict):
        return {k: _clean(v) for k, v in o.items()}
    if isinstance(o, list):
        return [_clean(v) for v in o]
    if isinstance(o, datetime):
        return o.isoformat()
    return o


class Collector:
    def __init__(self, sess, ctx: ScanContext):
        self.sess, self.ctx = sess, ctx

    def call(self, check: str, resource: str, fn: Callable, *a, missing_ok: bool = False, **kw) -> Any:
        import oci
        self.ctx.check_cancel()
        self.ctx.throttle()
        try:
            return _plain(fn(*a, **kw))
        except oci.exceptions.ServiceError as exc:
            if missing_ok and exc.status == 404:
                return None
            self.ctx.record(check, resource, "error",
                            "permission denied" if exc.status in (401, 403, 404) else f"API error ({exc.status} {exc.code})")
            return UNKNOWN
        except Exception as exc:  # noqa: BLE001
            self.ctx.record(check, resource, "error", f"client error ({type(exc).__name__})")
            return UNKNOWN

    def all(self, check, resource, fn, *a, **kw):
        import oci
        return self.call(check, resource, lambda: oci.pagination.list_call_get_all_results(fn, *a, **kw).data)

    def tenancy_snapshot(self) -> dict:
        t = self.sess.tenancy
        ident = self.sess.client("oci.identity.IdentityClient")
        os_ = self.sess.client("oci.object_storage.ObjectStorageClient")
        out: dict[str, Any] = {"tenancy": t}
        out["namespace"] = self.call("collect.namespace", t, lambda: os_.get_namespace().data)
        comps = self.all("collect.compartments", t, ident.list_compartments, t, compartment_id_in_subtree=True,
                         access_level="ACCESSIBLE", lifecycle_state="ACTIVE")
        out["compartments"] = [{"id": t, "name": "root"}] + ([{"id": c["id"], "name": c["name"]} for c in comps]
                                                             if isinstance(comps, list) else [])
        cg = self.sess.client("oci.cloud_guard.CloudGuardClient")
        out["cloud_guard"] = self.call("OCI-OS-008", t, lambda: cg.get_configuration(t).data)
        log = self.sess.client("oci.logging.LoggingManagementClient")
        logs: list = []
        log_err = False
        for comp in out["compartments"]:
            groups = self.all("OCI-OS-007", comp["id"], log.list_log_groups, comp["id"])
            if groups is UNKNOWN:
                log_err = True
                continue
            for g in groups:
                ls = self.all("OCI-OS-007", g["id"], log.list_logs, g["id"], source_service="objectstorage")
                if ls is UNKNOWN:
                    log_err = True
                    continue
                logs.extend(ls)
        out["os_logs"] = UNKNOWN if log_err and not logs else logs
        return out

    def bucket_snapshot(self, ns: str, comp: dict, name: str) -> dict:
        os_ = self.sess.client("oci.object_storage.ObjectStorageClient")
        rid = f"oci:objectstorage:{self.sess.region}:{ns}:{name}"
        b = self.call("collect.bucket", rid, lambda: os_.get_bucket(ns, name, fields=["approximateCount", "approximateSize"]).data)
        pars = self.all("OCI-OS-002", rid, os_.list_preauthenticated_requests, ns, name)
        ret = self.call("OCI-OS-006", rid, lambda: os_.list_retention_rules(ns, name).data)
        return {"id": rid, "name": name, "namespace": ns, "region": self.sess.region, "compartment": comp,
                "bucket": b, "pars": pars, "retention": ret}

    def anonymous_probe(self, snap: dict, http_get: Callable[[str], int]) -> dict:
        url = f"https://objectstorage.{snap['region']}.oraclecloud.com/n/{snap['namespace']}/b/{snap['name']}/o?limit=1"
        self.ctx.check_cancel()
        self.ctx.throttle()
        try:
            status, body = http_get(url)
        except Exception as exc:  # noqa: BLE001
            self.ctx.record("anon.verify", snap["id"], "error", type(exc).__name__)
            return {"list": {"allowed": False, "detail": type(exc).__name__}}
        self.ctx.record("anon.verify", snap["id"], "pass", "anonymous probe completed")
        n = len((body or {}).get("objects", [])) if isinstance(body, dict) else None
        return {"list": {"allowed": status == 200, "detail": f"HTTP {status}", "returned": n}}

    def list_names(self, snap: dict, limit: int) -> list | object:
        os_ = self.sess.client("oci.object_storage.ObjectStorageClient")
        names, start = [], None
        while len(names) < limit:
            r = self.call("OCI-OS-010", snap["id"], lambda: os_.list_objects(
                snap["namespace"], snap["name"], limit=min(1000, limit - len(names)), start=start,
                fields="name,size,timeModified").data)
            if r is UNKNOWN:
                return UNKNOWN
            for o in r.get("objects", []):
                names.append({"key": o["name"], "size": o.get("size"), "last_modified": o.get("time_modified")})
            start = r.get("next_start_with")
            if not start:
                break
        return names


def _f(check, title, sev, val, snap, *, cat, desc, tech, impact, rem, refs, cwe="", ev=None, repro=None, cvss="",
       extra="", rid=None, rtype="oci:objectstorage:bucket", region=None) -> FindingDraft:
    return FindingDraft(check_id=check, title=title, severity=sev, validation=val, resource_id=rid or snap["id"],
                        resource_type=rtype, region=region if region is not None else snap.get("region", ""),
                        category=cat, description=desc, technical_details=tech, impact=impact, remediation=rem,
                        references=refs, cwe=cwe, evidence=ev or {}, reproduction=repro or [], cvss_vector=cvss,
                        dedup_extra=extra)


def _days_until(ts: str | None) -> int | None:
    if not ts:
        return None
    try:
        t = datetime.fromisoformat(str(ts).replace("Z", "+00:00"))
        return (t - datetime.now(timezone.utc)).days
    except ValueError:
        return None


def evaluate_bucket(snap: dict, tenancy: dict, anon: dict | None = None, inspection: Any = None,
                    max_par_days: int = 90) -> tuple[list[FindingDraft], list[tuple], str]:
    F: list[FindingDraft] = []
    cov: list[tuple] = []
    b, name = snap.get("bucket"), snap["name"]
    if b in (None, UNKNOWN):
        cov.append(("OCI-OS-001", "error", "bucket details unreadable"))
        return F, cov, "unknown"
    oci_cli = f"oci os bucket get --namespace {snap['namespace']} --bucket-name {name}"
    pat = b.get("public_access_type") or "NoPublicAccess"
    exposure = "private"
    if pat in ("ObjectRead", "ObjectReadWithoutList"):
        exposure = "public"
        lst = pat == "ObjectRead"
        F.append(_f("OCI-OS-001", f"Bucket is public: anyone can {'list and read' if lst else 'read'} objects", S.HIGH,
                    V.POTENTIAL, snap, cat="public-exposure", cwe="CWE-284", cvss=CVSS_PUBLIC_READ,
                    desc=f"Bucket '{name}' has publicAccessType={pat}.",
                    tech=("Unauthenticated users can list all object names and download objects." if lst else
                          "Unauthenticated users can download any object whose name they know or guess."),
                    impact="Data in the bucket is exposed to the internet.",
                    rem="Set publicAccessType=NoPublicAccess and share objects through short-lived PARs instead.",
                    refs=[REF["public"]], ev={"publicAccessType": pat}, repro=[oci_cli]))
    else:
        cov.append(("OCI-OS-001", "pass", ""))

    pars = snap.get("pars")
    if pars is UNKNOWN:
        cov.append(("OCI-OS-002", "error", "pre-authenticated requests unreadable"))
    else:
        risky = []
        for p in pars or []:
            at = p.get("access_type") or ""
            bucket_level = not p.get("object_name") or at.startswith("AnyObject")
            days = _days_until(p.get("time_expires"))
            write = "Write" in at
            listing = p.get("bucket_listing_action") == "ListObjects"
            long_lived = days is None or days > max_par_days
            if bucket_level and (write or listing) or long_lived:
                risky.append({"name": p.get("name"), "access_type": at, "bucket_listing": p.get("bucket_listing_action"),
                              "object_name": p.get("object_name"), "expires_in_days": days, "id_hash":
                              hashlib.sha256(str(p.get("id")).encode()).hexdigest()[:12]})
        if risky:
            worst_write = any("Write" in r["access_type"] and not r["object_name"] for r in risky)
            F.append(_f("OCI-OS-002", f"{len(risky)} broad or long-lived pre-authenticated request(s) on bucket",
                        S.HIGH if worst_write else S.MEDIUM, V.POTENTIAL, snap, cat="public-exposure", cwe="CWE-284",
                        cvss=CVSS_PUBLIC_WRITE if worst_write else "",
                        desc=f"'{name}' has pre-authenticated requests (PARs) that grant bucket-wide, write/list or long-lived access to anyone holding the URL.",
                        tech=f"{risky[:20]}", impact="A PAR URL is a bearer credential; leaked URLs give access without authentication.",
                        rem=f"Delete unneeded PARs; issue object-level, read-only PARs that expire within {max_par_days} days.",
                        refs=[REF["par"]], ev={"pars": risky[:50], "total": len(pars or [])},
                        repro=[f"oci os preauth-request list --namespace {snap['namespace']} --bucket-name {name}"]))
            if exposure == "private":
                exposure = "restricted"
        else:
            cov.append(("OCI-OS-002", "pass", ""))

    if not b.get("kms_key_id"):
        F.append(_f("OCI-OS-003", "Bucket is encrypted with an Oracle-managed key", S.INFO, V.INFORMATIONAL, snap,
                    cat="encryption-at-rest", desc=f"'{name}' has no customer-managed Vault key.", tech="kmsKeyId is not set.",
                    impact="Key lifecycle and revocation are not under your control.",
                    rem="Assign a Vault master encryption key if policy requires customer-managed keys.", refs=[REF["kms"]]))
    else:
        cov.append(("OCI-OS-003", "pass", ""))
    if b.get("versioning") != "Enabled":
        F.append(_f("OCI-OS-004", "Object versioning is not enabled", S.LOW, V.POTENTIAL, snap, cat="resilience",
                    desc=f"'{name}' has versioning={b.get('versioning')}.", tech="Overwritten/deleted objects are not kept.",
                    impact="Accidental or malicious overwrite/deletion cannot be undone.", rem="Enable versioning.",
                    refs=[REF["versioning"]], ev={"versioning": b.get("versioning")}))
    else:
        cov.append(("OCI-OS-004", "pass", ""))
    if not b.get("object_events_enabled"):
        F.append(_f("OCI-OS-005", "Object events are not emitted", S.INFO, V.INFORMATIONAL, snap, cat="logging",
                    desc=f"'{name}' does not emit object create/update/delete events.", tech="objectEventsEnabled=false.",
                    impact="Automated detection of unexpected writes is not possible.", rem="Enable object events and route them to Notifications/Functions.",
                    refs=[REF["events"]]))
    else:
        cov.append(("OCI-OS-005", "pass", ""))
    ret = snap.get("retention")
    if ret is not UNKNOWN and not ((ret or {}).get("items")):
        F.append(_f("OCI-OS-006", "No retention rules on bucket", S.INFO, V.INFORMATIONAL, snap, cat="resilience",
                    desc=f"'{name}' has no retention rules.", tech="Objects can be deleted at any time by authorised users.",
                    impact="Backups/logs here are not protected against deletion.", rem="Add retention rules for backup or audit data.",
                    refs=[REF["retention"]]))
    elif ret is not UNKNOWN:
        cov.append(("OCI-OS-006", "pass", ""))

    logs = tenancy.get("os_logs")
    if logs is UNKNOWN:
        cov.append(("OCI-OS-007", "error", "logging configuration unreadable"))
    else:
        cats = {((lg.get("configuration") or {}).get("source") or {}).get("category")
                for lg in logs or [] if ((lg.get("configuration") or {}).get("source") or {}).get("resource") == name
                and lg.get("is_enabled", True)}
        missing = {"read", "write"} - cats
        if missing:
            F.append(_f("OCI-OS-007", "Object Storage read/write service logs are not enabled for bucket", S.MEDIUM,
                        V.POTENTIAL, snap, cat="logging", cwe="CWE-778",
                        desc=f"No enabled service log captures {', '.join(sorted(missing))} access for '{name}'.",
                        tech=f"Enabled log categories for this bucket: {sorted(c for c in cats if c) or 'none'}.",
                        impact="Data access and changes cannot be investigated.",
                        rem="Enable Object Storage 'read' and 'write' service logs for the bucket in OCI Logging.",
                        refs=[REF["logging"]]))
        else:
            cov.append(("OCI-OS-007", "pass", ""))

    confirmed = False
    if anon and (anon.get("list") or {}).get("allowed"):
        confirmed = True
        exposure = "public"
        F.append(_f("OCI-OS-009", "Anonymous users can list objects in bucket (verified)", S.HIGH, V.CONFIRMED, snap,
                    cat="public-exposure", cwe="CWE-284", cvss="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
                    desc=f"An unauthenticated ListObjects request on '{name}' succeeded.",
                    tech=f"{anon['list']}", impact="Anyone can enumerate and download objects.",
                    rem="Set publicAccessType=NoPublicAccess.", refs=[REF["public"]],
                    ev={"probe": "ListObjects limit=1, anonymous", "result": anon["list"], "probed_at": _now()},
                    repro=[f"curl -s 'https://objectstorage.{snap['region']}.oraclecloud.com/n/{snap['namespace']}/b/{name}/o?limit=1'"]))
    elif anon:
        cov.append(("OCI-OS-009", "pass", "anonymous list denied"))

    if isinstance(inspection, list):
        public = confirmed or pat in ("ObjectRead", "ObjectReadWithoutList")
        hits = classify_keys(inspection)
        for cat, items in hits.items():
            hr = cat in HIGH_RISK
            F.append(_f("OCI-OS-010", f"Sensitive-looking {cat.replace('-', ' ')} files in bucket" + (" that is public" if public else ""),
                        (S.CRITICAL if hr else S.HIGH) if public else (S.MEDIUM if hr else S.LOW),
                        V.CONFIRMED if confirmed else V.POTENTIAL, snap, cat="sensitive-data", cwe="CWE-538", extra=cat,
                        desc=f"Object names in '{name}' match patterns for {cat.replace('-', ' ')}. Contents were not read.",
                        tech=f"{len(items)} match(es). Examples: " + ", ".join(i['key'] for i in items[:5]),
                        impact="Files that commonly hold secrets or data copies are stored here.",
                        rem="Review, remove or move secrets to OCI Vault, rotate exposed credentials.", refs=[REF["public"]],
                        ev={"matches": items[:50], "names_listed": len(inspection)}))
        if not hits:
            cov.append(("OCI-OS-010", "pass", f"{len(inspection)} names listed, none matched"))
    return F, cov, exposure


def evaluate_tenancy(t: dict) -> tuple[list[FindingDraft], list[tuple]]:
    F, cov = [], []
    rid = f"oci:tenancy:{t['tenancy']}"
    cg = t.get("cloud_guard")
    if cg is UNKNOWN:
        cov.append(("OCI-OS-008", "error", "Cloud Guard configuration unreadable"))
    elif (cg or {}).get("status") != "ENABLED":
        F.append(_f("OCI-OS-008", "Cloud Guard is not enabled for the tenancy", S.MEDIUM, V.POTENTIAL,
                    {"id": rid, "region": "global"}, cat="threat-detection", rtype="oci:tenancy",
                    desc="Cloud Guard, which detects public buckets and risky configuration changes, is off.",
                    tech=f"status={(cg or {}).get('status')!r}", impact="Misconfigurations and suspicious activity are not detected automatically.",
                    rem="Enable Cloud Guard with the Oracle-managed configuration and activity detector recipes.",
                    refs=[REF["cloudguard"]], ev={"cloud_guard": cg}))
    else:
        cov.append(("OCI-OS-008", "pass", ""))
    return F, cov


def _http_get(url: str):
    import httpx
    with httpx.Client(timeout=10, follow_redirects=False) as c:
        r = c.get(url)
        try:
            body = r.json() if r.status_code == 200 else None
        except ValueError:
            body = None
        return r.status_code, body


def run_object_storage(sess, ctx: ScanContext, http_get: Callable | None = None) -> None:
    col = Collector(sess, ctx)
    ctx.event("info", "Collecting tenancy controls (compartments, Cloud Guard, Object Storage logs)")
    t = col.tenancy_snapshot()
    tf, tc = evaluate_tenancy(t)
    for f in tf:
        ctx.add_finding(f)
    for c in tc:
        ctx.record(c[0], f"oci:tenancy:{sess.tenancy}", c[1], c[2])
    ns = t.get("namespace")
    if ns in (None, UNKNOWN) or not NAME_RE.match(str(ns)):
        ctx.event("error", "Cannot read the Object Storage namespace; bucket checks skipped")
        return
    os_ = sess.client("oci.object_storage.ObjectStorageClient")
    targets = []
    for comp in t["compartments"]:
        bl = col.all("collect.list_buckets", comp["id"], os_.list_buckets, ns, comp["id"])
        if bl is UNKNOWN:
            continue
        for b in bl:
            if NAME_RE.match(b["name"]) and ctx.in_scope("oci:objectstorage:bucket", b["name"]):
                targets.append((comp, b["name"]))
    ctx.event("info", f"Enumerated {len(targets)} bucket(s) in scope across {len(t['compartments'])} compartment(s)")
    do_anon = ctx.options.get("anonymous_verification") and ctx.scope_flags.get("allow_anonymous_verification")
    do_insp = ctx.options.get("data_inspection") and ctx.scope_flags.get("allow_data_inspection")
    limit = int(ctx.options.get("inspection_key_limit", 5000))
    http_get = http_get or _http_get

    def one(item) -> None:
        comp, name = item
        ctx.check_cancel()
        snap = col.bucket_snapshot(ns, comp, name)
        b = snap.get("bucket") if isinstance(snap.get("bucket"), dict) else {}
        anon = col.anonymous_probe(snap, http_get) if do_anon and (b.get("public_access_type") or "NoPublicAccess") != "NoPublicAccess" else None
        insp = col.list_names(snap, limit) if do_insp else None
        findings, cov, exposure = evaluate_bucket(snap, t, anon, insp)
        ctx.add_asset(AssetRecord("oci:objectstorage:bucket", snap["id"], name, snap["region"], exposure, {
            "compartment": comp["name"], "public_access_type": b.get("public_access_type"),
            "versioning": b.get("versioning"), "approximate_count": b.get("approximate_count"),
            "storage_tier": b.get("storage_tier")}))
        for f in findings:
            ctx.add_finding(f)
        for c in cov:
            ctx.record(c[0], snap["id"], c[1], c[2])
        ctx.event("info", f"Assessed bucket {name}: {len(findings)} finding(s), exposure={exposure}")

    run_parallel(ctx, targets, one)
