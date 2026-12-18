"""Azure Blob Storage assessment engine.

Same split as the S3 engine: a read-only collector builds a plain-dict
snapshot per storage account (management-plane reads only, no listKeys), and
``evaluate_account`` turns a snapshot into findings. Nothing is written.

Opt-in modules:
  * anonymous verification -- unauthenticated "list blobs" (1 result) and a
    blob properties HEAD against containers whose access level allows
    anonymous access; bodies are never downloaded;
  * data inspection -- authenticated listing of blob *names* (bounded) to flag
    sensitive-looking files; needs the data-plane role Storage Blob Data Reader.
"""
from __future__ import annotations

import hashlib
import re
from datetime import datetime, timezone
from typing import Any, Callable

from ...core.plugin import (AssetRecord, FindingDraft, ScanContext, Severity as S, Validation as V,
                            run_parallel)
from ...core.sensitive import HIGH_RISK, classify_keys
from .session import AzureSession

UNKNOWN = object()

REF = {
    "anon": "https://learn.microsoft.com/azure/storage/blobs/anonymous-read-access-prevent",
    "https": "https://learn.microsoft.com/azure/storage/common/storage-require-secure-transfer",
    "tls": "https://learn.microsoft.com/azure/storage/common/transport-layer-security-configure-minimum-version",
    "sharedkey": "https://learn.microsoft.com/azure/storage/common/shared-key-authorization-prevent",
    "network": "https://learn.microsoft.com/azure/storage/common/storage-network-security",
    "pe": "https://learn.microsoft.com/azure/storage/common/storage-private-endpoints",
    "cmk": "https://learn.microsoft.com/azure/storage/common/customer-managed-keys-overview",
    "infra": "https://learn.microsoft.com/azure/storage/common/infrastructure-encryption-enable",
    "softdelete": "https://learn.microsoft.com/azure/storage/blobs/soft-delete-blob-overview",
    "csoftdelete": "https://learn.microsoft.com/azure/storage/blobs/soft-delete-container-overview",
    "versioning": "https://learn.microsoft.com/azure/storage/blobs/versioning-overview",
    "logging": "https://learn.microsoft.com/azure/storage/blobs/monitor-blob-storage",
    "defender": "https://learn.microsoft.com/azure/defender-for-cloud/defender-for-storage-introduction",
    "cors": "https://learn.microsoft.com/rest/api/storageservices/cross-origin-resource-sharing--cors--support-for-the-azure-storage-services",
    "sas": "https://learn.microsoft.com/azure/storage/common/sas-expiration-policy",
    "keys": "https://learn.microsoft.com/azure/storage/common/storage-account-keys-manage",
    "xtenant": "https://learn.microsoft.com/azure/storage/blobs/object-replication-prevent-cross-tenant-policies",
    "immut": "https://learn.microsoft.com/azure/storage/blobs/immutable-storage-overview",
    "web": "https://learn.microsoft.com/azure/storage/blobs/storage-blob-static-website",
    "copyscope": "https://learn.microsoft.com/azure/storage/common/security-restrict-copy-operations",
}

CVSS_PUBLIC_READ = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"
CVSS_PUBLIC_LIST = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N"
BLOB_HOST = re.compile(r"^https://([a-z0-9]{3,24})\.blob\.core\.(windows\.net|chinacloudapi\.cn|usgovcloudapi\.net)/?$")
DIAG_CATEGORIES = {"StorageRead", "StorageWrite", "StorageDelete"}


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


_SNAKE = re.compile(r"(?<!^)(?=[A-Z])")
_ALIASES = {"supports_https_traffic_only": "enable_https_traffic_only", "network_acls": "network_rule_set"}
_OPAQUE_KEYS = {"tags", "metadata"}


def _snake(k: str) -> str:
    k = _SNAKE.sub("_", k).lower() if any(c.isupper() for c in k) else k
    return _ALIASES.get(k, k)


def normalize(o: Any) -> Any:
    """Turn SDK models or raw ARM JSON into one shape: snake_case keys with the ARM
    ``properties`` envelope flattened. azure-mgmt-* releases differ here (msrest models
    give flattened snake_case, newer typespec models and raw REST give camelCase under
    ``properties``), and the rules must not depend on which one is installed."""
    if o is None:
        return None
    if hasattr(o, "as_dict"):
        o = o.as_dict()
    if isinstance(o, dict):
        out: dict = {}
        props = o.get("properties") if isinstance(o.get("properties"), dict) else None
        for k, v in o.items():
            if k == "properties" and props is not None:
                continue
            sk = _snake(k)
            out[sk] = _clean(v) if sk in _OPAQUE_KEYS else normalize(v)
        for k, v in (props or {}).items():
            sk = _snake(k)
            out.setdefault(sk, _clean(v) if sk in _OPAQUE_KEYS else normalize(v))
        return out
    if isinstance(o, (list, tuple)):
        return [normalize(v) for v in o]
    if isinstance(o, datetime):
        return o.isoformat()
    if hasattr(o, "value") and o.__class__.__module__.startswith("azure"):  # SDK enums
        return o.value
    return o


_d = normalize


def _clean(o: Any) -> Any:
    if isinstance(o, dict):
        return {k: _clean(v) for k, v in o.items()}
    if isinstance(o, (list, tuple)):
        return [_clean(v) for v in o]
    if isinstance(o, datetime):
        return o.isoformat()
    return o


def parse_resource_id(rid: str) -> dict:
    parts = rid.strip("/").split("/")
    out = {}
    for i in range(0, len(parts) - 1, 2):
        out[parts[i].lower()] = parts[i + 1]
    return out


def _status(exc: Exception) -> int | None:
    return getattr(exc, "status_code", None) or getattr(getattr(exc, "response", None), "status_code", None)


class Collector:
    def __init__(self, sess: AzureSession, ctx: ScanContext):
        self.sess, self.ctx = sess, ctx

    def call(self, check: str, resource: str, fn: Callable, *a, missing_ok: bool = False, **kw) -> Any:
        from azure.core.exceptions import ClientAuthenticationError, HttpResponseError, ResourceNotFoundError
        self.ctx.check_cancel()
        self.ctx.throttle()
        try:
            r = fn(*a, **kw)
            if hasattr(r, "__iter__") and not isinstance(r, (dict, str, bytes)) and not hasattr(r, "as_dict"):
                r = [_d(x) for x in r]
            return _d(r)
        except ResourceNotFoundError:
            if missing_ok:
                return None
            self.ctx.record(check, resource, "error", "not found")
            return UNKNOWN
        except ClientAuthenticationError:
            self.ctx.record(check, resource, "error", "authentication failed")
            return UNKNOWN
        except HttpResponseError as exc:
            code = _status(exc)
            self.ctx.record(check, resource, "error",
                            "permission denied (403)" if code == 403 else f"API error ({code or type(exc).__name__})")
            return UNKNOWN
        except Exception as exc:  # noqa: BLE001
            self.ctx.record(check, resource, "error", f"client error ({type(exc).__name__})")
            return UNKNOWN

    def subscription_snapshot(self) -> dict:
        sub = self.sess.subscription_id
        res = f"/subscriptions/{sub}"
        out: dict[str, Any] = {"subscription_id": sub}
        # Raw ARM GET: keeps us independent of azure-mgmt-security model changes.
        out["defender_storage"] = self.call(
            "AZ-STG-012", res, self.sess.arm_get,
            f"/subscriptions/{sub}/providers/Microsoft.Security/pricings/StorageAccounts", "2024-01-01")
        return out

    def account_snapshot(self, acc: dict) -> dict:
        rid = acc["id"]
        ids = parse_resource_id(rid)
        rg, name = ids.get("resourcegroups"), acc["name"]
        smc = self.sess.storage()
        snap: dict[str, Any] = {"id": rid, "name": name, "resource_group": rg, "location": acc.get("location", ""),
                                "kind": acc.get("kind"), "sku": (acc.get("sku") or {}).get("name"),
                                "tags": acc.get("tags") or {}, "props": acc}
        snap["blob_service"] = self.call("AZ-STG-009", rid, smc.blob_services.get_service_properties, rg, name)
        conts = self.call("AZ-STG-002", rid, smc.blob_containers.list, rg, name)
        snap["containers"] = conts
        diag = self.call("AZ-STG-011", rid, self.sess.arm_get,
                         f"{rid}/blobServices/default/providers/Microsoft.Insights/diagnosticSettings", "2021-05-01-preview")
        if isinstance(diag, dict) and "value" in diag:
            diag = diag["value"]
        snap["diagnostics"] = diag
        return snap

    def anonymous_probe(self, snap: dict, container: str, factory: Callable[[str, str], Any]) -> dict:
        endpoint = ((snap["props"].get("primary_endpoints") or {}).get("blob") or "")
        m = BLOB_HOST.match(endpoint)
        if not m or m.group(1) != snap["name"]:
            self.ctx.record("anon.verify", snap["id"], "skipped", "blob endpoint not a recognised public Azure endpoint")
            return {"skipped": True}
        cc = factory(endpoint.rstrip("/"), container)
        out: dict[str, Any] = {"list": None, "read": None, "sample_hash": None}
        self.ctx.check_cancel()
        self.ctx.throttle()
        try:
            page = next(iter(cc.list_blobs(results_per_page=1).by_page()), [])
            items = list(page)
            out["list"] = {"allowed": True, "detail": "HTTP 200", "returned": len(items)}
            if items:
                bname = items[0].name if hasattr(items[0], "name") else items[0]["name"]
                out["sample_hash"] = hashlib.sha256(bname.encode()).hexdigest()[:16]
                try:
                    self.ctx.throttle()
                    p = cc.get_blob_client(bname).get_blob_properties()
                    out["read"] = {"allowed": True, "detail": "HTTP 200 (properties only, body not retrieved)",
                                   "size": getattr(p, "size", None)}
                except Exception as exc:  # noqa: BLE001
                    out["read"] = {"allowed": False, "detail": f"{_status(exc) or type(exc).__name__}"}
        except Exception as exc:  # noqa: BLE001
            out["list"] = {"allowed": False, "detail": f"{_status(exc) or type(exc).__name__}"}
        self.ctx.record("anon.verify", f"{snap['id']}/blobServices/default/containers/{container}", "pass",
                        "anonymous probe completed")
        return out

    def list_names(self, snap: dict, container: str, limit: int, factory: Callable[[str, str], Any]) -> list | object:
        endpoint = ((snap["props"].get("primary_endpoints") or {}).get("blob") or "")
        if not BLOB_HOST.match(endpoint):
            return UNKNOWN
        cc = factory(endpoint.rstrip("/"), container)
        names: list[dict] = []
        try:
            for b in cc.list_blobs():
                self.ctx.check_cancel()
                names.append({"key": b.name, "size": getattr(b, "size", None),
                              "last_modified": getattr(b, "last_modified", None)})
                if len(names) >= limit:
                    break
        except Exception as exc:  # noqa: BLE001
            self.ctx.record("AZ-STG-019", f"{snap['id']}/blobServices/default/containers/{container}", "error",
                            f"listing denied ({_status(exc) or type(exc).__name__}); needs Storage Blob Data Reader")
            return UNKNOWN
        return names


# ======================================================================
#                              EVALUATION
# ======================================================================

def _f(check, title, sev, val, snap, *, cat, desc, tech, impact, rem, refs, cwe="", ev=None, cfg=None, repro=None,
       cvss="", extra="", rid=None, rtype="Microsoft.Storage/storageAccounts") -> FindingDraft:
    return FindingDraft(check_id=check, title=title, severity=sev, validation=val, resource_id=rid or snap["id"],
                        resource_type=rtype, region=snap.get("location", ""), category=cat, description=desc,
                        technical_details=tech, impact=impact, remediation=rem, references=refs, cwe=cwe,
                        evidence=ev or {}, affected_config=cfg or {}, reproduction=repro or [], cvss_vector=cvss,
                        dedup_extra=extra)


def _days_old(ts: str | None) -> int | None:
    if not ts:
        return None
    try:
        t = datetime.fromisoformat(str(ts).replace("Z", "+00:00"))
        if t.tzinfo is None:
            t = t.replace(tzinfo=timezone.utc)
        return (datetime.now(timezone.utc) - t).days
    except ValueError:
        return None


def evaluate_account(snap: dict, sub: dict, anon: dict | None = None, inspection: dict | None = None,
                     key_age_days: int = 90) -> tuple[list[FindingDraft], list[tuple], str]:
    """anon / inspection: {container_name: probe result | list of names | UNKNOWN}."""
    F: list[FindingDraft] = []
    cov: list[tuple] = []
    p = snap["props"]
    name, rid, rg = snap["name"], snap["id"], snap.get("resource_group")
    az = f"az storage account show -g {rg} -n {name}"
    allow_public = p.get("allow_blob_public_access")
    # Since 2023 the platform default for new accounts is "false"; None on old accounts means allowed.
    public_allowed = allow_public is not False

    # 001 anonymous access allowed at account level
    if public_allowed:
        F.append(_f("AZ-STG-001", "Storage account allows anonymous blob access", S.MEDIUM, V.POTENTIAL, snap,
                    cat="access-control", cwe="CWE-732",
                    desc=f"Storage account '{name}' permits containers to be configured for anonymous (public) read access.",
                    tech=f"allowBlobPublicAccess={allow_public!r}. Any container set to 'Blob' or 'Container' access becomes readable by anyone.",
                    impact="A single container-level change can expose data to the internet without any authentication.",
                    rem="Set allowBlobPublicAccess=false on the account unless it intentionally serves public content.",
                    refs=[REF["anon"]], ev={"allowBlobPublicAccess": allow_public},
                    repro=[az + " --query allowBlobPublicAccess"]))
    else:
        cov.append(("AZ-STG-001", "pass", ""))

    # 002 container public access level
    conts = snap.get("containers")
    exposure = "private"
    if conts is UNKNOWN:
        cov.append(("AZ-STG-002", "error", "containers unreadable"))
        exposure = "unknown"
    else:
        any_public = False
        for c in conts or []:
            if c.get("deleted"):
                continue
            level = (c.get("public_access") or "None")
            crid = f"{rid}/blobServices/default/containers/{c['name']}"
            if level in ("Container", "Blob") and public_allowed:
                any_public = True
                lst = level == "Container"
                F.append(_f("AZ-STG-002", f"Blob container allows anonymous {'listing and reading' if lst else 'reading'} of blobs",
                            S.HIGH, V.POTENTIAL, snap, cat="public-exposure", cwe="CWE-284", rid=crid,
                            rtype="Microsoft.Storage/storageAccounts/blobServices/containers", extra=level,
                            desc=f"Container '{c['name']}' in '{name}' has public access level '{level}'.",
                            tech=("'Container' level lets anyone list every blob name and download each blob."
                                  if lst else "'Blob' level lets anyone download any blob whose name they know or guess."),
                            impact="Data in the container is readable from the internet without authentication.",
                            rem="Set the container's public access level to 'None' (Private) and use SAS or Entra ID for sharing; "
                                "disable allowBlobPublicAccess on the account.",
                            refs=[REF["anon"]], cvss=CVSS_PUBLIC_LIST if lst else CVSS_PUBLIC_READ,
                            ev={"container": c["name"], "publicAccess": level, "accountAllowBlobPublicAccess": allow_public},
                            repro=[f"az storage container show-permission --account-name {name} -n {c['name']} --auth-mode login"]))
            elif level in ("Container", "Blob"):
                F.append(_f("AZ-STG-002", "Blob container is configured for public access (blocked by account setting)",
                            S.LOW, V.INFORMATIONAL, snap, cat="public-exposure", cwe="CWE-732", rid=crid,
                            rtype="Microsoft.Storage/storageAccounts/blobServices/containers", extra=level,
                            desc=f"Container '{c['name']}' is set to '{level}', but the account disallows anonymous access, so it is not public today.",
                            tech="Re-enabling allowBlobPublicAccess on the account would expose it immediately.",
                            impact="Latent exposure.", rem="Set the container's access level to 'None'.", refs=[REF["anon"]],
                            ev={"container": c["name"], "publicAccess": level}))
        if any_public:
            exposure = "public"
        # per-container pass records (lets a fixed container be closed)
        for c in conts or []:
            level = c.get("public_access") or "None"
            if level not in ("Container", "Blob"):
                cov.append(("AZ-STG-002", "pass", "", f"{rid}/blobServices/default/containers/{c['name']}"))

    # 003 secure transfer
    https_only = p.get("enable_https_traffic_only")
    if https_only is False:
        F.append(_f("AZ-STG-003", "Storage account accepts unencrypted HTTP requests", S.MEDIUM, V.POTENTIAL, snap,
                    cat="encryption-in-transit", cwe="CWE-319",
                    desc=f"'Secure transfer required' is disabled on '{name}'.",
                    tech="supportsHttpsTrafficOnly=false: REST requests and SAS tokens can travel over plain HTTP.",
                    impact="Data and shared-access signatures can be intercepted on the network.",
                    rem="Enable 'Secure transfer required' (supportsHttpsTrafficOnly=true).", refs=[REF["https"]],
                    ev={"supportsHttpsTrafficOnly": https_only}, repro=[az + " --query enableHttpsTrafficOnly"]))
    else:
        cov.append(("AZ-STG-003", "pass", ""))

    # 004 TLS
    tls = p.get("minimum_tls_version")
    if tls in (None, "TLS1_0", "TLS1_1"):
        F.append(_f("AZ-STG-004", "Storage account allows TLS versions older than 1.2", S.MEDIUM, V.POTENTIAL, snap,
                    cat="encryption-in-transit", cwe="CWE-326",
                    desc=f"Minimum TLS version on '{name}' is {tls or 'not set (TLS 1.0 accepted)'}.",
                    tech="Clients can negotiate deprecated TLS 1.0/1.1.", impact="Weak protocol versions are accepted.",
                    rem="Set minimumTlsVersion to TLS1_2.", refs=[REF["tls"]], ev={"minimumTlsVersion": tls},
                    repro=[az + " --query minimumTlsVersion"]))
    else:
        cov.append(("AZ-STG-004", "pass", ""))

    # 005 shared key
    sk = p.get("allow_shared_key_access")
    if sk is not False:
        F.append(_f("AZ-STG-005", "Shared Key (account key / SAS) authorisation is allowed", S.LOW, V.INFORMATIONAL, snap,
                    cat="identity", cwe="CWE-798",
                    desc=f"'{name}' accepts requests signed with account keys and account-key SAS tokens.",
                    tech=f"allowSharedKeyAccess={sk!r}. Account keys grant full data access and do not identify the caller.",
                    impact="A leaked key or SAS gives full or broad access with weak attribution.",
                    rem="Move clients to Microsoft Entra ID and set allowSharedKeyAccess=false.", refs=[REF["sharedkey"]],
                    ev={"allowSharedKeyAccess": sk}, repro=[az + " --query allowSharedKeyAccess"]))
    else:
        cov.append(("AZ-STG-005", "pass", ""))

    # 006 network exposure
    nrs = p.get("network_rule_set") or {}
    pna = p.get("public_network_access")
    pes = p.get("private_endpoint_connections") or []
    open_net = pna != "Disabled" and nrs.get("default_action", "Allow") == "Allow"
    wide_ip = [r.get("ip_address_or_range") or r.get("value") for r in nrs.get("ip_rules") or []
               if (r.get("ip_address_or_range") or r.get("value")) in ("0.0.0.0/0", "0.0.0.0", "*")]
    if open_net or wide_ip:
        F.append(_f("AZ-STG-006", "Storage account is reachable from all networks", S.MEDIUM, V.POTENTIAL, snap,
                    cat="network", cwe="CWE-284",
                    desc=f"The storage firewall on '{name}' allows traffic from any network.",
                    tech=f"publicNetworkAccess={pna!r}, networkAcls.defaultAction={nrs.get('default_action', 'Allow')!r}, "
                         f"ipRules={[r.get('ip_address_or_range') or r.get('value') for r in nrs.get('ip_rules') or []]}.",
                    impact="Any leaked credential or SAS can be used from anywhere on the internet.",
                    rem="Set the default action to Deny and allow selected VNets/IPs, or disable public network access and use private endpoints.",
                    refs=[REF["network"]], ev={"publicNetworkAccess": pna, "networkAcls": nrs},
                    repro=[az + " --query networkRuleSet"]))
    else:
        cov.append(("AZ-STG-006", "pass", ""))
    if not pes:
        F.append(_f("AZ-STG-007", "Storage account has no private endpoint", S.INFO, V.INFORMATIONAL, snap,
                    cat="network", desc=f"'{name}' has no private endpoint connections.",
                    tech="All access uses the public endpoint.", impact="Traffic cannot be kept on private networks.",
                    rem="Add a private endpoint for the blob sub-resource where clients run in Azure.", refs=[REF["pe"]],
                    ev={"privateEndpointConnections": 0}))
    else:
        cov.append(("AZ-STG-007", "pass", ""))

    # 008 encryption
    enc = p.get("encryption") or {}
    if enc.get("key_source") != "Microsoft.Keyvault":
        F.append(_f("AZ-STG-008", "Storage account encryption uses Microsoft-managed keys", S.INFO, V.INFORMATIONAL, snap,
                    cat="encryption-at-rest", extra="cmk",
                    desc=f"'{name}' is encrypted at rest with Microsoft-managed keys (always on).",
                    tech=f"encryption.keySource={enc.get('key_source')!r}.",
                    impact="Key lifecycle and revocation are controlled by Microsoft, not by you.",
                    rem="Use customer-managed keys in Key Vault if your policy requires key control.", refs=[REF["cmk"]],
                    ev={"keySource": enc.get("key_source")}))
    if not enc.get("require_infrastructure_encryption"):
        F.append(_f("AZ-STG-008", "Infrastructure (double) encryption is not enabled", S.INFO, V.INFORMATIONAL, snap,
                    cat="encryption-at-rest", extra="infra", desc=f"'{name}' does not use infrastructure encryption.",
                    tech="requireInfrastructureEncryption is false; it can only be set at account creation.",
                    impact="Single layer of encryption at rest.", rem="Enable for new accounts holding highly sensitive data.",
                    refs=[REF["infra"]], ev={"requireInfrastructureEncryption": enc.get("require_infrastructure_encryption")}))
    if enc.get("key_source") == "Microsoft.Keyvault" and enc.get("require_infrastructure_encryption"):
        cov.append(("AZ-STG-008", "pass", ""))

    # 009/010 soft delete, versioning
    bs = snap.get("blob_service")
    if bs is UNKNOWN:
        cov.append(("AZ-STG-009", "error", "blob service properties unreadable"))
        cov.append(("AZ-STG-010", "error", "blob service properties unreadable"))
        cov.append(("AZ-STG-013", "error", "blob service properties unreadable"))
    else:
        bs = bs or {}
        drp = bs.get("delete_retention_policy") or {}
        cdrp = bs.get("container_delete_retention_policy") or {}
        if not drp.get("enabled"):
            F.append(_f("AZ-STG-009", "Blob soft delete is disabled", S.LOW, V.POTENTIAL, snap, cat="resilience",
                        extra="blob", desc=f"Deleted or overwritten blobs in '{name}' cannot be recovered.",
                        tech="deleteRetentionPolicy.enabled=false.", impact="Accidental or malicious deletion is permanent.",
                        rem="Enable blob soft delete (7 days or more).", refs=[REF["softdelete"]], ev={"deleteRetentionPolicy": drp}))
        else:
            cov.append(("AZ-STG-009", "pass", ""))
        if not cdrp.get("enabled"):
            F.append(_f("AZ-STG-009", "Container soft delete is disabled", S.LOW, V.POTENTIAL, snap, cat="resilience",
                        extra="container", desc=f"Deleted containers in '{name}' cannot be restored.",
                        tech="containerDeleteRetentionPolicy.enabled=false.", impact="Deleting a container loses all of its blobs.",
                        rem="Enable container soft delete.", refs=[REF["csoftdelete"]], ev={"containerDeleteRetentionPolicy": cdrp}))
        if not bs.get("is_versioning_enabled"):
            F.append(_f("AZ-STG-010", "Blob versioning is disabled", S.LOW, V.POTENTIAL, snap, cat="resilience",
                        desc=f"Previous versions of blobs in '{name}' are not kept.", tech="isVersioningEnabled=false.",
                        impact="Overwrites (including ransomware-style encryption) cannot be rolled back.",
                        rem="Enable blob versioning with a lifecycle rule to expire old versions.", refs=[REF["versioning"]],
                        ev={"isVersioningEnabled": bs.get("is_versioning_enabled")}))
        else:
            cov.append(("AZ-STG-010", "pass", ""))
        # 013 CORS
        risky = []
        for r in ((bs.get("cors") or {}).get("cors_rules") or []):
            origins = r.get("allowed_origins") or []
            methods = {m.upper() for m in r.get("allowed_methods") or []}
            if "*" in origins and methods & {"PUT", "POST", "DELETE", "MERGE", "PATCH"}:
                risky.append(r)
        if risky:
            F.append(_f("AZ-STG-013", "Blob CORS allows any origin to send write requests", S.MEDIUM, V.POTENTIAL, snap,
                        cat="web", cwe="CWE-942", desc=f"The blob service CORS rules on '{name}' allow '*' with write methods.",
                        tech=f"{len(risky)} rule(s) with AllowedOrigins='*' and write methods.",
                        impact="Any website can drive browsers holding a SAS to write or delete data.",
                        rem="Restrict AllowedOrigins to your own domains and limit methods.", refs=[REF["cors"]],
                        ev={"rules": risky}))
        else:
            cov.append(("AZ-STG-013", "pass", ""))

    # 011 diagnostic logging
    diag = snap.get("diagnostics")
    if diag is UNKNOWN:
        cov.append(("AZ-STG-011", "error", "diagnostic settings unreadable"))
    else:
        cats = set()
        for d in diag or []:
            for lg in d.get("logs") or []:
                if lg.get("enabled"):
                    if lg.get("category"):
                        cats.add(lg["category"])
                    if lg.get("category_group") in ("allLogs", "audit"):
                        cats |= DIAG_CATEGORIES
        missing = DIAG_CATEGORIES - cats
        if missing:
            F.append(_f("AZ-STG-011", "Blob read/write/delete logging is not configured", S.MEDIUM, V.POTENTIAL, snap,
                        cat="logging", cwe="CWE-778",
                        desc=f"No diagnostic setting sends {', '.join(sorted(missing))} logs for '{name}' blob service.",
                        tech=f"Enabled categories: {sorted(cats) or 'none'}.",
                        impact="Data access and deletion cannot be investigated after an incident.",
                        rem="Add a diagnostic setting on blobServices/default sending StorageRead, StorageWrite and StorageDelete to Log Analytics.",
                        refs=[REF["logging"]], ev={"diagnostic_settings": diag},
                        repro=[f"az monitor diagnostic-settings list --resource {rid}/blobServices/default"]))
        else:
            cov.append(("AZ-STG-011", "pass", ""))

    # 014 key/SAS policies
    kp, sp = p.get("key_policy"), p.get("sas_policy")
    kct = p.get("key_creation_time") or {}
    ages = {k: _days_old(v) for k, v in kct.items() if v}
    old = {k: a for k, a in ages.items() if a is not None and a > key_age_days}
    if sk is not False and (not kp or not sp or old):
        F.append(_f("AZ-STG-014", "Account key rotation / SAS expiry policy not enforced", S.LOW, V.POTENTIAL, snap,
                    cat="identity", cwe="CWE-324",
                    desc=f"Shared key access is enabled on '{name}' without the guard-rails that limit key and SAS lifetime.",
                    tech=f"keyPolicy={kp!r}, sasPolicy={sp!r}, key ages (days)={ages or 'unknown'}.",
                    impact="Long-lived keys and SAS tokens stay valid if leaked.",
                    rem="Set a key expiration policy, rotate both keys, and set a SAS expiration policy (or disable shared key access).",
                    refs=[REF["keys"], REF["sas"]], ev={"keyPolicy": kp, "sasPolicy": sp, "keyAgeDays": ages}))
    else:
        cov.append(("AZ-STG-014", "pass", ""))

    # 015 cross-tenant replication / copy scope
    if p.get("allow_cross_tenant_replication") is True:
        F.append(_f("AZ-STG-015", "Cross-tenant object replication is allowed", S.LOW, V.POTENTIAL, snap,
                    cat="data-exfiltration", desc=f"'{name}' can replicate blobs to storage accounts in other Entra tenants.",
                    tech="allowCrossTenantReplication=true.", impact="Data can be copied out of your tenant by a replication policy.",
                    rem="Set allowCrossTenantReplication=false.", refs=[REF["xtenant"]],
                    ev={"allowCrossTenantReplication": True}))
    else:
        cov.append(("AZ-STG-015", "pass", ""))

    # 016 immutability (informational)
    if not p.get("immutable_storage_with_versioning") and not any(
            c.get("has_immutability_policy") or c.get("has_legal_hold") for c in (conts if isinstance(conts, list) else [])):
        F.append(_f("AZ-STG-016", "No immutable (WORM) storage configured", S.INFO, V.INFORMATIONAL, snap,
                    cat="resilience", desc=f"No container in '{name}' uses time-based retention or legal hold.",
                    tech="No immutability policy found.", impact="Backups/logs stored here can be altered or deleted.",
                    rem="Use version-level immutability for backup and audit data.", refs=[REF["immut"]]))
    elif isinstance(conts, list) or p.get("immutable_storage_with_versioning"):
        cov.append(("AZ-STG-016", "pass", ""))

    # 020 static website
    if isinstance(conts, list) and any(c.get("name") == "$web" for c in conts):
        web = (p.get("primary_endpoints") or {}).get("web")
        F.append(_f("AZ-STG-020", "Static website hosting is enabled", S.INFO, V.INFORMATIONAL, snap, cat="public-exposure",
                    desc=f"'{name}' serves the $web container publicly at {web or 'its web endpoint'}.",
                    tech="Everything in $web is public regardless of container access level.",
                    impact="Files placed in $web by mistake are published.", rem="Review $web contents; disable if unused.",
                    refs=[REF["web"]], ev={"webEndpoint": web}))
        exposure = "public"
    elif isinstance(conts, list):
        cov.append(("AZ-STG-020", "pass", ""))

    # 012 Defender for Storage (subscription level, attached to each account)
    d = sub.get("defender_storage")
    if d is UNKNOWN:
        cov.append(("AZ-STG-012", "error", "Defender pricing unreadable"))
    elif (d or {}).get("pricing_tier") != "Standard":
        F.append(_f("AZ-STG-012", "Microsoft Defender for Storage is not enabled", S.MEDIUM, V.POTENTIAL, snap,
                    cat="threat-detection", rid=f"/subscriptions/{sub['subscription_id']}", rtype="Microsoft.Subscription",
                    desc="Defender for Storage is off for the subscription.",
                    tech=f"pricings/StorageAccounts.pricingTier={(d or {}).get('pricing_tier')!r}.",
                    impact="Malware uploads, unusual access and exfiltration patterns are not detected.",
                    rem="Enable Defender for Storage (per-storage-account plan) with malware scanning.", refs=[REF["defender"]],
                    ev={"pricing": d}))
    else:
        cov.append(("AZ-STG-012", "pass", "", f"/subscriptions/{sub['subscription_id']}"))

    # 017/018 anonymous verification
    confirmed_public = set()
    for cname, r in (anon or {}).items():
        if not r or r.get("skipped"):
            continue
        crid = f"{rid}/blobServices/default/containers/{cname}"
        rtype = "Microsoft.Storage/storageAccounts/blobServices/containers"
        if (r.get("list") or {}).get("allowed"):
            confirmed_public.add(cname)
            F.append(_f("AZ-STG-017", "Anonymous users can list blobs in container (verified)", S.HIGH, V.CONFIRMED, snap,
                        cat="public-exposure", cwe="CWE-284", rid=crid, rtype=rtype, cvss=CVSS_PUBLIC_LIST,
                        desc=f"An unauthenticated List Blobs request to '{name}/{cname}' succeeded.",
                        tech=f"HTTP 200, {r['list'].get('returned')} item returned (names not stored).",
                        impact="Anyone can enumerate and then download every blob.",
                        rem="Set the container to private and disable allowBlobPublicAccess.", refs=[REF["anon"]],
                        ev={"probe": "List Blobs maxresults=1, anonymous", "result": r["list"], "probed_at": _now()},
                        repro=[f"curl -s 'https://{name}.blob.core.windows.net/{cname}?restype=container&comp=list&maxresults=1'"]))
        if (r.get("read") or {}).get("allowed"):
            confirmed_public.add(cname)
            F.append(_f("AZ-STG-018", "Anonymous users can read blobs in container (verified)", S.HIGH, V.CONFIRMED, snap,
                        cat="public-exposure", cwe="CWE-284", rid=crid, rtype=rtype, cvss=CVSS_PUBLIC_READ,
                        desc=f"An unauthenticated Get Blob Properties request in '{name}/{cname}' succeeded.",
                        tech=f"HTTP 200 on HEAD for a sample blob (name hash {r.get('sample_hash')}). Body not downloaded.",
                        impact="Blob contents can be downloaded by anyone.", rem="Set the container to private.",
                        refs=[REF["anon"]], ev={"probe": "Get Blob Properties, anonymous", "result": r["read"], "probed_at": _now()}))
        if r.get("list") is not None and not (r.get("list") or {}).get("allowed"):
            cov.append(("AZ-STG-017", "pass", "anonymous list denied", crid))
        if r.get("read") is not None and not (r.get("read") or {}).get("allowed"):
            cov.append(("AZ-STG-018", "pass", "anonymous read denied", crid))

    # 019 sensitive names
    for cname, names in (inspection or {}).items():
        crid = f"{rid}/blobServices/default/containers/{cname}"
        if names is UNKNOWN:
            continue
        level = next((c.get("public_access") for c in conts if c.get("name") == cname), None) if isinstance(conts, list) else None
        public = cname in confirmed_public or (public_allowed and level in ("Container", "Blob"))
        hits = classify_keys(names)
        for cat, items in hits.items():
            hr = cat in HIGH_RISK
            sev = (S.CRITICAL if hr else S.HIGH) if public else (S.MEDIUM if hr else S.LOW)
            F.append(_f("AZ-STG-019", f"Sensitive-looking {cat.replace('-', ' ')} files in blob container"
                        + (" with anonymous access" if public else ""), sev,
                        V.CONFIRMED if cname in confirmed_public else V.POTENTIAL, snap, cat="sensitive-data", cwe="CWE-538",
                        rid=crid, rtype="Microsoft.Storage/storageAccounts/blobServices/containers", extra=cat,
                        desc=f"Blob names in '{name}/{cname}' match patterns for {cat.replace('-', ' ')}. Contents were not read.",
                        tech=f"{len(items)} match(es) among {len(names)} names listed. Examples: " + ", ".join(i['key'] for i in items[:5]),
                        impact="Files that commonly contain secrets or full data copies are stored here.",
                        rem="Review, remove or move secrets to Key Vault, rotate anything exposed, restrict access.",
                        refs=[REF["anon"]], ev={"matches": items[:50], "names_listed": len(names),
                                                "method": "List Blobs names only; no Get Blob"}))
        if not hits:
            cov.append(("AZ-STG-019", "pass", f"{len(names)} names listed, none matched", crid))
    if confirmed_public:
        exposure = "public"
    elif exposure == "private" and open_net:
        exposure = "restricted"
    return F, cov, exposure


# ======================================================================
#                              DRIVER
# ======================================================================

def anonymous_container_factory(endpoint: str, container: str):
    from azure.storage.blob import ContainerClient
    return ContainerClient(account_url=endpoint, container_name=container)


def run_blob(sess: AzureSession, ctx: ScanContext, anon_factory: Callable[[str, str], Any] | None = None,
             data_factory: Callable[[str, str], Any] | None = None) -> None:
    col = Collector(sess, ctx)
    ctx.event("info", "Collecting subscription-level storage controls (Defender for Storage)")
    sub = col.subscription_snapshot()
    smc = sess.storage()
    accounts = col.call("collect.list_accounts", f"/subscriptions/{sess.subscription_id}", smc.storage_accounts.list)
    if accounts is UNKNOWN:
        ctx.event("error", "Cannot list storage accounts (Microsoft.Storage/storageAccounts/read denied); checks skipped")
        return
    accounts = [a for a in accounts or [] if ctx.in_scope("Microsoft.Storage/storageAccounts", a["name"])]
    ctx.event("info", f"Enumerated {len(accounts)} storage account(s) in scope")
    do_anon = ctx.options.get("anonymous_verification") and ctx.scope_flags.get("allow_anonymous_verification")
    do_insp = ctx.options.get("data_inspection") and ctx.scope_flags.get("allow_data_inspection")
    limit = int(ctx.options.get("inspection_key_limit", 5000))
    anon_factory = anon_factory or anonymous_container_factory

    def data_client(endpoint: str, container: str):
        from azure.storage.blob import ContainerClient
        return ContainerClient(account_url=endpoint, container_name=container, credential=sess.credential)
    data_factory = data_factory or data_client

    def one(acc: dict) -> None:
        ctx.check_cancel()
        ctx.set_current(acc["name"])
        snap = col.account_snapshot(acc)
        conts = snap["containers"] if isinstance(snap["containers"], list) else []
        anon = {}
        if do_anon:
            for c in conts:
                if (c.get("public_access") or "None") in ("Container", "Blob") and ctx.in_scope(
                        "Microsoft.Storage/storageAccounts/blobServices/containers", c["name"]):
                    anon[c["name"]] = col.anonymous_probe(snap, c["name"], anon_factory)
        insp = {}
        if do_insp:
            for c in conts:
                if ctx.in_scope("Microsoft.Storage/storageAccounts/blobServices/containers", c["name"]):
                    insp[c["name"]] = col.list_names(snap, c["name"], limit, data_factory)
        findings, cov, exposure = evaluate_account(snap, sub, anon, insp)
        p = snap["props"]
        ctx.add_asset(AssetRecord("Microsoft.Storage/storageAccounts", snap["id"], snap["name"], snap["location"], exposure, {
            "kind": snap.get("kind"), "sku": snap.get("sku"), "resource_group": snap.get("resource_group"),
            "allow_blob_public_access": p.get("allow_blob_public_access"), "min_tls": p.get("minimum_tls_version"),
            "containers": len(conts), "public_network_access": p.get("public_network_access"), "tags": snap.get("tags"),
        }))
        for c in conts:
            ctx.add_asset(AssetRecord("Microsoft.Storage/storageAccounts/blobServices/containers",
                                      f"{snap['id']}/blobServices/default/containers/{c['name']}", f"{snap['name']}/{c['name']}",
                                      snap["location"], "public" if (c.get("public_access") or "None") != "None" and
                                      p.get("allow_blob_public_access") is not False else "private",
                                      {"public_access": c.get("public_access") or "None"}))
        for f in findings:
            ctx.add_finding(f)
        for c in cov:
            ctx.record(c[0], c[3] if len(c) > 3 else snap["id"], c[1], c[2])
        ctx.event("info", f"Assessed storage account {snap['name']}: {len(findings)} finding(s), exposure={exposure}")

    run_parallel(ctx, accounts, one)
