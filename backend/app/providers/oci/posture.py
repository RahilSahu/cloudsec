"""OCI checks beyond Object Storage: IAM policies, users, credentials and the
authentication policy; security lists and network security groups; compute
instance metadata service settings.

Only list/get calls are made. API keys and customer secret keys are listed for
their dates and fingerprints; their values are never returned by the API.
"""
from __future__ import annotations

import re
from datetime import datetime, timezone
from typing import Any

from ...core.checkspec import CheckSpec, emit, passed
from ...core.plugin import AssetRecord, ScanContext, Severity as S, Validation as V
from .objectstorage import UNKNOWN, Collector

STMT = re.compile(r"^\s*allow\s+(?P<subject>any-user|any-group|(?:dynamic-)?group\s+.+?|service\s+.+?)\s+to\s+"
                  r"(?P<verb>inspect|read|use|manage)\s+(?P<res>\S+)\s+in\s+(?P<where>tenancy|compartment\s+\S+)",
                  re.IGNORECASE)
MGMT_PORTS = {22: "SSH", 3389: "RDP", 23: "Telnet", 21: "FTP", 445: "SMB", 5985: "WinRM", 5900: "VNC",
              2375: "Docker API", 6443: "Kubernetes API"}
DB_PORTS = {1521: "Oracle", 1522: "Oracle", 3306: "MySQL", 5432: "PostgreSQL", 1433: "MSSQL", 27017: "MongoDB",
            6379: "Redis", 9200: "Elasticsearch"}
ANY = {"0.0.0.0/0", "::/0"}


def C(title, sev, val, cat, cwe, impact, fix, ref) -> CheckSpec:
    return CheckSpec(title, sev, val, cat, cwe, impact, fix, (f"https://docs.oracle.com/en-us/iaas/{ref}",))


CHECKS: dict[str, CheckSpec] = {
    "OCI-IAM-001": C("Policy grants tenancy-wide 'manage all-resources' outside the Administrators group", S.HIGH,
                     V.CONFIRMED, "identity", "CWE-250", "Members of that group are full tenancy administrators.",
                     "Scope the statement to the resource families and compartments the group needs.",
                     "Content/Identity/policiesgs/common_policies.htm"),
    "OCI-IAM-002": C("Policy statement applies to any-user or any-group", S.HIGH, V.CONFIRMED, "identity", "CWE-284",
                     "Every principal in the tenancy, possibly including resource principals, gets the access.",
                     "Replace any-user with a named group, or add tight where-conditions.",
                     "Content/Identity/policyreference/policyreference.htm"),
    "OCI-IAM-003": C("Dynamic group can manage resources tenancy-wide", S.HIGH, V.CONFIRMED, "identity", "CWE-250",
                     "Code running on matching instances or functions gets broad management rights.",
                     "Limit the verb and resource family, and scope the statement to a compartment.",
                     "Content/Identity/dynamicgroups/managingdynamicgroups.htm"),
    "OCI-IAM-004": C("Console user has no MFA", S.MEDIUM, V.CONFIRMED, "identity", "CWE-308",
                     "The account can be taken over with a password alone.",
                     "Enforce MFA for all console users (Identity Domain sign-on policy).",
                     "Content/Identity/mfa/understand-multi-factor-authentication.htm"),
    "OCI-IAM-005": C("API signing key or customer secret key is older than 90 days", S.MEDIUM, V.CONFIRMED, "identity",
                     "CWE-324", "Long-lived keys are more likely to have leaked.", "Rotate the key and delete the old one.",
                     "Content/Identity/access/managing-user-credentials.htm"),
    "OCI-IAM-006": C("Password policy is weaker than recommended", S.LOW, V.CONFIRMED, "identity", "CWE-521",
                     "Short or simple passwords are easier to guess.",
                     "Require at least 14 characters with mixed character classes.",
                     "Content/Identity/passwordpolicies/managingpasswordrules.htm"),
    "OCI-NET-001": C("Security list allows internet access to management or database ports", S.HIGH, V.POTENTIAL,
                     "network", "CWE-284", "Services are reachable by internet-wide scanners and brute-force attacks.",
                     "Restrict the source CIDR; use the OCI Bastion service for SSH/RDP.",
                     "Content/Network/Concepts/securitylists.htm"),
    "OCI-NET-002": C("Network security group allows internet access to management or database ports", S.HIGH,
                     V.POTENTIAL, "network", "CWE-284",
                     "Services are reachable by internet-wide scanners and brute-force attacks.",
                     "Restrict the source CIDR; use the OCI Bastion service for SSH/RDP.",
                     "Content/Network/Concepts/networksecuritygroups.htm"),
    "OCI-CMP-001": C("Instance allows the legacy (v1) metadata endpoint", S.MEDIUM, V.CONFIRMED, "compute", "CWE-918",
                     "An SSRF in an application on the instance can read instance credentials with a simple GET.",
                     "Disable legacy IMDS endpoints so only IMDSv2 is served.",
                     "Content/Compute/Tasks/gettingmetadata.htm"),
}


def _days(ts: Any) -> int | None:
    if not ts:
        return None
    try:
        t = ts if isinstance(ts, datetime) else datetime.fromisoformat(str(ts).replace("Z", "+00:00"))
        return (datetime.now(timezone.utc) - (t if t.tzinfo else t.replace(tzinfo=timezone.utc))).days
    except ValueError:
        return None


def parse_statement(s: str) -> dict | None:
    m = STMT.match(s or "")
    if not m:
        return None
    subj = m.group("subject").strip()
    kind = subj.split()[0].lower()
    names = [] if kind in ("any-user", "any-group") else \
        [n.strip().split("/")[-1].strip("'\"") for n in subj.split(None, 1)[1].split(",")]
    return {"kind": kind, "names": names, "verb": m.group("verb").lower(), "resource": m.group("res").lower(),
            "where": m.group("where").lower(), "conditional": " where " in s.lower()}


def _compartments(col: Collector, check: str) -> list[dict]:
    t = col.sess.tenancy
    ident = col.sess.client("oci.identity.IdentityClient")
    comps = col.all(check, t, ident.list_compartments, t, compartment_id_in_subtree=True, access_level="ACCESSIBLE",
                    lifecycle_state="ACTIVE")
    return [{"id": t, "name": "root"}] + ([{"id": c["id"], "name": c.get("name")} for c in comps]
                                          if isinstance(comps, list) else [])


def _port_ranges(rule: dict) -> list[tuple[int, int]] | None:
    """None means every port (protocol 'all', or TCP/UDP with no port range)."""
    proto = str(rule.get("protocol", ""))
    if proto == "all":
        return None
    if proto not in ("6", "17"):
        return []
    opts = rule.get("tcp_options") if proto == "6" else rule.get("udp_options")
    pr = (opts or {}).get("destination_port_range")
    if not pr:
        return None
    return [(int(pr.get("min", 0)), int(pr.get("max", 65535)))]


def exposed_ports(rules: list[dict]) -> tuple[list[str], bool]:
    exposed, every = set(), False
    for r in rules:
        if r.get("source") not in ANY:
            continue
        ranges = _port_ranges(r)
        if ranges is None:
            every = True
            continue
        for lo, hi in ranges:
            if lo <= 1 and hi >= 65535:
                every = True
            exposed |= {f"{p}/{n}" for p, n in {**MGMT_PORTS, **DB_PORTS}.items() if lo <= p <= hi}
    return sorted(exposed), every


# ---------------------------------------------------------------- IAM
def run_iam(sess, ctx: ScanContext) -> None:
    col = Collector(sess, ctx)
    t = sess.tenancy
    ident = sess.client("oci.identity.IdentityClient")
    ctx.set_current("OCI IAM policies")
    comps = _compartments(col, "OCI-IAM-001")
    policy_ok = False
    for comp in comps:
        pols = col.all("OCI-IAM-001", comp["id"], ident.list_policies, comp["id"])
        if pols is UNKNOWN:
            continue
        policy_ok = True
        for pol in pols:
            pid = pol.get("id", pol.get("name"))
            with ctx.evaluate(pid, "OCI-IAM-001", "OCI-IAM-002", "OCI-IAM-003"):
                for stmt in pol.get("statements") or []:
                    p = parse_statement(stmt)
                    if not p:
                        continue
                    broad = p["verb"] == "manage" and p["resource"] == "all-resources"
                    ev = {"policy": pol.get("name"), "compartment": comp["name"], "statement": stmt[:500]}
                    if p["kind"] in ("any-user", "any-group") and p["verb"] in ("use", "manage", "read"):
                        emit(ctx, CHECKS, "OCI-IAM-002", pid, "OCI::IAM::Policy", "global",
                             f"Policy '{pol.get('name')}' grants '{p['verb']} {p['resource']}' to {p['kind']}"
                             + (" with a where-condition." if p["conditional"] else "."),
                             "Conditions narrow the grant; review them before closing this finding." if p["conditional"] else "",
                             ev, severity=S.MEDIUM if p["conditional"] or p["verb"] == "read" else None, dedup=stmt[:200])
                    if broad and p["where"] == "tenancy" and p["kind"] == "group" and \
                            any(n.lower() != "administrators" for n in p["names"]):
                        emit(ctx, CHECKS, "OCI-IAM-001", pid, "OCI::IAM::Policy", "global",
                             f"Policy '{pol.get('name')}' lets group(s) {', '.join(p['names'])} manage all resources in the tenancy.",
                             "", ev, dedup=stmt[:200])
                    if p["kind"] == "dynamic-group" and p["verb"] == "manage" and p["where"] == "tenancy":
                        emit(ctx, CHECKS, "OCI-IAM-003", pid, "OCI::IAM::Policy", "global",
                             f"Policy '{pol.get('name')}' lets dynamic group(s) {', '.join(p['names'])} manage {p['resource']} "
                             "in the tenancy.", "", ev, dedup=stmt[:200])
    if policy_ok:
        found = {f.check_id for f in ctx.findings}
        for c in ("OCI-IAM-001", "OCI-IAM-002", "OCI-IAM-003"):
            if c not in found:
                passed(ctx, c, t)
    ctx.set_current("OCI users and credentials")
    users = col.all("OCI-IAM-004", t, ident.list_users, t)
    if users is not UNKNOWN:
        admins: set[str] = set()
        groups = col.all("OCI-IAM-004", t, ident.list_groups, t)
        if isinstance(groups, list):
            adm = next((g for g in groups if g.get("name") == "Administrators"), None)
            if adm:
                mem = col.all("OCI-IAM-004", adm["id"], ident.list_user_group_memberships, t, group_id=adm["id"])
                if isinstance(mem, list):
                    admins = {m.get("user_id") for m in mem}
        for u in users:
            uid = u.get("id")
            if u.get("lifecycle_state") not in (None, "ACTIVE"):
                continue
            ctx.add_asset(AssetRecord("OCI::IAM::User", uid, u.get("name", uid), "global", "unknown",
                                      {"mfa": u.get("is_mfa_activated"), "admin": uid in admins}))
            console = (u.get("capabilities") or {}).get("can_use_console_password", True)
            if console and not u.get("is_mfa_activated"):
                emit(ctx, CHECKS, "OCI-IAM-004", uid, "OCI::IAM::User", "global",
                     f"User '{u.get('name')}' can sign in to the console without MFA"
                     + (" and is in Administrators." if uid in admins else "."), "",
                     {"administrator": uid in admins}, severity=S.HIGH if uid in admins else None)
            elif console:
                passed(ctx, "OCI-IAM-004", uid)
            old, keys_read = [], True
            for kind, fn in (("API signing key", ident.list_api_keys), ("customer secret key", ident.list_customer_secret_keys)):
                keys = col.call("OCI-IAM-005", uid, lambda fn=fn: fn(uid).data)
                if not isinstance(keys, list):
                    keys_read = False
                    continue
                for k in keys:
                    age = _days(k.get("time_created"))
                    if k.get("lifecycle_state", "ACTIVE") == "ACTIVE" and age is not None and age > 90:
                        old.append({"type": kind, "age_days": age,
                                    "id": k.get("fingerprint") or k.get("display_name") or "key"})
            if old:
                emit(ctx, CHECKS, "OCI-IAM-005", uid, "OCI::IAM::User", "global",
                     f"User '{u.get('name')}' has {len(old)} key(s) older than 90 days.",
                     "Key values are never returned by the API; only fingerprints and dates were read.", {"keys": old})
            elif keys_read:
                passed(ctx, "OCI-IAM-005", uid)
    ap = col.call("OCI-IAM-006", t, lambda: ident.get_authentication_policy(t).data)
    if isinstance(ap, dict):
        pp = ap.get("password_policy") or {}
        weak = []
        if (pp.get("minimum_password_length") or 0) < 14:
            weak.append(f"minimum length {pp.get('minimum_password_length')}")
        for f in ("is_lowercase_characters_required", "is_uppercase_characters_required",
                  "is_numeric_characters_required", "is_special_characters_required"):
            if pp.get(f) is False:
                weak.append(f.replace("is_", "").replace("_required", "") + " not required")
        if weak:
            emit(ctx, CHECKS, "OCI-IAM-006", t, "OCI::Tenancy", "global", "Password policy: " + "; ".join(weak) + ".",
                 "This is the legacy IAM policy; tenancies on Identity Domains set it per domain.", pp)
        else:
            passed(ctx, "OCI-IAM-006", t)


# ---------------------------------------------------------------- network + compute
def run_network(sess, ctx: ScanContext) -> None:
    col = Collector(sess, ctx)
    vcn = sess.client("oci.core.VirtualNetworkClient")
    comp_client = sess.client("oci.core.ComputeClient")
    ctx.set_current("OCI network")
    for comp in _compartments(col, "OCI-NET-001"):
        cid = comp["id"]
        sls = col.all("OCI-NET-001", cid, vcn.list_security_lists, cid)
        if isinstance(sls, list):
            for sl in sls:
                exp, every = exposed_ports(sl.get("ingress_security_rules") or [])
                if exp or every:
                    db = any(int(e.split("/")[0]) in DB_PORTS for e in exp)
                    emit(ctx, CHECKS, "OCI-NET-001", sl["id"], "OCI::Network::SecurityList", sess.region,
                         f"Security list '{sl.get('display_name')}' allows {'all ports' if every else ', '.join(exp)} "
                         "from 0.0.0.0/0.", f"Compartment {comp['name']}.", {"exposed": exp, "all_ports": every},
                         severity=S.CRITICAL if every or db else None)
                else:
                    passed(ctx, "OCI-NET-001", sl["id"])
        nsgs = col.all("OCI-NET-002", cid, vcn.list_network_security_groups, compartment_id=cid)
        if isinstance(nsgs, list):
            for n in nsgs:
                rules = col.all("OCI-NET-002", n["id"], vcn.list_network_security_group_security_rules, n["id"],
                                direction="INGRESS")
                if not isinstance(rules, list):
                    continue
                exp, every = exposed_ports([r for r in rules if r.get("source_type", "CIDR_BLOCK") == "CIDR_BLOCK"])
                if exp or every:
                    db = any(int(e.split("/")[0]) in DB_PORTS for e in exp)
                    emit(ctx, CHECKS, "OCI-NET-002", n["id"], "OCI::Network::NSG", sess.region,
                         f"NSG '{n.get('display_name')}' allows {'all ports' if every else ', '.join(exp)} from 0.0.0.0/0.",
                         f"Compartment {comp['name']}.", {"exposed": exp, "all_ports": every},
                         severity=S.CRITICAL if every or db else None)
                else:
                    passed(ctx, "OCI-NET-002", n["id"])
        insts = col.all("OCI-CMP-001", cid, comp_client.list_instances, cid)
        if isinstance(insts, list):
            for i in insts:
                if i.get("lifecycle_state") in ("TERMINATED", "TERMINATING"):
                    continue
                ctx.add_asset(AssetRecord("OCI::Compute::Instance", i["id"], i.get("display_name", i["id"]),
                                          i.get("region", sess.region), "unknown", {"shape": i.get("shape")}))
                if not (i.get("instance_options") or {}).get("are_legacy_imds_endpoints_disabled"):
                    emit(ctx, CHECKS, "OCI-CMP-001", i["id"], "OCI::Compute::Instance", i.get("region", sess.region),
                         f"Instance '{i.get('display_name')}' serves the legacy v1 metadata endpoint.", "")
                else:
                    passed(ctx, "OCI-CMP-001", i["id"])
