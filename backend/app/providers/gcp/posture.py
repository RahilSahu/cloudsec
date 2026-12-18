"""Google Cloud checks beyond Cloud Storage: project IAM and service accounts,
VPC firewall and Compute Engine, Cloud SQL, Cloud KMS and GKE.

All calls are read-only REST GETs (plus getIamPolicy, which Google exposes as a
POST but which only reads). Nothing here reads secret payloads, database
contents, disk contents or service account key material: the key list call
returns key metadata only.
"""
from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

from ...core.checkspec import CheckSpec, emit, passed
from ...core.plugin import AssetRecord, ScanContext, Severity as S, Validation as V

UNKNOWN = object()
CRM = "https://cloudresourcemanager.googleapis.com/v1"
IAM = "https://iam.googleapis.com/v1"
CE = "https://compute.googleapis.com/compute/v1"
SQL = "https://sqladmin.googleapis.com/v1"
KMS = "https://cloudkms.googleapis.com/v1"
GKE = "https://container.googleapis.com/v1"
ORG = "https://orgpolicy.googleapis.com/v2"
LOG = "https://logging.googleapis.com/v2"
MAX = 1000
PUBLIC = {"allUsers", "allAuthenticatedUsers"}
IMPERSONATION_ROLES = {"roles/iam.serviceAccountUser", "roles/iam.serviceAccountTokenCreator",
                       "roles/iam.serviceAccountKeyAdmin", "roles/iam.workloadIdentityUser"}
MGMT_PORTS = {22: "SSH", 3389: "RDP", 23: "Telnet", 21: "FTP", 445: "SMB", 5985: "WinRM", 5900: "VNC",
              2375: "Docker API", 6443: "Kubernetes API", 10250: "Kubelet"}
DB_PORTS = {1433: "MSSQL", 3306: "MySQL", 5432: "PostgreSQL", 27017: "MongoDB", 6379: "Redis", 9200: "Elasticsearch",
            11211: "Memcached", 1521: "Oracle"}
CONSUMER_DOMAINS = ("@gmail.com", "@googlemail.com")


def C(title, sev, val, cat, cwe, impact, fix, ref) -> CheckSpec:
    return CheckSpec(title, sev, val, cat, cwe, impact, fix, (f"https://cloud.google.com/{ref}",))


CHECKS: dict[str, CheckSpec] = {
    "GCP-IAM-001": C("Service account holds Owner or Editor on the project", S.HIGH, V.CONFIRMED, "identity", "CWE-250",
                     "Any workload running as this account, or anyone holding its key, can change almost everything in the project.",
                     "Replace the basic role with predefined roles scoped to what the workload uses.",
                     "iam/docs/best-practices-service-accounts"),
    "GCP-IAM-002": C("Project IAM grants a role to allUsers or allAuthenticatedUsers", S.CRITICAL, V.CONFIRMED, "identity",
                     "CWE-284", "Anyone on the internet (or any Google account) gets that role on the whole project.",
                     "Remove the public member from the project IAM policy.", "iam/docs/overview"),
    "GCP-IAM-003": C("User-managed service account key exists", S.MEDIUM, V.CONFIRMED, "identity", "CWE-798",
                     "Downloadable keys do not expire and are a common source of leaked cloud credentials.",
                     "Delete the key and use attached service accounts, impersonation or workload identity federation.",
                     "iam/docs/best-practices-for-managing-service-account-keys"),
    "GCP-IAM-004": C("Project-wide permission to act as any service account", S.MEDIUM, V.CONFIRMED, "identity",
                     "CWE-269", "The member can impersonate every service account in the project, including privileged ones.",
                     "Grant Service Account User / Token Creator on the individual service accounts instead of the project.",
                     "iam/docs/service-account-permissions"),
    "GCP-IAM-005": C("Basic Owner or Editor role granted to a user or group", S.MEDIUM, V.CONFIRMED, "identity",
                     "CWE-250", "Basic roles cover thousands of permissions across every service in the project.",
                     "Use predefined or custom roles; keep Owner to a small break-glass group.",
                     "iam/docs/understanding-roles#basic"),
    "GCP-ORG-001": C("Service account key creation is not blocked by organisation policy", S.LOW, V.CONFIRMED,
                     "identity", "CWE-798", "Anyone with key admin rights can mint long-lived credentials.",
                     "Enforce constraints/iam.disableServiceAccountKeyCreation (or the managed equivalent).",
                     "resource-manager/docs/organization-policy/restricting-service-accounts"),
    "GCP-LOG-001": C("No log sink exports the project's logs", S.LOW, V.CONFIRMED, "logging", "CWE-778",
                     "Logs stay only in the default buckets with default retention and can be deleted with the project.",
                     "Create a sink to a locked log bucket, BigQuery or Cloud Storage with retention.",
                     "logging/docs/export/configure_export_v2"),
    "GCP-NET-001": C("Firewall rule allows internet access to management or database ports", S.HIGH, V.POTENTIAL,
                     "network", "CWE-284", "Services are reachable by internet-wide scanners and brute-force attacks.",
                     "Restrict source ranges; use IAP TCP forwarding for SSH/RDP.",
                     "firewall/docs/firewalls"),
    "GCP-NET-002": C("The default VPC network exists", S.LOW, V.CONFIRMED, "network", "CWE-1188",
                     "The default network ships with permissive firewall rules (SSH, RDP, ICMP from anywhere).",
                     "Delete the default network and build custom-mode VPCs.", "vpc/docs/vpc#default-network"),
    "GCP-NET-003": C("Subnet has VPC flow logs disabled", S.LOW, V.CONFIRMED, "logging", "CWE-778",
                     "Network traffic cannot be investigated after an incident.", "Enable flow logs on the subnet.",
                     "vpc/docs/using-flow-logs"),
    "GCP-CE-001": C("Instance runs as the default compute service account with full API scope", S.HIGH, V.CONFIRMED,
                    "identity", "CWE-250",
                    "The default account usually has Editor; with the cloud-platform scope any code on the VM (or an SSRF "
                    "to the metadata server) gets that access.",
                    "Use a dedicated least-privilege service account.", "compute/docs/access/service-accounts"),
    "GCP-CE-002": C("Serial port access is enabled on an instance", S.MEDIUM, V.CONFIRMED, "compute", "CWE-284",
                    "The interactive serial console bypasses network controls.", "Set serial-port-enable to false.",
                    "compute/docs/troubleshooting/troubleshooting-using-serial-console"),
    "GCP-CE-003": C("OS Login is not enforced", S.LOW, V.CONFIRMED, "identity", "CWE-287",
                    "SSH access is controlled by metadata keys instead of IAM, so it escapes access reviews.",
                    "Set enable-oslogin=TRUE in project metadata.", "compute/docs/oslogin"),
    "GCP-CE-004": C("Instance has a public IP and Shielded VM secure boot off", S.LOW, V.CONFIRMED, "compute", "CWE-693",
                    "Boot-level malware is not prevented on an internet-reachable machine.",
                    "Enable Shielded VM secure boot, or remove the external IP.", "compute/shielded-vm/docs/shielded-vm"),
    "GCP-CE-005": C("Instance can forward IP packets", S.LOW, V.CONFIRMED, "network", "CWE-284",
                    "The VM can route traffic for other addresses, which helps an attacker pivot.",
                    "Disable canIpForward unless the VM is a router or NAT appliance.", "vpc/docs/using-routes"),
    "GCP-SQL-001": C("Cloud SQL instance accepts connections from any IP", S.CRITICAL, V.POTENTIAL, "database",
                     "CWE-284", "The database listener is reachable from the whole internet.",
                     "Remove 0.0.0.0/0 from authorised networks; use private IP or the Cloud SQL Auth Proxy.",
                     "sql/docs/mysql/authorize-networks"),
    "GCP-SQL-002": C("Cloud SQL instance does not require TLS", S.MEDIUM, V.CONFIRMED, "encryption", "CWE-319",
                     "Clients can connect without encryption.", "Set sslMode to ENCRYPTED_ONLY or require client certificates.",
                     "sql/docs/mysql/configure-ssl-instance"),
    "GCP-SQL-003": C("Cloud SQL automated backups are disabled", S.MEDIUM, V.CONFIRMED, "database", "CWE-693",
                     "Data cannot be restored after deletion or ransomware.", "Enable automated backups and point-in-time recovery.",
                     "sql/docs/mysql/backup-recovery/backups"),
    "GCP-KMS-001": C("Cloud KMS key is not rotated within 90 days", S.LOW, V.CONFIRMED, "encryption", "CWE-324",
                     "A compromised key version protects all new data indefinitely.", "Set a rotation period of 90 days or less.",
                     "kms/docs/key-rotation"),
    "GCP-KMS-002": C("Cloud KMS key IAM grants access to allUsers or allAuthenticatedUsers", S.CRITICAL, V.CONFIRMED,
                     "encryption", "CWE-284", "Anyone can use or manage the key.", "Remove the public member.",
                     "kms/docs/iam"),
    "GCP-GKE-001": C("GKE control plane is reachable from any address", S.HIGH, V.POTENTIAL, "containers", "CWE-284",
                     "The Kubernetes API is exposed to internet-wide attacks and leaked-credential use.",
                     "Enable authorised networks or a private endpoint.",
                     "kubernetes-engine/docs/how-to/authorized-networks"),
    "GCP-GKE-002": C("GKE legacy ABAC is enabled", S.HIGH, V.CONFIRMED, "containers", "CWE-284",
                     "ABAC grants broad, hard-to-audit permissions and bypasses RBAC.", "Disable legacy authorisation.",
                     "kubernetes-engine/docs/how-to/hardening-your-cluster"),
    "GCP-GKE-003": C("GKE node pool uses the default compute service account", S.MEDIUM, V.CONFIRMED, "containers",
                     "CWE-250", "A compromised pod can use the node's Editor-level account.",
                     "Use a minimal node service account.", "kubernetes-engine/docs/how-to/hardening-your-cluster"),
    "GCP-GKE-004": C("GKE Workload Identity is not enabled", S.MEDIUM, V.CONFIRMED, "containers", "CWE-522",
                     "Pods fall back to the node service account and the metadata server.",
                     "Enable Workload Identity Federation for GKE.",
                     "kubernetes-engine/docs/how-to/workload-identity"),
}


# ---------------------------------------------------------------- helpers
def _get(sess, ctx: ScanContext, check: str, res: str, url: str, *, post: dict | None = None,
         missing_ok: bool = False) -> Any:
    ctx.check_cancel()
    ctx.throttle()
    try:
        return sess.post(url, post) if post is not None else sess.get(url)
    except Exception as exc:  # noqa: BLE001
        code = getattr(exc, "status", None)
        if missing_ok and code == 404:
            return None
        msg = {403: "permission denied (403) or API not enabled", 401: "not authorised (401)"}.get(
            code, f"API error ({code or type(exc).__name__})")
        ctx.record(check, res, "error", msg)
        return UNKNOWN


def _pages(sess, ctx, check, res, url, key) -> Any:
    out: list = []
    token = None
    while True:
        sep = "&" if "?" in url else "?"
        data = _get(sess, ctx, check, res, url + (f"{sep}pageToken={token}" if token else ""))
        if data is UNKNOWN:
            return UNKNOWN
        if data is None:
            return out
        out += data.get(key, [])
        token = data.get("nextPageToken")
        if not token or len(out) >= MAX:
            if token:
                ctx.record(check, res, "skipped", f"stopped after {MAX} items")
            return out[:MAX]


def _ok(v) -> bool:
    return v is not UNKNOWN and v is not None


def _ts(s: str) -> datetime | None:
    try:
        return datetime.fromisoformat(s.replace("Z", "+00:00"))
    except (AttributeError, ValueError):
        return None


def _ports_hit(allowed: list[dict]) -> tuple[list[str], bool]:
    exposed, every = [], False
    for a in allowed:
        proto = a.get("IPProtocol", "")
        if proto == "all":
            every = True
            continue
        if proto not in ("tcp", "udp"):
            continue
        ports = a.get("ports")
        if not ports:
            every = every or proto == "tcp"
            continue
        for p in ports:
            lo, _, hi = str(p).partition("-")
            lo_i, hi_i = int(lo), int(hi or lo)
            if lo_i == 0 and hi_i >= 65535:
                every = True
            for port, name in {**MGMT_PORTS, **DB_PORTS}.items():
                if lo_i <= port <= hi_i:
                    exposed.append(f"{port}/{name}")
    return sorted(set(exposed)), every


# ---------------------------------------------------------------- IAM
def run_iam(sess, ctx: ScanContext) -> None:
    p = sess.project_id
    res = f"projects/{p}"
    ctx.set_current("Project IAM")
    pol = _get(sess, ctx, "GCP-IAM-002", res, f"{CRM}/projects/{p}:getIamPolicy",
               post={"options": {"requestedPolicyVersion": 3}})
    if _ok(pol):
        public, sa_basic, imperson, basic_humans = [], [], [], []
        for b in pol.get("bindings", []):
            role, members = b.get("role", ""), b.get("members", [])
            cond = bool(b.get("condition"))
            for m in members:
                if m in PUBLIC:
                    public.append({"role": role, "member": m})
                elif role in ("roles/owner", "roles/editor") and m.startswith("serviceAccount:"):
                    sa_basic.append({"role": role, "member": m, "conditional": cond})
                elif role in ("roles/owner", "roles/editor") and m.startswith(("user:", "group:")):
                    basic_humans.append({"role": role, "member": m})
                if role in IMPERSONATION_ROLES and not m.startswith("deleted:"):
                    imperson.append({"role": role, "member": m})
        for x in public:
            emit(ctx, CHECKS, "GCP-IAM-002", res, "GCP::Project", "global",
                 f"{x['member']} has {x['role']} on project {p}.", "", x, dedup=f"{x['role']}:{x['member']}")
        if not public:
            passed(ctx, "GCP-IAM-002", res)
        for x in sa_basic:
            emit(ctx, CHECKS, "GCP-IAM-001", res, "GCP::Project", "global",
                 f"{x['member'].split(':', 1)[1]} has {x['role']}.",
                 "The default Compute Engine and App Engine accounts get Editor automatically on older projects."
                 if "-compute@" in x["member"] or "@appspot." in x["member"] else "", x,
                 dedup=f"{x['role']}:{x['member']}")
        if not sa_basic:
            passed(ctx, "GCP-IAM-001", res)
        for x in imperson:
            emit(ctx, CHECKS, "GCP-IAM-004", res, "GCP::Project", "global",
                 f"{x['member']} has {x['role']} at project level.", "", x, dedup=f"{x['role']}:{x['member']}")
        if not imperson:
            passed(ctx, "GCP-IAM-004", res)
        if basic_humans:
            consumer = [x for x in basic_humans if x["member"].lower().endswith(CONSUMER_DOMAINS)]
            emit(ctx, CHECKS, "GCP-IAM-005", res, "GCP::Project", "global",
                 f"{len(basic_humans)} user/group binding(s) use basic Owner or Editor"
                 + (f", {len(consumer)} of them consumer Google accounts" if consumer else "") + ".",
                 "", {"bindings": basic_humans[:50]}, severity=S.HIGH if consumer else None)
        else:
            passed(ctx, "GCP-IAM-005", res)
    sas = _pages(sess, ctx, "GCP-IAM-003", res, f"{IAM}/projects/{p}/serviceAccounts?pageSize=100", "accounts")
    if _ok(sas):
        now = datetime.now(timezone.utc)
        for sa in sas:
            email = sa.get("email", "")
            ctx.add_asset(AssetRecord("GCP::IAM::ServiceAccount", sa.get("name", email), email, "global", "unknown",
                                      {"disabled": sa.get("disabled", False)}))
            keys = _get(sess, ctx, "GCP-IAM-003", email,
                        f"{IAM}/projects/{p}/serviceAccounts/{email}/keys?keyTypes=USER_MANAGED")
            if not _ok(keys):
                continue
            ks = [k for k in keys.get("keys", []) if not k.get("disabled")]
            if not ks:
                passed(ctx, "GCP-IAM-003", email)
                continue
            ages = [(now - t).days for t in (_ts(k.get("validAfterTime", "")) for k in ks) if t]
            emit(ctx, CHECKS, "GCP-IAM-003", sa.get("name", email), "GCP::IAM::ServiceAccount", "global",
                 f"{email} has {len(ks)} active user-managed key(s); oldest is {max(ages) if ages else '?'} days old.",
                 "Only key IDs and dates were read; key material is never returned by this API.",
                 {"keys": [{"id": k.get("name", "").rsplit("/", 1)[-1], "created": k.get("validAfterTime")} for k in ks]},
                 severity=S.MEDIUM if (ages and max(ages) > 90) else S.LOW)
    org = _get(sess, ctx, "GCP-ORG-001", res,
               f"{ORG}/projects/{p}/policies/iam.disableServiceAccountKeyCreation:getEffectivePolicy")
    if _ok(org):
        enforced = any(r.get("enforce") for r in (org.get("spec") or {}).get("rules", []))
        if not enforced:
            emit(ctx, CHECKS, "GCP-ORG-001", res, "GCP::Project", "global",
                 "constraints/iam.disableServiceAccountKeyCreation is not enforced for this project.", "")
        else:
            passed(ctx, "GCP-ORG-001", res)
    sinks = _pages(sess, ctx, "GCP-LOG-001", res, f"{LOG}/projects/{p}/sinks", "sinks")
    if _ok(sinks):
        custom = [s for s in sinks if s.get("name") not in ("_Default", "_Required") and not s.get("disabled")]
        if not custom:
            emit(ctx, CHECKS, "GCP-LOG-001", res, "GCP::Project", "global", "Only the built-in log sinks exist.", "")
        else:
            passed(ctx, "GCP-LOG-001", res)


# ---------------------------------------------------------------- VPC + Compute Engine
def run_compute_network(sess, ctx: ScanContext) -> None:
    p = sess.project_id
    res = f"projects/{p}"
    ctx.set_current("VPC firewall")
    fws = _pages(sess, ctx, "GCP-NET-001", res, f"{CE}/projects/{p}/global/firewalls", "items")
    if _ok(fws):
        for fw in fws:
            rid = fw.get("selfLink") or f"{res}/firewalls/{fw.get('name')}"
            if fw.get("disabled") or fw.get("direction", "INGRESS") != "INGRESS" or not fw.get("allowed"):
                continue
            if not set(fw.get("sourceRanges", [])) & {"0.0.0.0/0", "::/0"}:
                passed(ctx, "GCP-NET-001", rid)
                continue
            exposed, every = _ports_hit(fw.get("allowed", []))
            if not exposed and not every:
                passed(ctx, "GCP-NET-001", rid)
                continue
            db = any(int(e.split("/")[0]) in DB_PORTS for e in exposed)
            targeted = bool(fw.get("targetTags") or fw.get("targetServiceAccounts"))
            emit(ctx, CHECKS, "GCP-NET-001", rid, "GCP::Compute::Firewall", "global",
                 f"Firewall rule '{fw.get('name')}' on {fw.get('network', '').rsplit('/', 1)[-1]} allows "
                 f"{'all ports' if every else ', '.join(exposed)} from 0.0.0.0/0.",
                 "Applies to all instances in the network." if not targeted else
                 f"Applies to instances with tags {fw.get('targetTags')} / accounts {fw.get('targetServiceAccounts')}.",
                 {"allowed": fw.get("allowed"), "sourceRanges": fw.get("sourceRanges"), "priority": fw.get("priority")},
                 severity=S.CRITICAL if (every or db) else S.HIGH)
    nets = _pages(sess, ctx, "GCP-NET-002", res, f"{CE}/projects/{p}/global/networks", "items")
    if _ok(nets):
        if any(n.get("name") == "default" for n in nets):
            emit(ctx, CHECKS, "GCP-NET-002", f"{res}/networks/default", "GCP::Compute::Network", "global",
                 "The project still has the default network.", "")
        else:
            passed(ctx, "GCP-NET-002", res)
    sub_items = _pages_aggregated(sess, ctx, "GCP-NET-003", res, f"{CE}/projects/{p}/aggregated/subnetworks", "subnetworks")
    if _ok(sub_items):
        for s in sub_items:
            if s.get("purpose", "PRIVATE") not in ("PRIVATE", "PRIVATE_RFC_1918"):
                continue
            rid = s.get("selfLink", s.get("name"))
            if not (s.get("logConfig") or {}).get("enable") and not s.get("enableFlowLogs"):
                emit(ctx, CHECKS, "GCP-NET-003", rid, "GCP::Compute::Subnetwork", s.get("region", "").rsplit("/", 1)[-1],
                     f"Subnet '{s.get('name')}' has flow logs disabled.", "")
            else:
                passed(ctx, "GCP-NET-003", rid)
    ctx.set_current("Compute Engine")
    proj = _get(sess, ctx, "GCP-CE-003", res, f"{CE}/projects/{p}")
    proj_meta = {}
    if _ok(proj):
        proj_meta = {i.get("key"): str(i.get("value", "")).lower()
                     for i in (proj.get("commonInstanceMetadata") or {}).get("items", [])}
        if proj_meta.get("enable-oslogin") != "true":
            emit(ctx, CHECKS, "GCP-CE-003", res, "GCP::Project", "global",
                 "enable-oslogin is not TRUE in project metadata.", "Individual instances may still set it.")
        else:
            passed(ctx, "GCP-CE-003", res)
    insts = _pages_aggregated(sess, ctx, "GCP-CE-001", res, f"{CE}/projects/{p}/aggregated/instances", "instances")
    if not _ok(insts):
        return
    for i in insts:
        rid = i.get("selfLink", i.get("name"))
        zone = i.get("zone", "").rsplit("/", 1)[-1]
        meta = {x.get("key"): str(x.get("value", "")).lower() for x in (i.get("metadata") or {}).get("items", [])}
        nat = [ac.get("natIP") for ni in i.get("networkInterfaces", []) for ac in ni.get("accessConfigs", []) if ac.get("natIP")]
        ctx.add_asset(AssetRecord("GCP::Compute::Instance", rid, i.get("name", rid), zone, "public" if nat else "private",
                                  {"external_ips": nat, "status": i.get("status")}))
        with ctx.evaluate(rid, "GCP-CE-001", "GCP-CE-002", "GCP-CE-004", "GCP-CE-005"):
            for sa in i.get("serviceAccounts", []):
                if sa.get("email", "").endswith("-compute@developer.gserviceaccount.com") and \
                        "https://www.googleapis.com/auth/cloud-platform" in sa.get("scopes", []):
                    emit(ctx, CHECKS, "GCP-CE-001", rid, "GCP::Compute::Instance", zone,
                         f"Instance '{i.get('name')}' uses the default compute service account with the cloud-platform scope.",
                         f"External IPs: {nat or 'none'}.", {"service_account": sa.get("email")},
                         severity=S.HIGH if nat else S.MEDIUM)
            if meta.get("serial-port-enable") in ("true", "1") or (
                    "serial-port-enable" not in meta and proj_meta.get("serial-port-enable") in ("true", "1")):
                emit(ctx, CHECKS, "GCP-CE-002", rid, "GCP::Compute::Instance", zone,
                     f"Instance '{i.get('name')}' has serial port access enabled.", "")
            if nat and not (i.get("shieldedInstanceConfig") or {}).get("enableSecureBoot"):
                emit(ctx, CHECKS, "GCP-CE-004", rid, "GCP::Compute::Instance", zone,
                     f"Instance '{i.get('name')}' has external IP {nat[0]} and secure boot off.", "", {"external_ips": nat})
            if i.get("canIpForward"):
                emit(ctx, CHECKS, "GCP-CE-005", rid, "GCP::Compute::Instance", zone,
                     f"Instance '{i.get('name')}' has IP forwarding enabled.", "")


def _pages_aggregated(sess, ctx, check, res, url, inner) -> Any:
    out: list = []
    token = None
    while True:
        data = _get(sess, ctx, check, res, url + (f"?pageToken={token}" if token else ""))
        if data is UNKNOWN:
            return UNKNOWN
        if data is None:
            return out
        for v in (data.get("items") or {}).values():
            out += (v or {}).get(inner, [])
        token = data.get("nextPageToken")
        if not token or len(out) >= MAX:
            if token:
                ctx.record(check, res, "skipped", f"stopped after {MAX} items")
            return out[:MAX]


# ---------------------------------------------------------------- Cloud SQL
def run_cloudsql(sess, ctx: ScanContext) -> None:
    p = sess.project_id
    res = f"projects/{p}"
    ctx.set_current("Cloud SQL")
    insts = _pages(sess, ctx, "GCP-SQL-001", res, f"{SQL}/projects/{p}/instances", "items")
    if not _ok(insts):
        return
    for i in insts:
        rid = i.get("selfLink") or f"{res}/instances/{i.get('name')}"
        st = i.get("settings") or {}
        ipc = st.get("ipConfiguration") or {}
        public = ipc.get("ipv4Enabled", False)
        ctx.add_asset(AssetRecord("GCP::SQL::Instance", rid, i.get("name", rid), i.get("region", ""),
                                  "public" if public else "private", {"version": i.get("databaseVersion")}))
        nets = [n.get("value") for n in ipc.get("authorizedNetworks", [])]
        if public and ({"0.0.0.0/0", "::/0"} & set(nets)):
            emit(ctx, CHECKS, "GCP-SQL-001", rid, "GCP::SQL::Instance", i.get("region", ""),
                 f"Instance '{i.get('name')}' has a public IP and authorises 0.0.0.0/0.", "", {"authorizedNetworks": nets})
        else:
            passed(ctx, "GCP-SQL-001", rid)
        with ctx.evaluate(rid, "GCP-SQL-002", "GCP-SQL-003"):
            mode = ipc.get("sslMode")
            if public and (mode in (None, "ALLOW_UNENCRYPTED_AND_ENCRYPTED", "SSL_MODE_UNSPECIFIED")) and not ipc.get("requireSsl"):
                emit(ctx, CHECKS, "GCP-SQL-002", rid, "GCP::SQL::Instance", i.get("region", ""),
                     f"Instance '{i.get('name')}' accepts unencrypted connections.", "", {"sslMode": mode})
            if not (st.get("backupConfiguration") or {}).get("enabled") and i.get("instanceType") != "READ_REPLICA_INSTANCE":
                emit(ctx, CHECKS, "GCP-SQL-003", rid, "GCP::SQL::Instance", i.get("region", ""),
                     f"Instance '{i.get('name')}' has automated backups off.", "")


# ---------------------------------------------------------------- Cloud KMS
def run_kms(sess, ctx: ScanContext) -> None:
    p = sess.project_id
    res = f"projects/{p}"
    ctx.set_current("Cloud KMS")
    locs = _pages(sess, ctx, "GCP-KMS-001", res, f"{KMS}/projects/{p}/locations", "locations")
    if not _ok(locs):
        return
    for loc in locs:
        lid = loc.get("locationId")
        rings = _pages(sess, ctx, "GCP-KMS-001", f"{res}/locations/{lid}", f"{KMS}/projects/{p}/locations/{lid}/keyRings",
                       "keyRings")
        if not _ok(rings):
            continue
        for r in rings:
            keys = _pages(sess, ctx, "GCP-KMS-001", r["name"], f"{KMS}/{r['name']}/cryptoKeys", "cryptoKeys")
            if not _ok(keys):
                continue
            for k in keys:
                kid = k["name"]
                if k.get("purpose", "ENCRYPT_DECRYPT") == "ENCRYPT_DECRYPT" and (k.get("primary") or {}).get("state") != "DESTROYED":
                    period = k.get("rotationPeriod")
                    secs = int(str(period).rstrip("s").split(".")[0]) if period else None
                    if secs is None or secs > 90 * 86400:
                        emit(ctx, CHECKS, "GCP-KMS-001", kid, "GCP::KMS::CryptoKey", lid,
                             f"Key {kid.rsplit('/', 1)[-1]} rotation period is {f'{secs // 86400} days' if secs else 'not set'}.",
                             "", {"rotationPeriod": period})
                    else:
                        passed(ctx, "GCP-KMS-001", kid)
                pol = _get(sess, ctx, "GCP-KMS-002", kid, f"{KMS}/{kid}:getIamPolicy")
                if _ok(pol):
                    pub = [{"role": b.get("role"), "member": m} for b in pol.get("bindings", [])
                           for m in b.get("members", []) if m in PUBLIC]
                    if pub:
                        emit(ctx, CHECKS, "GCP-KMS-002", kid, "GCP::KMS::CryptoKey", lid,
                             f"Key {kid.rsplit('/', 1)[-1]} grants roles to public members.", "", {"bindings": pub})
                    else:
                        passed(ctx, "GCP-KMS-002", kid)


# ---------------------------------------------------------------- GKE
def run_gke(sess, ctx: ScanContext) -> None:
    p = sess.project_id
    res = f"projects/{p}"
    ctx.set_current("GKE")
    data = _get(sess, ctx, "GCP-GKE-001", res, f"{GKE}/projects/{p}/locations/-/clusters")
    if not _ok(data):
        return
    for c in data.get("clusters", []):
        rid = c.get("selfLink") or f"{res}/clusters/{c.get('name')}"
        loc = c.get("location", "")
        priv = c.get("privateClusterConfig") or {}
        man = c.get("masterAuthorizedNetworksConfig") or {}
        open_cidrs = [b.get("cidrBlock") for b in man.get("cidrBlocks", []) if b.get("cidrBlock") in ("0.0.0.0/0", "::/0")]
        public_ep = not priv.get("enablePrivateEndpoint")
        ctx.add_asset(AssetRecord("GCP::GKE::Cluster", rid, c.get("name", rid), loc, "public" if public_ep else "private",
                                  {"version": c.get("currentMasterVersion")}))
        if public_ep and (not man.get("enabled") or open_cidrs):
            emit(ctx, CHECKS, "GCP-GKE-001", rid, "GCP::GKE::Cluster", loc,
                 f"Cluster '{c.get('name')}' has a public endpoint without restrictive authorised networks.",
                 "", {"authorizedNetworks": man.get("enabled", False), "open_cidrs": open_cidrs})
        else:
            passed(ctx, "GCP-GKE-001", rid)
        with ctx.evaluate(rid, "GCP-GKE-002", "GCP-GKE-003", "GCP-GKE-004"):
            if (c.get("legacyAbac") or {}).get("enabled"):
                emit(ctx, CHECKS, "GCP-GKE-002", rid, "GCP::GKE::Cluster", loc, f"Cluster '{c.get('name')}' has legacy ABAC on.", "")
            if not (c.get("workloadIdentityConfig") or {}).get("workloadPool"):
                emit(ctx, CHECKS, "GCP-GKE-004", rid, "GCP::GKE::Cluster", loc,
                     f"Cluster '{c.get('name')}' does not use Workload Identity.", "")
            for np in c.get("nodePools", []):
                sa = (np.get("config") or {}).get("serviceAccount", "default")
                if sa == "default" or sa.endswith("-compute@developer.gserviceaccount.com"):
                    emit(ctx, CHECKS, "GCP-GKE-003", rid, "GCP::GKE::Cluster", loc,
                         f"Node pool '{np.get('name')}' in '{c.get('name')}' uses the default compute service account.",
                         "", {"node_pool": np.get("name")}, dedup=np.get("name", ""))
