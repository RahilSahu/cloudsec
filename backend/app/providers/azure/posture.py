"""Azure checks beyond Blob Storage: RBAC and Entra ID, network exposure, Key
Vault, virtual machines and disks, SQL and open-source databases, App Service,
Defender for Cloud and the activity log.

Everything is a read-only ARM or Microsoft Graph GET. Nothing here reads
Key Vault secrets, keys or certificates (that needs data-plane roles the
scanner never asks for), storage account keys, or database contents.
"""
from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, Callable

from ...core.checkspec import CheckSpec, emit, passed
from ...core.plugin import AssetRecord, ScanContext, Severity as S, Validation as V
from .session import AzureSession

UNKNOWN = object()
OWNER = "8e3af657-a8ff-443c-a75c-2fe8c4bcb635"
CONTRIBUTOR = "b24988ac-6180-42a0-ab88-20f7382dd24c"
UAA = "18d7d88d-d35e-4fb5-a5c3-7773c20a72d9"
RBAC_ADMIN = "f58310d9-a9f6-439a-9e8d-f62e7b41a168"
PRIV_ROLES = {OWNER: "Owner", CONTRIBUTOR: "Contributor", UAA: "User Access Administrator",
              RBAC_ADMIN: "Role Based Access Control Administrator"}
GLOBAL_ADMIN = "62e90394-69f5-4237-9190-012177145e10"
PRIV_DIR_ROLES = {GLOBAL_ADMIN: "Global Administrator", "e8611ab8-c189-46e8-94e1-60213ab1f814": "Privileged Role Administrator",
                  "fe930be7-5e62-47db-91af-98c3a49a38b1": "User Administrator",
                  "9b895d92-2cd3-44c7-9d02-a6ac2d5ea5c3": "Application Administrator",
                  "158c047a-c907-4556-b7ef-446551a6b5f7": "Cloud Application Administrator",
                  "7be44c8a-adaf-4e2a-84d6-ab2649e08a13": "Privileged Authentication Administrator",
                  "194ae4cb-b126-40b2-bd5b-6091b380977d": "Security Administrator",
                  "29232cdf-9323-42fd-ade2-1d097af3e4de": "Exchange Administrator"}
GRAPH_APP_ID = "00000003-0000-0000-c000-000000000000"
DANGEROUS_GRAPH_ROLES = {"RoleManagement.ReadWrite.Directory", "AppRoleAssignment.ReadWrite.All",
                         "Application.ReadWrite.All", "Directory.ReadWrite.All", "User.ReadWrite.All",
                         "Group.ReadWrite.All", "GroupMember.ReadWrite.All", "Mail.ReadWrite", "Mail.Send",
                         "Files.ReadWrite.All", "Sites.FullControl.All", "Policy.ReadWrite.ConditionalAccess",
                         "UserAuthenticationMethod.ReadWrite.All", "PrivilegedAccess.ReadWrite.AzureAD"}
MGMT_PORTS = {22: "SSH", 3389: "RDP", 23: "Telnet", 21: "FTP", 445: "SMB", 5985: "WinRM", 5986: "WinRM-HTTPS",
              5900: "VNC", 2375: "Docker API", 6443: "Kubernetes API"}
DB_PORTS = {1433: "MSSQL", 3306: "MySQL", 5432: "PostgreSQL", 27017: "MongoDB", 6379: "Redis", 9200: "Elasticsearch",
            1521: "Oracle", 11211: "Memcached"}
ANY_SRC = {"*", "internet", "0.0.0.0/0", "any", "::/0", "0.0.0.0"}
DEFENDER_PLANS = ("VirtualMachines", "SqlServers", "SqlServerVirtualMachines", "AppServices", "StorageAccounts",
                  "KeyVaults", "Arm", "Containers", "OpenSourceRelationalDatabases", "CosmosDbs")


def _ref(path: str) -> tuple[str, ...]:
    return (f"https://learn.microsoft.com/{path}",)


def C(title, sev, val, cat, cwe, impact, fix, ref) -> CheckSpec:
    return CheckSpec(title, sev, val, cat, cwe, impact, fix, _ref(ref))


CHECKS: dict[str, CheckSpec] = {
    "AZ-IAM-001": C("Too many Owners on the subscription", S.MEDIUM, V.CONFIRMED, "identity", "CWE-250",
                    "Each Owner can change anything, including who has access; more Owners means more accounts to phish.",
                    "Keep three or fewer Owners; use Privileged Identity Management for just-in-time elevation.",
                    "azure/role-based-access-control/best-practices"),
    "AZ-IAM-002": C("Service principal or managed identity has a privileged role on the subscription", S.HIGH,
                    V.CONFIRMED, "identity", "CWE-250",
                    "A leaked app secret or a compromised workload gets write or access-management rights across the subscription.",
                    "Scope the role to the resource groups the workload needs and use the narrowest built-in role.",
                    "azure/role-based-access-control/best-practices"),
    "AZ-IAM-003": C("Custom role grants all actions", S.HIGH, V.CONFIRMED, "identity", "CWE-732",
                    "The custom role is effectively Owner and escapes reviews that look only at built-in roles.",
                    "Replace '*' with the specific actions needed, or use a built-in role.",
                    "azure/role-based-access-control/custom-roles"),
    "AZ-IAM-004": C("Classic subscription administrators exist", S.MEDIUM, V.CONFIRMED, "identity", "CWE-250",
                    "Co-administrators have Owner-equivalent rights outside Azure RBAC and are often forgotten.",
                    "Remove classic co-administrators and grant RBAC roles instead.",
                    "azure/role-based-access-control/classic-administrators"),
    "AZ-IAM-005": C("User Access Administrator assigned on the subscription", S.HIGH, V.CONFIRMED, "identity", "CWE-269",
                    "The holder can grant themselves or anyone else Owner.",
                    "Remove standing User Access Administrator assignments; use PIM with approval.",
                    "azure/role-based-access-control/elevate-access-global-admin"),
    "AZ-ENT-001": C("Number of Global Administrators is outside the recommended range", S.MEDIUM, V.CONFIRMED,
                    "identity", "CWE-250", "Too many Global Administrators widen the blast radius of one phished account; fewer than two risks lock-out.",
                    "Keep between two and four Global Administrators, with phishing-resistant MFA.",
                    "entra/identity/role-based-access-control/best-practices"),
    "AZ-ENT-002": C("MFA is not enforced by security defaults or Conditional Access", S.HIGH, V.CONFIRMED, "identity",
                    "CWE-308", "A stolen password alone signs in to the tenant.",
                    "Turn on security defaults, or create a Conditional Access policy requiring MFA for all users.",
                    "entra/fundamentals/security-defaults"),
    "AZ-ENT-003": C("Users have no MFA method registered", S.HIGH, V.CONFIRMED, "identity", "CWE-308",
                    "These users can be phished with a password alone, or an attacker can register MFA for them first.",
                    "Require MFA registration and enforce MFA for all users.",
                    "entra/identity/authentication/howto-authentication-methods-activity"),
    "AZ-ENT-004": C("Application has a long-lived or expired client secret", S.MEDIUM, V.CONFIRMED, "identity",
                    "CWE-324", "Long-lived secrets are more likely to have leaked and stay valid for years.",
                    "Use certificates or federated credentials; keep secret lifetime to 12 months or less and remove expired ones.",
                    "entra/identity-platform/security-best-practices-for-app-registration"),
    "AZ-ENT-005": C("Application has high-privilege Microsoft Graph permissions", S.HIGH, V.CONFIRMED, "identity",
                    "CWE-250", "Whoever controls the app's credentials can take over the tenant or read all mail and files.",
                    "Remove the permission or replace it with a narrower one; protect the app's credentials.",
                    "graph/permissions-overview"),
    "AZ-ENT-006": C("Guest user holds a privileged directory role", S.HIGH, V.CONFIRMED, "identity", "CWE-250",
                    "An account managed by another organisation has administrative rights in your tenant.",
                    "Remove the role from the guest, or create a member account under your control.",
                    "entra/identity/role-based-access-control/best-practices"),
    "AZ-ENT-007": C("Tenant lets any user register applications or invite guests", S.LOW, V.CONFIRMED, "identity",
                    "CWE-284", "Users can create app identities or invite outsiders without review.",
                    "Set 'Users can register applications' to No and limit guest invitations to admins.",
                    "entra/identity/role-based-access-control/delegate-app-roles"),
    "AZ-NET-001": C("NSG allows internet access to management or database ports", S.HIGH, V.POTENTIAL, "network",
                    "CWE-284", "Services are reachable by internet-wide scanners and brute-force attacks.",
                    "Restrict the source to known ranges; use Azure Bastion or just-in-time VM access instead of open SSH/RDP.",
                    "azure/virtual-network/network-security-groups-overview"),
    "AZ-NET-002": C("NSG traffic is not covered by flow logs", S.LOW, V.CONFIRMED, "logging", "CWE-778",
                    "Network traffic cannot be investigated after an incident.",
                    "Enable virtual network flow logs (or NSG flow logs) with Traffic Analytics.",
                    "azure/network-watcher/vnet-flow-logs-overview"),
    "AZ-NET-003": C("Public IP on a network interface with no NSG", S.HIGH, V.POTENTIAL, "network", "CWE-284",
                    "Every listening port on the machine is reachable from the internet.",
                    "Attach an NSG to the NIC or its subnet that allows only the ports needed.",
                    "azure/virtual-network/network-security-groups-overview"),
    "AZ-KV-001": C("Key Vault soft delete is disabled", S.MEDIUM, V.CONFIRMED, "secrets", "CWE-693",
                   "Deleted keys and secrets cannot be recovered.", "Enable soft delete (it cannot be turned off afterwards).",
                   "azure/key-vault/general/soft-delete-overview"),
    "AZ-KV-002": C("Key Vault purge protection is disabled", S.MEDIUM, V.CONFIRMED, "secrets", "CWE-693",
                   "An attacker or mistake can permanently purge keys, making encrypted data unrecoverable.",
                   "Enable purge protection.", "azure/key-vault/general/soft-delete-overview"),
    "AZ-KV-003": C("Key Vault accepts connections from all networks", S.MEDIUM, V.CONFIRMED, "network", "CWE-284",
                   "Stolen credentials can be used against the vault from anywhere.",
                   "Disable public network access or set the firewall default action to Deny with private endpoints.",
                   "azure/key-vault/general/network-security"),
    "AZ-KV-004": C("Key Vault uses access policies instead of Azure RBAC", S.LOW, V.CONFIRMED, "identity", "CWE-284",
                   "Access policies are all-or-nothing per object type and are not covered by PIM or RBAC reviews.",
                   "Switch the vault to the Azure RBAC permission model.",
                   "azure/key-vault/general/rbac-migration"),
    "AZ-KV-005": C("Key Vault access policy grants full or purge permissions", S.MEDIUM, V.CONFIRMED, "identity",
                   "CWE-250", "The principal can read every secret and permanently delete keys.",
                   "Grant only the permissions each principal needs; avoid 'all' and 'purge'.",
                   "azure/key-vault/general/assign-access-policy"),
    "AZ-KV-006": C("Key Vault audit logging is not enabled", S.LOW, V.CONFIRMED, "logging", "CWE-778",
                   "Reads of secrets and keys are not recorded.",
                   "Send the AuditEvent log category to a Log Analytics workspace or storage account.",
                   "azure/key-vault/general/logging"),
    "AZ-VM-001": C("Linux VM allows password authentication", S.MEDIUM, V.CONFIRMED, "compute", "CWE-521",
                   "SSH passwords can be brute-forced or reused from other breaches.",
                   "Disable password authentication and use SSH keys or Entra ID login.",
                   "azure/virtual-machines/linux/create-ssh-keys-detailed"),
    "AZ-VM-002": C("VM managed identity has a privileged role on the subscription", S.HIGH, V.CONFIRMED, "identity",
                   "CWE-250", "Code running on the VM (or an SSRF to the metadata endpoint) gets subscription-wide control.",
                   "Scope the identity's role to the resources the VM needs.",
                   "entra/identity/managed-identities-azure-resources/managed-identity-best-practice-recommendations"),
    "AZ-VM-003": C("Managed disk can be exported from any network", S.MEDIUM, V.CONFIRMED, "storage", "CWE-200",
                   "Anyone who obtains a disk SAS URL can download the full disk from the internet.",
                   "Set networkAccessPolicy to DenyAll or AllowPrivate and disable public network access.",
                   "azure/virtual-machines/disks-enable-private-links-for-import-export-portal"),
    "AZ-VM-004": C("VM encryption at host is not enabled", S.LOW, V.CONFIRMED, "encryption", "CWE-311",
                   "Temp disks and disk caches are not encrypted end to end.",
                   "Enable encryption at host on the VM.", "azure/virtual-machines/disk-encryption"),
    "AZ-SQL-001": C("SQL server firewall allows the whole internet", S.CRITICAL, V.POTENTIAL, "database", "CWE-284",
                    "The database listener is reachable from any IP address.",
                    "Remove the rule; use private endpoints or specific client ranges.",
                    "azure/azure-sql/database/firewall-configure"),
    "AZ-SQL-002": C("SQL server allows access from all Azure services", S.MEDIUM, V.CONFIRMED, "database", "CWE-284",
                    "Any resource in any Azure tenant can reach the server; only the login protects it.",
                    "Remove the 0.0.0.0 rule ('Allow Azure services') and use private endpoints or VNet rules.",
                    "azure/azure-sql/database/firewall-configure"),
    "AZ-SQL-003": C("SQL server auditing is disabled", S.MEDIUM, V.CONFIRMED, "logging", "CWE-778",
                    "Database access and changes are not recorded.", "Enable server-level auditing.",
                    "azure/azure-sql/database/auditing-overview"),
    "AZ-SQL-004": C("SQL database transparent data encryption is disabled", S.MEDIUM, V.CONFIRMED, "encryption",
                    "CWE-311", "Database files and backups are stored unencrypted.", "Enable TDE.",
                    "azure/azure-sql/database/transparent-data-encryption-tde-overview"),
    "AZ-SQL-005": C("SQL server has no Entra ID administrator", S.LOW, V.CONFIRMED, "identity", "CWE-287",
                    "Only SQL logins exist, which bypass Entra MFA and Conditional Access.",
                    "Set an Entra ID administrator and prefer Entra-only authentication.",
                    "azure/azure-sql/database/authentication-aad-configure"),
    "AZ-SQL-006": C("SQL server allows TLS below 1.2", S.MEDIUM, V.CONFIRMED, "encryption", "CWE-327",
                    "Clients can connect with obsolete TLS versions.", "Set minimalTlsVersion to 1.2.",
                    "azure/azure-sql/database/connectivity-settings"),
    "AZ-DB-001": C("PostgreSQL/MySQL flexible server firewall allows the whole internet", S.CRITICAL, V.POTENTIAL,
                   "database", "CWE-284", "The database listener is reachable from any IP address.",
                   "Remove the rule; use private access (VNet integration) or specific ranges.",
                   "azure/postgresql/flexible-server/concepts-firewall-rules"),
    "AZ-APP-001": C("App Service accepts plain HTTP", S.MEDIUM, V.CONFIRMED, "network", "CWE-319",
                    "Users can reach the app without TLS.", "Turn on HTTPS Only.",
                    "azure/app-service/configure-ssl-bindings#enforce-https"),
    "AZ-APP-002": C("App Service allows TLS below 1.2", S.MEDIUM, V.CONFIRMED, "encryption", "CWE-327",
                    "Clients can negotiate obsolete TLS versions.", "Set the minimum TLS version to 1.2.",
                    "azure/app-service/configure-ssl-bindings#enforce-tls-versions"),
    "AZ-APP-003": C("App Service allows FTP (unencrypted) deployment", S.MEDIUM, V.CONFIRMED, "network", "CWE-319",
                    "Deployment credentials and code can travel in clear text.", "Set FTP state to FtpsOnly or Disabled.",
                    "azure/app-service/deploy-ftp"),
    "AZ-APP-004": C("App Service remote debugging is enabled", S.MEDIUM, V.CONFIRMED, "compute", "CWE-489",
                    "Remote debugging opens extra ports and is meant only for short sessions.", "Turn off remote debugging.",
                    "azure/app-service/configure-common"),
    "AZ-DEF-001": C("Defender for Cloud plans are on the free tier", S.MEDIUM, V.CONFIRMED, "detection", "CWE-778",
                    "Threat detection for these resource types is off.", "Enable the Defender plans for the resource types you use.",
                    "azure/defender-for-cloud/enable-enhanced-security"),
    "AZ-DEF-002": C("No security contact for Defender for Cloud alerts", S.LOW, V.CONFIRMED, "detection", "CWE-778",
                    "High-severity alerts are not emailed to anyone.", "Set a security contact email and turn on alert notifications.",
                    "azure/defender-for-cloud/configure-email-notifications"),
    "AZ-LOG-001": C("Subscription activity log is not exported", S.MEDIUM, V.CONFIRMED, "logging", "CWE-778",
                    "Control-plane events are kept only 90 days and cannot be queried with other logs.",
                    "Create a subscription diagnostic setting sending the activity log to Log Analytics or storage.",
                    "azure/azure-monitor/essentials/activity-log"),
}


# ---------------------------------------------------------------- helpers
def _get(ctx: ScanContext, check: str, res: str, fn: Callable, *a, missing_ok: bool = False, **kw) -> Any:
    ctx.check_cancel()
    ctx.throttle()
    try:
        return fn(*a, **kw)
    except Exception as exc:  # noqa: BLE001
        code = getattr(exc, "status_code", None) or getattr(getattr(exc, "response", None), "status_code", None)
        if missing_ok and code == 404:
            return None
        msg = "permission denied (403)" if code == 403 else (
            "not authorised (401)" if code == 401 else f"API error ({code or type(exc).__name__})")
        ctx.record(check, res, "error", msg)
        return UNKNOWN


def _ok(v) -> bool:
    return v is not UNKNOWN and v is not None


def _props(o: dict) -> dict:
    return o.get("properties") or {}


def _sub_scope(scope: str, sub: str) -> bool:
    s = (scope or "").lower().rstrip("/")
    return s in ("", "/", f"/subscriptions/{sub}") or s.startswith("/providers/microsoft.management/managementgroups")


def _role_id(rd: str) -> str:
    return (rd or "").rstrip("/").rsplit("/", 1)[-1].lower()


def _ports(rule: dict) -> list[tuple[int, int]]:
    out = []
    raw = [rule.get("destinationPortRange")] + list(rule.get("destinationPortRanges") or [])
    for r in raw:
        if not r:
            continue
        r = str(r)
        if r == "*":
            out.append((0, 65535))
        elif "-" in r:
            a, b = r.split("-", 1)
            if a.isdigit() and b.isdigit():
                out.append((int(a), int(b)))
        elif r.isdigit():
            out.append((int(r), int(r)))
    return out


def _sources(rule: dict) -> set[str]:
    return {str(x).lower() for x in [rule.get("sourceAddressPrefix")] + list(rule.get("sourceAddressPrefixes") or []) if x}


def nsg_open_ports(rules: list[dict]) -> tuple[list[str], bool]:
    """Sensitive ports (and whether all ports are) open from the internet, honouring
    rule priority: for each port the lowest-priority-number inbound rule from an
    internet source decides."""
    inbound = sorted((_props(r) | {"name": r.get("name")} for r in rules if _props(r).get("direction") == "Inbound"),
                     key=lambda p: p.get("priority", 65000))

    def decides(port: int) -> bool | None:
        for p in inbound:
            if str(p.get("protocol", "*")).lower() not in ("*", "tcp"):
                continue
            if not (_sources(p) & ANY_SRC):
                continue
            if any(lo <= port <= hi for lo, hi in _ports(p)):
                return p.get("access") == "Allow"
        return None
    exposed = [f"{port}/{name}" for port, name in {**MGMT_PORTS, **DB_PORTS}.items() if decides(port)]
    # "all ports": a spread of unrelated ports is allowed from the internet
    all_open = all(decides(port) for port in (1, 80, 8080, 40000, 65535))
    return exposed, all_open


# ---------------------------------------------------------------- RBAC + Entra ID
def run_identity(sess: AzureSession, ctx: ScanContext) -> None:
    sub = sess.subscription_id
    res = f"/subscriptions/{sub}"
    ctx.set_current("Azure RBAC")
    ras = _get(ctx, "AZ-IAM-001", res, sess.arm_list,
               f"/subscriptions/{sub}/providers/Microsoft.Authorization/roleAssignments", "2022-04-01")
    if _ok(ras):
        owners, priv_apps, uaa = [], [], []
        for ra in ras:
            p = _props(ra)
            rid = _role_id(p.get("roleDefinitionId"))
            if rid not in PRIV_ROLES or not _sub_scope(p.get("scope"), sub):
                continue
            who = {"principalId": p.get("principalId"), "principalType": p.get("principalType"),
                   "role": PRIV_ROLES[rid], "scope": p.get("scope")}
            if rid == OWNER:
                owners.append(who)
            if rid in (UAA, RBAC_ADMIN):
                uaa.append(who)
            if p.get("principalType") == "ServicePrincipal":
                priv_apps.append(who)
        if len(owners) > 3:
            emit(ctx, CHECKS, "AZ-IAM-001", res, "Azure::Subscription", "global",
                 f"{len(owners)} principals hold Owner at subscription (or higher) scope.",
                 "Includes assignments inherited from management groups.", {"owners": owners[:50]})
        else:
            passed(ctx, "AZ-IAM-001", res)
        for w in uaa:
            emit(ctx, CHECKS, "AZ-IAM-005", res, "Azure::Subscription", "global",
                 f"{w['principalType']} {w['principalId']} has {w['role']} at {w['scope']}.", "", w, dedup=w["principalId"] or "")
        if not uaa:
            passed(ctx, "AZ-IAM-005", res)
        for w in priv_apps:
            emit(ctx, CHECKS, "AZ-IAM-002", res, "Azure::Subscription", "global",
                 f"Service principal {w['principalId']} has {w['role']} at {w['scope']}.",
                 "Managed identities are service principals too; see AZ-VM-002 for those attached to VMs.", w,
                 dedup=f"{w['principalId']}:{w['role']}")
        if not priv_apps:
            passed(ctx, "AZ-IAM-002", res)
        ctx.azure_priv_principals = (getattr(ctx, "azure_priv_principals", None) or {}) | (
            {(_props(ra).get("principalId") or "").lower(): PRIV_ROLES[_role_id(_props(ra).get("roleDefinitionId"))]
             for ra in ras if _role_id(_props(ra).get("roleDefinitionId")) in PRIV_ROLES
             and _sub_scope(_props(ra).get("scope"), sub)})
    rds = _get(ctx, "AZ-IAM-003", res, sess.arm_list,
               f"/subscriptions/{sub}/providers/Microsoft.Authorization/roleDefinitions?$filter=type%20eq%20'CustomRole'",
               "2022-04-01")
    if _ok(rds):
        for rd in rds:
            p = _props(rd)
            if p.get("type") != "CustomRole":
                continue
            acts = [a for perm in p.get("permissions", []) for a in perm.get("actions", [])]
            if "*" in acts:
                emit(ctx, CHECKS, "AZ-IAM-003", rd.get("id", res), "Azure::RoleDefinition", "global",
                     f"Custom role '{p.get('roleName')}' allows '*'.", f"Assignable scopes: {p.get('assignableScopes')}",
                     {"actions": acts[:20], "notActions": [a for perm in p.get("permissions", []) for a in perm.get("notActions", [])][:20]})
            else:
                passed(ctx, "AZ-IAM-003", rd.get("id", res))
    ca = _get(ctx, "AZ-IAM-004", res, sess.arm_list,
              f"/subscriptions/{sub}/providers/Microsoft.Authorization/classicAdministrators", "2015-07-01")
    if _ok(ca):
        co = [_props(a).get("emailAddress") for a in ca if "CoAdministrator" in str(_props(a).get("role", ""))]
        if co:
            emit(ctx, CHECKS, "AZ-IAM-004", res, "Azure::Subscription", "global",
                 f"{len(co)} classic co-administrator(s) exist.", "", {"count": len(co)})
        else:
            passed(ctx, "AZ-IAM-004", res)


def run_entra(sess: AzureSession, ctx: ScanContext) -> None:
    tenant = f"tenant:{sess.tenant_id or 'unknown'}"
    ctx.set_current("Entra ID")
    roles = _get(ctx, "AZ-ENT-001", tenant, sess.graph_list, "/directoryRoles")
    if _ok(roles):
        guest_read_ok, guest_hits = True, 0
        for r in roles:
            tid = (r.get("roleTemplateId") or "").lower()
            if tid not in PRIV_DIR_ROLES:
                continue
            members = _get(ctx, "AZ-ENT-006", tenant, sess.graph_list,
                           f"/directoryRoles/{r['id']}/members?$select=id,displayName,userType,userPrincipalName")
            if not _ok(members):
                guest_read_ok = False
                continue
            if tid == GLOBAL_ADMIN:
                users = [m for m in members if m.get("@odata.type", "").endswith("user")]
                if len(users) > 4 or len(users) < 2:
                    emit(ctx, CHECKS, "AZ-ENT-001", tenant, "Entra::Tenant", "global",
                         f"The tenant has {len(users)} Global Administrator user(s).", "Recommended: 2 to 4.",
                         {"count": len(users)}, severity=S.MEDIUM if len(users) > 4 else S.LOW)
                else:
                    passed(ctx, "AZ-ENT-001", tenant)
            guests = [m for m in members if m.get("userType") == "Guest"]
            for g in guests:
                guest_hits += 1
                emit(ctx, CHECKS, "AZ-ENT-006", tenant, "Entra::Tenant", "global",
                     f"Guest '{g.get('displayName')}' holds {PRIV_DIR_ROLES[tid]}.", "",
                     {"role": PRIV_DIR_ROLES[tid], "user_id": g.get("id"), "user": g.get("userPrincipalName")},
                     dedup=f"{g.get('id')}:{tid}")
        if guest_read_ok and not guest_hits:
            passed(ctx, "AZ-ENT-006", tenant)
    sd = _get(ctx, "AZ-ENT-002", tenant, sess.graph_list, "/policies/identitySecurityDefaultsEnforcementPolicy")
    cap = _get(ctx, "AZ-ENT-002", tenant, sess.graph_list, "/identity/conditionalAccess/policies")
    if _ok(sd) and _ok(cap):
        mfa_all = [p.get("displayName") for p in cap if p.get("state") == "enabled"
                   and "mfa" in ((p.get("grantControls") or {}).get("builtInControls") or [])
                   and "All" in (((p.get("conditions") or {}).get("users") or {}).get("includeUsers") or [])]
        if not sd.get("isEnabled") and not mfa_all:
            emit(ctx, CHECKS, "AZ-ENT-002", tenant, "Entra::Tenant", "global",
                 "Security defaults are off and no enabled Conditional Access policy requires MFA for all users.",
                 f"{len(cap)} Conditional Access policies were read.", {"securityDefaults": False,
                                                                        "ca_policies": len(cap)})
        else:
            passed(ctx, "AZ-ENT-002", tenant)
    reg = _get(ctx, "AZ-ENT-003", tenant, sess.graph_list,
               "/reports/authenticationMethods/userRegistrationDetails?$filter=isMfaRegistered%20eq%20false")
    if _ok(reg):
        names = [u.get("userPrincipalName") for u in reg if u.get("userType", "member") != "guest"]
        if names:
            emit(ctx, CHECKS, "AZ-ENT-003", tenant, "Entra::Tenant", "global",
                 f"{len(names)} member user(s) have no MFA method registered.", "", {"users": names[:50], "count": len(names)})
        else:
            passed(ctx, "AZ-ENT-003", tenant)
    apps = _get(ctx, "AZ-ENT-004", tenant, sess.graph_list,
                "/applications?$select=id,appId,displayName,passwordCredentials")
    if _ok(apps):
        now = datetime.now(timezone.utc)
        for a in apps:
            bad = []
            for c in a.get("passwordCredentials") or []:
                try:
                    st = datetime.fromisoformat(c["startDateTime"].replace("Z", "+00:00"))
                    en = datetime.fromisoformat(c["endDateTime"].replace("Z", "+00:00"))
                except (KeyError, ValueError, AttributeError):
                    continue
                if (en - st).days > 730 or en < now:
                    bad.append({"hint": c.get("hint"), "end": c.get("endDateTime"),
                                "lifetime_days": (en - st).days, "expired": en < now})
            if bad:
                emit(ctx, CHECKS, "AZ-ENT-004", f"{tenant}:app:{a.get('appId')}", "Entra::Application", "global",
                     f"App '{a.get('displayName')}' has {len(bad)} client secret(s) that are expired or valid for over two years.",
                     "Secret values are never returned by Graph; only start and end dates were read.", {"secrets": bad})
            else:
                passed(ctx, "AZ-ENT-004", f"{tenant}:app:{a.get('appId')}")
    gsp = _get(ctx, "AZ-ENT-005", tenant, sess.graph_list,
               f"/servicePrincipals?$filter=appId%20eq%20'{GRAPH_APP_ID}'&$select=id,appRoles")
    if _ok(gsp) and gsp:
        role_names = {r["id"]: r.get("value") for r in gsp[0].get("appRoles", [])}
        granted = _get(ctx, "AZ-ENT-005", tenant, sess.graph_list, f"/servicePrincipals/{gsp[0]['id']}/appRoleAssignedTo")
        if _ok(granted):
            by_app: dict[str, list[str]] = {}
            names: dict[str, str] = {}
            for g in granted:
                v = role_names.get(g.get("appRoleId"))
                if v in DANGEROUS_GRAPH_ROLES:
                    by_app.setdefault(g.get("principalId"), []).append(v)
                    names[g.get("principalId")] = g.get("principalDisplayName")
            for pid, perms in by_app.items():
                emit(ctx, CHECKS, "AZ-ENT-005", f"{tenant}:sp:{pid}", "Entra::ServicePrincipal", "global",
                     f"'{names.get(pid)}' has Microsoft Graph application permission(s): {', '.join(sorted(perms))}.",
                     "Application permissions apply tenant-wide without a signed-in user.", {"permissions": sorted(perms)})
            if not by_app:
                passed(ctx, "AZ-ENT-005", tenant)
    ap = _get(ctx, "AZ-ENT-007", tenant, sess.graph_list, "/policies/authorizationPolicy")
    if _ok(ap):
        ap = ap[0] if isinstance(ap, list) and ap else ap
        perms = (ap or {}).get("defaultUserRolePermissions") or {}
        issues = []
        if perms.get("allowedToCreateApps"):
            issues.append("users can register applications")
        if (ap or {}).get("allowInvitesFrom") == "everyone":
            issues.append("anyone, including guests, can invite guests")
        if issues:
            emit(ctx, CHECKS, "AZ-ENT-007", tenant, "Entra::Tenant", "global", "; ".join(issues).capitalize() + ".",
                 "", {"allowedToCreateApps": perms.get("allowedToCreateApps"), "allowInvitesFrom": (ap or {}).get("allowInvitesFrom")})
        else:
            passed(ctx, "AZ-ENT-007", tenant)


# ---------------------------------------------------------------- network
def run_network(sess: AzureSession, ctx: ScanContext) -> None:
    sub = sess.subscription_id
    base = f"/subscriptions/{sub}/providers/Microsoft.Network"
    res = f"/subscriptions/{sub}"
    ctx.set_current("Azure network")
    nsgs = _get(ctx, "AZ-NET-001", res, sess.arm_list, f"{base}/networkSecurityGroups", "2023-09-01")
    vnets = _get(ctx, "AZ-NET-003", res, sess.arm_list, f"{base}/virtualNetworks", "2023-09-01")
    nics = _get(ctx, "AZ-NET-003", res, sess.arm_list, f"{base}/networkInterfaces", "2023-09-01")
    pips = _get(ctx, "AZ-NET-003", res, sess.arm_list, f"{base}/publicIPAddresses", "2023-09-01")
    if _ok(nsgs):
        for n in nsgs:
            p = _props(n)
            nid = n["id"]
            attached = len(p.get("networkInterfaces") or []) + len(p.get("subnets") or [])
            rules = (p.get("securityRules") or []) + (p.get("defaultSecurityRules") or [])
            exposed, all_open = nsg_open_ports(rules)
            ctx.add_asset(AssetRecord("Azure::Network::NSG", nid, n.get("name", nid), n.get("location", ""),
                                      "public" if exposed or all_open else "unknown", {"attachments": attached}))
            if exposed or all_open:
                db = any(int(e.split("/")[0]) in DB_PORTS for e in exposed)
                emit(ctx, CHECKS, "AZ-NET-001", nid, "Azure::Network::NSG", n.get("location", ""),
                     f"NSG '{n.get('name')}' allows {'all ports' if all_open else ', '.join(exposed)} from the internet.",
                     f"Attached to {attached} NIC(s)/subnet(s). Rules are evaluated by priority.",
                     {"exposed": exposed, "all_ports": all_open, "attachments": attached},
                     severity=(S.CRITICAL if (all_open or db) and attached else S.HIGH if attached else S.MEDIUM))
            else:
                passed(ctx, "AZ-NET-001", nid)
    # public IPs on NICs with no NSG on the NIC or its subnet
    if _ok(nics) and _ok(vnets):
        subnet_nsg = {s["id"].lower(): bool(_props(s).get("networkSecurityGroup"))
                      for v in vnets for s in _props(v).get("subnets", [])}
        pip_addr = {p["id"].lower(): _props(p).get("ipAddress") for p in (pips if _ok(pips) else [])}
        for nic in nics:
            p = _props(nic)
            for ipc in p.get("ipConfigurations", []):
                ip = _props(ipc)
                pub = (ip.get("publicIPAddress") or {}).get("id")
                if not pub:
                    continue
                sn = ((ip.get("subnet") or {}).get("id") or "").lower()
                if not p.get("networkSecurityGroup") and not subnet_nsg.get(sn, False):
                    emit(ctx, CHECKS, "AZ-NET-003", nic["id"], "Azure::Network::NIC", nic.get("location", ""),
                         f"NIC '{nic.get('name')}' has public IP {pip_addr.get(pub.lower()) or pub.rsplit('/', 1)[-1]} "
                         "and no NSG on the NIC or its subnet.", "", {"public_ip": pip_addr.get(pub.lower())})
                else:
                    passed(ctx, "AZ-NET-003", nic["id"])
    watchers = _get(ctx, "AZ-NET-002", res, sess.arm_list, f"{base}/networkWatchers", "2023-09-01")
    if _ok(watchers) and _ok(nsgs):
        targets: set[str] = set()
        complete = True
        for w in watchers:
            fl = _get(ctx, "AZ-NET-002", w["id"], sess.arm_list, f"{w['id']}/flowLogs", "2023-09-01")
            if not _ok(fl):
                complete = False
                continue
            targets |= {(_props(f).get("targetResourceId") or "").lower() for f in fl if _props(f).get("enabled")}
        if complete:
            for n in nsgs:
                vnets_of = {s["id"].lower().split("/subnets/")[0] for s in _props(n).get("subnets") or []}
                if n["id"].lower() not in targets and not (vnets_of & targets):
                    emit(ctx, CHECKS, "AZ-NET-002", n["id"], "Azure::Network::NSG", n.get("location", ""),
                         f"NSG '{n.get('name')}' is not covered by an NSG or virtual network flow log.", "")
                else:
                    passed(ctx, "AZ-NET-002", n["id"])


# ---------------------------------------------------------------- Key Vault
def run_keyvault(sess: AzureSession, ctx: ScanContext) -> None:
    sub = sess.subscription_id
    res = f"/subscriptions/{sub}"
    ctx.set_current("Key Vault")
    vaults = _get(ctx, "AZ-KV-001", res, sess.arm_list, f"/subscriptions/{sub}/providers/Microsoft.KeyVault/vaults",
                  "2023-07-01")
    if not _ok(vaults):
        return
    for v in vaults:
        vid, p, loc = v["id"], _props(v), v.get("location", "")
        name = v.get("name", vid)
        acl = p.get("networkAcls") or {}
        public = p.get("publicNetworkAccess", "Enabled") != "Disabled" and acl.get("defaultAction", "Allow") == "Allow"
        ctx.add_asset(AssetRecord("Azure::KeyVault::Vault", vid, name, loc, "public" if public else "restricted",
                                  {"rbac": p.get("enableRbacAuthorization")}))
        if p.get("enableSoftDelete") is False:
            emit(ctx, CHECKS, "AZ-KV-001", vid, "Azure::KeyVault::Vault", loc, f"Vault '{name}' has soft delete off.", "")
        else:
            passed(ctx, "AZ-KV-001", vid)
        if not p.get("enablePurgeProtection"):
            emit(ctx, CHECKS, "AZ-KV-002", vid, "Azure::KeyVault::Vault", loc, f"Vault '{name}' has purge protection off.", "")
        else:
            passed(ctx, "AZ-KV-002", vid)
        if public:
            emit(ctx, CHECKS, "AZ-KV-003", vid, "Azure::KeyVault::Vault", loc,
                 f"Vault '{name}' allows public network access with firewall default action Allow.", "",
                 {"publicNetworkAccess": p.get("publicNetworkAccess"), "defaultAction": acl.get("defaultAction", "Allow")})
        else:
            passed(ctx, "AZ-KV-003", vid)
        if not p.get("enableRbacAuthorization"):
            emit(ctx, CHECKS, "AZ-KV-004", vid, "Azure::KeyVault::Vault", loc, f"Vault '{name}' uses access policies.", "")
            broad = []
            for ap in p.get("accessPolicies") or []:
                perms = ap.get("permissions") or {}
                flat = {f"{k}:{x.lower()}" for k, xs in perms.items() for x in (xs or [])}
                hits = sorted(x for x in flat if x.endswith(":all") or x.endswith(":purge"))
                if hits:
                    broad.append({"objectId": ap.get("objectId"), "permissions": hits})
            if broad:
                emit(ctx, CHECKS, "AZ-KV-005", vid, "Azure::KeyVault::Vault", loc,
                     f"Vault '{name}' has {len(broad)} access policy(ies) with 'all' or 'purge' permissions.", "",
                     {"policies": broad[:20]})
            else:
                passed(ctx, "AZ-KV-005", vid)
        else:
            passed(ctx, "AZ-KV-004", vid)
            passed(ctx, "AZ-KV-005", vid)
        diag = _get(ctx, "AZ-KV-006", vid, sess.arm_list, f"{vid}/providers/Microsoft.Insights/diagnosticSettings",
                    "2021-05-01-preview")
        if _ok(diag):
            audit = any((lg.get("category") == "AuditEvent" or lg.get("categoryGroup") in ("audit", "allLogs"))
                        and lg.get("enabled") for d in diag for lg in _props(d).get("logs", []))
            if not audit:
                emit(ctx, CHECKS, "AZ-KV-006", vid, "Azure::KeyVault::Vault", loc, f"Vault '{name}' has no AuditEvent logging.", "")
            else:
                passed(ctx, "AZ-KV-006", vid)


# ---------------------------------------------------------------- VMs and disks
def run_compute(sess: AzureSession, ctx: ScanContext) -> None:
    sub = sess.subscription_id
    res = f"/subscriptions/{sub}"
    ctx.set_current("Virtual machines")
    priv = getattr(ctx, "azure_priv_principals", None)
    priv_ok = priv is not None
    if priv is None:
        ras = _get(ctx, "AZ-VM-002", res, sess.arm_list,
                   f"/subscriptions/{sub}/providers/Microsoft.Authorization/roleAssignments", "2022-04-01")
        priv = {} if not _ok(ras) else {
            (_props(r).get("principalId") or "").lower(): PRIV_ROLES[_role_id(_props(r).get("roleDefinitionId"))]
            for r in ras if _role_id(_props(r).get("roleDefinitionId")) in PRIV_ROLES and _sub_scope(_props(r).get("scope"), sub)}
        priv_ok = _ok(ras)
    vms = _get(ctx, "AZ-VM-001", res, sess.arm_list, f"/subscriptions/{sub}/providers/Microsoft.Compute/virtualMachines",
               "2024-03-01")
    if _ok(vms):
        for vm in vms:
            vid, p, loc = vm["id"], _props(vm), vm.get("location", "")
            ctx.add_asset(AssetRecord("Azure::Compute::VM", vid, vm.get("name", vid), loc, "unknown",
                                      {"size": (p.get("hardwareProfile") or {}).get("vmSize")}))
            lin = ((p.get("osProfile") or {}).get("linuxConfiguration")) or None
            if lin is not None:
                if not lin.get("disablePasswordAuthentication"):
                    emit(ctx, CHECKS, "AZ-VM-001", vid, "Azure::Compute::VM", loc,
                         f"VM '{vm.get('name')}' allows SSH password authentication.", "")
                else:
                    passed(ctx, "AZ-VM-001", vid)
            if not (p.get("securityProfile") or {}).get("encryptionAtHost"):
                emit(ctx, CHECKS, "AZ-VM-004", vid, "Azure::Compute::VM", loc,
                     f"VM '{vm.get('name')}' does not use encryption at host.",
                     "Managed disks are still encrypted at rest with platform keys.")
            else:
                passed(ctx, "AZ-VM-004", vid)
            pid = ((vm.get("identity") or {}).get("principalId") or "").lower()
            if pid and pid in priv:
                emit(ctx, CHECKS, "AZ-VM-002", vid, "Azure::Compute::VM", loc,
                     f"VM '{vm.get('name')}' has a system-assigned identity with {priv[pid]} on the subscription.", "",
                     {"role": priv[pid]})
            for uid, u in ((vm.get("identity") or {}).get("userAssignedIdentities") or {}).items():
                upid = (u.get("principalId") or "").lower()
                if upid in priv:
                    emit(ctx, CHECKS, "AZ-VM-002", vid, "Azure::Compute::VM", loc,
                         f"VM '{vm.get('name')}' uses identity {uid.rsplit('/', 1)[-1]} with {priv[upid]} on the subscription.",
                         "", {"role": priv[upid]}, dedup=uid)
            ids = [pid] + [(u.get("principalId") or "").lower()
                           for u in ((vm.get("identity") or {}).get("userAssignedIdentities") or {}).values()]
            if priv_ok and not any(i and i in priv for i in ids):
                passed(ctx, "AZ-VM-002", vid)
    disks = _get(ctx, "AZ-VM-003", res, sess.arm_list, f"/subscriptions/{sub}/providers/Microsoft.Compute/disks", "2023-10-02")
    if _ok(disks):
        for d in disks:
            p = _props(d)
            if p.get("networkAccessPolicy", "AllowAll") == "AllowAll" and p.get("publicNetworkAccess", "Enabled") != "Disabled":
                emit(ctx, CHECKS, "AZ-VM-003", d["id"], "Azure::Compute::Disk", d.get("location", ""),
                     f"Disk '{d.get('name')}' allows export (SAS) from any network.", "",
                     {"networkAccessPolicy": p.get("networkAccessPolicy", "AllowAll")})
            else:
                passed(ctx, "AZ-VM-003", d["id"])


# ---------------------------------------------------------------- databases
def run_databases(sess: AzureSession, ctx: ScanContext) -> None:
    sub = sess.subscription_id
    res = f"/subscriptions/{sub}"
    ctx.set_current("Azure SQL")
    servers = _get(ctx, "AZ-SQL-001", res, sess.arm_list, f"/subscriptions/{sub}/providers/Microsoft.Sql/servers",
                   "2023-05-01-preview")
    if _ok(servers):
        for s in servers:
            sid, p, loc, name = s["id"], _props(s), s.get("location", ""), s.get("name")
            ctx.add_asset(AssetRecord("Azure::Sql::Server", sid, name, loc,
                                      "public" if p.get("publicNetworkAccess", "Enabled") == "Enabled" else "private", {}))
            if p.get("minimalTlsVersion") in ("1.0", "1.1", "None", None) and p.get("publicNetworkAccess") != "Disabled":
                emit(ctx, CHECKS, "AZ-SQL-006", sid, "Azure::Sql::Server", loc,
                     f"Server '{name}' minimal TLS version is {p.get('minimalTlsVersion') or 'not set'}.", "")
            else:
                passed(ctx, "AZ-SQL-006", sid)
            if not (p.get("administrators") or {}).get("login"):
                emit(ctx, CHECKS, "AZ-SQL-005", sid, "Azure::Sql::Server", loc, f"Server '{name}' has no Entra ID admin.", "")
            else:
                passed(ctx, "AZ-SQL-005", sid)
            fw = _get(ctx, "AZ-SQL-001", sid, sess.arm_list, f"{sid}/firewallRules", "2023-05-01-preview")
            if _ok(fw):
                wide = [f for f in fw if _props(f).get("startIpAddress") == "0.0.0.0"
                        and _props(f).get("endIpAddress") == "255.255.255.255"]
                azure_all = [f for f in fw if _props(f).get("startIpAddress") == "0.0.0.0"
                             and _props(f).get("endIpAddress") == "0.0.0.0"]
                if wide and p.get("publicNetworkAccess") != "Disabled":
                    emit(ctx, CHECKS, "AZ-SQL-001", sid, "Azure::Sql::Server", loc,
                         f"Server '{name}' has firewall rule(s) {', '.join(f.get('name', '') for f in wide)} covering 0.0.0.0-255.255.255.255.",
                         "", {"rules": [f.get("name") for f in wide]})
                else:
                    passed(ctx, "AZ-SQL-001", sid)
                if azure_all and p.get("publicNetworkAccess") != "Disabled":
                    emit(ctx, CHECKS, "AZ-SQL-002", sid, "Azure::Sql::Server", loc,
                         f"Server '{name}' allows connections from all Azure services.", "", {"rule": azure_all[0].get("name")})
                else:
                    passed(ctx, "AZ-SQL-002", sid)
            aud = _get(ctx, "AZ-SQL-003", sid, sess.arm_get, f"{sid}/auditingSettings/default", "2021-11-01")
            if _ok(aud):
                if _props(aud).get("state") != "Enabled":
                    emit(ctx, CHECKS, "AZ-SQL-003", sid, "Azure::Sql::Server", loc, f"Server '{name}' auditing is off.", "")
                else:
                    passed(ctx, "AZ-SQL-003", sid)
            dbs = _get(ctx, "AZ-SQL-004", sid, sess.arm_list, f"{sid}/databases", "2023-05-01-preview")
            if _ok(dbs):
                for db in dbs:
                    if db.get("name") == "master":
                        continue
                    tde = _get(ctx, "AZ-SQL-004", db["id"], sess.arm_get,
                               f"{db['id']}/transparentDataEncryption/current", "2021-11-01")
                    if _ok(tde):
                        if _props(tde).get("state") != "Enabled":
                            emit(ctx, CHECKS, "AZ-SQL-004", db["id"], "Azure::Sql::Database", loc,
                                 f"Database '{db.get('name')}' on '{name}' has TDE off.", "")
                        else:
                            passed(ctx, "AZ-SQL-004", db["id"])
    ctx.set_current("Azure Database for PostgreSQL/MySQL")
    for prov, api in (("Microsoft.DBforPostgreSQL/flexibleServers", "2022-12-01"),
                      ("Microsoft.DBforMySQL/flexibleServers", "2023-06-30")):
        fs = _get(ctx, "AZ-DB-001", res, sess.arm_list, f"/subscriptions/{sub}/providers/{prov}", api)
        if not _ok(fs):
            continue
        for s in fs:
            fw = _get(ctx, "AZ-DB-001", s["id"], sess.arm_list, f"{s['id']}/firewallRules", api)
            if not _ok(fw):
                continue
            wide = [f.get("name") for f in fw if _props(f).get("startIpAddress") == "0.0.0.0"
                    and _props(f).get("endIpAddress") == "255.255.255.255"]
            if wide:
                emit(ctx, CHECKS, "AZ-DB-001", s["id"], f"Azure::{prov.split('/')[0]}", s.get("location", ""),
                     f"Server '{s.get('name')}' firewall rule(s) {', '.join(wide)} allow every IP address.", "", {"rules": wide})
            else:
                passed(ctx, "AZ-DB-001", s["id"])


# ---------------------------------------------------------------- App Service
def run_appservice(sess: AzureSession, ctx: ScanContext) -> None:
    sub = sess.subscription_id
    res = f"/subscriptions/{sub}"
    ctx.set_current("App Service")
    sites = _get(ctx, "AZ-APP-001", res, sess.arm_list, f"/subscriptions/{sub}/providers/Microsoft.Web/sites", "2023-01-01")
    if not _ok(sites):
        return
    for s in sites:
        sid, p, loc, name = s["id"], _props(s), s.get("location", ""), s.get("name")
        ctx.add_asset(AssetRecord("Azure::Web::Site", sid, name, loc, "public", {"kind": s.get("kind")}))
        if not p.get("httpsOnly"):
            emit(ctx, CHECKS, "AZ-APP-001", sid, "Azure::Web::Site", loc, f"App '{name}' does not force HTTPS.", "")
        else:
            passed(ctx, "AZ-APP-001", sid)
        cfg = _get(ctx, "AZ-APP-002", sid, sess.arm_get, f"{sid}/config/web", "2023-01-01")
        if not _ok(cfg):
            continue
        c = _props(cfg)
        for cid, bad in (("AZ-APP-002", c.get("minTlsVersion") in ("1.0", "1.1")),
                         ("AZ-APP-003", c.get("ftpsState") == "AllAllowed"),
                         ("AZ-APP-004", bool(c.get("remoteDebuggingEnabled")))):
            if not bad:
                passed(ctx, cid, sid)
        if c.get("minTlsVersion") in ("1.0", "1.1"):
            emit(ctx, CHECKS, "AZ-APP-002", sid, "Azure::Web::Site", loc, f"App '{name}' allows TLS {c.get('minTlsVersion')}.", "")
        if c.get("ftpsState") == "AllAllowed":
            emit(ctx, CHECKS, "AZ-APP-003", sid, "Azure::Web::Site", loc, f"App '{name}' allows plain FTP.", "")
        if c.get("remoteDebuggingEnabled"):
            emit(ctx, CHECKS, "AZ-APP-004", sid, "Azure::Web::Site", loc, f"App '{name}' has remote debugging on.", "")


# ---------------------------------------------------------------- Defender + activity log
def run_defender(sess: AzureSession, ctx: ScanContext) -> None:
    sub = sess.subscription_id
    res = f"/subscriptions/{sub}"
    ctx.set_current("Defender for Cloud")
    pr = _get(ctx, "AZ-DEF-001", res, sess.arm_list, f"/subscriptions/{sub}/providers/Microsoft.Security/pricings", "2024-01-01")
    if _ok(pr):
        free = [x.get("name") for x in pr if x.get("name") in DEFENDER_PLANS and _props(x).get("pricingTier") != "Standard"]
        if free:
            emit(ctx, CHECKS, "AZ-DEF-001", res, "Azure::Subscription", "global",
                 f"These Defender plans are not enabled: {', '.join(free)}.",
                 "Enable only the plans for resource types you run; each plan is billed separately.", {"free_plans": free})
        else:
            passed(ctx, "AZ-DEF-001", res)
    sc = _get(ctx, "AZ-DEF-002", res, sess.arm_list, f"/subscriptions/{sub}/providers/Microsoft.Security/securityContacts",
              "2020-01-01-preview")
    if _ok(sc):
        if not any(_props(c).get("emails") for c in sc):
            emit(ctx, CHECKS, "AZ-DEF-002", res, "Azure::Subscription", "global", "No security contact email is set.", "")
        else:
            passed(ctx, "AZ-DEF-002", res)
    ds = _get(ctx, "AZ-LOG-001", res, sess.arm_list, f"/subscriptions/{sub}/providers/Microsoft.Insights/diagnosticSettings",
              "2021-05-01-preview")
    if _ok(ds):
        if not ds:
            emit(ctx, CHECKS, "AZ-LOG-001", res, "Azure::Subscription", "global",
                 "The subscription has no activity-log diagnostic setting.", "")
        else:
            passed(ctx, "AZ-LOG-001", res)
