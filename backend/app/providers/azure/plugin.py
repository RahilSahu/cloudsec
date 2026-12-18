"""Microsoft Azure provider plugin."""
from __future__ import annotations

from ...core.plugin import (AuthError, AuthMethod, FieldSpec, Identity, ModuleSpec, ProviderPlugin, ScanContext)
from .session import AzureSession, build_session, token_claims

READER_ACTIONS = [
    "Microsoft.Storage/storageAccounts/read",
    "Microsoft.Storage/storageAccounts/blobServices/read",
    "Microsoft.Storage/storageAccounts/blobServices/containers/read",
    "Microsoft.Insights/diagnosticSettings/read",
    "Microsoft.Security/pricings/read",
    "Microsoft.Resources/subscriptions/read",
]

# Actions the assessor role must never hold, even if someone widens Actions later.
NEVER_ALLOW = [
    "Microsoft.Storage/storageAccounts/listKeys/action",
    "Microsoft.Storage/storageAccounts/regeneratekey/action",
    "Microsoft.Storage/storageAccounts/listAccountSas/action",
    "Microsoft.Web/sites/config/list/action",
    "Microsoft.Web/sites/publishxml/action",
    "Microsoft.KeyVault/vaults/secrets/read",
    "Microsoft.Compute/disks/beginGetAccess/action",
    "Microsoft.Compute/snapshots/beginGetAccess/action",
]

MODULES = [
    ModuleSpec("blob", "Blob Storage security",
               "Storage account and container access levels, transport security, network exposure, encryption, "
               "soft delete/versioning, diagnostic logging, Defender for Storage, CORS, key and SAS policies.",
               READER_ACTIONS),
    ModuleSpec("blob_anonymous_verification", "Anonymous access verification (opt-in)",
               "Unauthenticated List Blobs (1 result) and Get Blob Properties against containers whose access level "
               "permits anonymous access, to confirm exposure. Never downloads blob contents.",
               [], opt_in="anonymous_verification",
               opt_in_reason="Sends unauthenticated requests to your storage endpoints."),
    ModuleSpec("blob_data_inspection", "Sensitive file-name inspection (opt-in)",
               "Lists blob names (bounded) and flags names that look like credentials, keys, dumps or backups. "
               "Blob contents are never read.",
               ["Microsoft.Storage/storageAccounts/blobServices/containers/blobs/read (data action; Storage Blob Data Reader)"],
               opt_in="data_inspection", opt_in_reason="Reads object names, which can themselves be sensitive."),
    ModuleSpec("identity", "Azure RBAC review",
               "Owners and User Access Administrators at subscription scope, service principals and managed identities "
               "with privileged roles, custom roles granting '*', classic co-administrators.",
               ["Microsoft.Authorization/roleAssignments/read", "Microsoft.Authorization/roleDefinitions/read",
                "Microsoft.Authorization/classicAdministrators/read"]),
    ModuleSpec("entra", "Entra ID tenant review (needs Graph consent)",
               "Global Administrator count, MFA enforcement (security defaults / Conditional Access), users without MFA, "
               "app client-secret lifetime, apps with dangerous Microsoft Graph permissions, guests in admin roles, "
               "user app-registration and guest-invite settings. Needs read-only Microsoft Graph application permissions "
               "with admin consent; without them each check is recorded as a permission error, not as a pass.",
               ["Graph application permission Directory.Read.All", "Graph application permission Policy.Read.All",
                "Graph application permission AuditLog.Read.All", "Graph application permission Application.Read.All",
                "Graph application permission RoleManagement.Read.Directory"],
               ),
    ModuleSpec("network", "Network exposure",
               "NSG rules open to the internet on management and database ports (by rule priority), public IPs on "
               "NICs with no NSG, NSG flow-log coverage.",
               ["Microsoft.Network/networkSecurityGroups/read", "Microsoft.Network/virtualNetworks/read",
                "Microsoft.Network/networkInterfaces/read", "Microsoft.Network/publicIPAddresses/read",
                "Microsoft.Network/networkWatchers/read", "Microsoft.Network/networkWatchers/flowLogs/read"]),
    ModuleSpec("keyvault", "Key Vault configuration",
               "Soft delete, purge protection, public network access, RBAC vs access policies, over-broad access "
               "policies, audit logging. Secrets, keys and certificates are never read.",
               ["Microsoft.KeyVault/vaults/read", "Microsoft.Insights/diagnosticSettings/read"]),
    ModuleSpec("compute", "Virtual machines and disks",
               "Linux password authentication, VM managed identities with privileged subscription roles, disk "
               "export from any network, encryption at host.",
               ["Microsoft.Compute/virtualMachines/read", "Microsoft.Compute/disks/read",
                "Microsoft.Authorization/roleAssignments/read"]),
    ModuleSpec("databases", "Azure SQL, PostgreSQL and MySQL",
               "Firewall rules open to the internet or to all of Azure, auditing, TDE, Entra admin, minimum TLS; "
               "flexible-server firewall rules. Database contents are never read.",
               ["Microsoft.Sql/servers/read", "Microsoft.Sql/servers/firewallRules/read",
                "Microsoft.Sql/servers/auditingSettings/read", "Microsoft.Sql/servers/databases/read",
                "Microsoft.Sql/servers/databases/transparentDataEncryption/read",
                "Microsoft.DBforPostgreSQL/flexibleServers/read", "Microsoft.DBforPostgreSQL/flexibleServers/firewallRules/read",
                "Microsoft.DBforMySQL/flexibleServers/read", "Microsoft.DBforMySQL/flexibleServers/firewallRules/read"]),
    ModuleSpec("appservice", "App Service",
               "HTTPS-only, minimum TLS, FTP state, remote debugging. App settings and connection strings are never read.",
               ["Microsoft.Web/sites/read", "Microsoft.Web/sites/config/read"]),
    ModuleSpec("defender", "Defender for Cloud and activity log",
               "Defender plans on the free tier, security contact, subscription activity-log export.",
               ["Microsoft.Security/pricings/read", "Microsoft.Security/securityContacts/read",
                "Microsoft.Insights/diagnosticSettings/read"]),
]


class AzurePlugin(ProviderPlugin):
    id = "azure"
    name = "Microsoft Azure"
    tier = 1
    status = "partial"
    summary = ("Blob Storage, RBAC, Entra ID (opt-in), network, Key Vault, VMs/disks, SQL/PostgreSQL/MySQL, App Service "
               "and Defender modules implemented and tested against fakes. Not validated against a live subscription.")

    def auth_methods(self) -> list[AuthMethod]:
        sub = FieldSpec("subscription_id", "Subscription ID", placeholder="00000000-0000-0000-0000-000000000000")
        ten = FieldSpec("tenant_id", "Tenant (directory) ID")
        cid = FieldSpec("client_id", "Application (client) ID")
        return [
            AuthMethod("client_certificate", "Service principal with certificate", [
                ten, sub, cid, FieldSpec("certificate_pem", "Certificate + private key (PEM)", secret=True, multiline=True),
                FieldSpec("certificate_password", "Certificate password", secret=True, required=False)],
                preferred=True, notes="Assign the built-in Reader role (and optionally Storage Blob Data Reader for name inspection)."),
            AuthMethod("client_secret", "Service principal with client secret", [
                ten, sub, cid, FieldSpec("client_secret", "Client secret", secret=True)],
                notes="Use a short secret lifetime and the Reader role only."),
            AuthMethod("managed_identity", "Managed identity (Azure-hosted worker)", [
                sub, FieldSpec("tenant_id", "Tenant ID", required=False),
                FieldSpec("client_id", "User-assigned identity client ID", required=False)],
                short_lived=True, available=False,
                notes="Only when the worker runs in Azure and CLOUDSEC_AZURE_ALLOW_MANAGED_IDENTITY=1."),
        ]

    def modules(self) -> list[ModuleSpec]:
        return MODULES

    def connect(self, auth_method: str, values: dict) -> AzureSession:
        return build_session(auth_method, values)

    def verify(self, session: AzureSession) -> Identity:
        from azure.core.exceptions import ClientAuthenticationError, HttpResponseError
        try:
            claims = token_claims(session.credential)
        except ClientAuthenticationError:
            raise AuthError("Azure rejected the credentials (check tenant, client ID and secret/certificate)") from None
        except Exception as exc:  # noqa: BLE001
            raise AuthError(f"Could not obtain an Azure token ({type(exc).__name__})") from None
        if session.tenant_id and claims.get("tid") and claims["tid"].lower() != session.tenant_id:
            raise AuthError("Token tenant does not match the tenant ID entered")
        try:
            sub = session.arm_get(f"/subscriptions/{session.subscription_id}", "2022-12-01")
        except HttpResponseError as exc:
            code = getattr(exc, "status_code", None)
            raise AuthError("The identity cannot read this subscription (assign Reader at subscription scope)"
                            if code in (401, 403, 404) else f"Subscription lookup failed ({code})") from None
        warnings = []
        if session.method == "client_secret":
            warnings.append("Client secrets are long-lived; prefer a certificate or managed identity.")
        if sub.get("state") not in (None, "Enabled"):
            warnings.append(f"Subscription state is {sub.get('state')}")
        return Identity(account_ref=session.subscription_id,
                        principal=claims.get("appid") or claims.get("oid") or "unknown",
                        details={"tenant_id": claims.get("tid"), "object_id": claims.get("oid"),
                                 "subscription_name": sub.get("displayName")}, warnings=warnings)

    def check_permissions(self, session: AzureSession, module_ids: list[str]) -> dict:
        out = {}
        try:
            data = session.arm_get(f"/subscriptions/{session.subscription_id}/providers/Microsoft.Authorization/permissions",
                                   "2022-04-01")
            perms = data.get("value", [])
        except Exception as exc:  # noqa: BLE001
            return {m: {"status": "error", "detail": f"could not read effective permissions ({type(exc).__name__})"}
                    for m in module_ids}

        def allowed(action: str) -> bool:
            import fnmatch
            ok = any(any(fnmatch.fnmatchcase(action.lower(), a.lower()) for a in p.get("actions", [])) and
                     not any(fnmatch.fnmatchcase(action.lower(), n.lower()) for n in p.get("notActions", []))
                     for p in perms)
            return ok
        for mid in module_ids:
            spec = next((m for m in MODULES if m.id == mid), None)
            if spec is None:
                continue
            acts = [a for a in spec.permissions if " " not in a]
            if mid == "entra":
                out[mid] = {"status": "not_probed",
                            "detail": "Graph application permissions cannot be read from Azure RBAC; a missing one "
                                      "shows as a permission error on the check that needs it"}
                continue
            if not acts:
                out[mid] = {"status": "not_probed", "detail": "data-plane role cannot be checked from the management plane"
                            if spec.permissions else "no permissions required"}
                continue
            missing = [a for a in acts if not allowed(a)]
            out[mid] = {"status": "granted" if not missing else ("denied" if len(missing) == len(acts) else "partial"),
                        "missing": missing}
        return out

    def permission_template(self, module_ids: list[str]) -> dict:
        actions = sorted({a for m in MODULES if m.id in module_ids for a in m.permissions if " " not in a})
        data_actions = ["Microsoft.Storage/storageAccounts/blobServices/containers/blobs/read"] \
            if "blob_data_inspection" in module_ids else []
        return {
            "custom_role": {
                "Name": "CloudSec Assessor (read-only)",
                "IsCustom": True,
                "Description": "Read-only access for CloudSec assessments. No listKeys, no secrets, no writes.",
                "Actions": actions, "NotActions": NEVER_ALLOW,
                "DataActions": data_actions, "NotDataActions": [],
                "AssignableScopes": ["/subscriptions/<SUBSCRIPTION_ID>"],
            },
            "graph_application_permissions": (["Directory.Read.All", "Policy.Read.All", "AuditLog.Read.All",
                                               "Application.Read.All", "RoleManagement.Read.Directory"]
                                              if "entra" in module_ids else []),
            "notes": [
                "Alternatively assign the built-in 'Reader' role at subscription scope (it does not include listKeys, "
                "Key Vault secret reads or App Service settings).",
                "Key Vault keys, secrets and certificates are data-plane objects; the scanner never asks for a "
                "Key Vault data role, so their expiry dates are not checked.",
                "The Entra ID module needs these Microsoft Graph application permissions, all read-only, with admin "
                "consent: Directory.Read.All, Policy.Read.All, AuditLog.Read.All, Application.Read.All and "
                "RoleManagement.Read.Directory. Leave the module off if you cannot grant them; the rest of the scan "
                "does not need Graph.",
                "Name inspection additionally needs 'Storage Blob Data Reader' on the target accounts.",
                "Do not grant Contributor or Owner: the assessment never needs write access.",
            ],
            "cli": [
                "az ad sp create-for-rbac --name cloudsec-assessor --create-cert --role Reader --scopes /subscriptions/<SUBSCRIPTION_ID>",
            ],
        }

    def run_module(self, session: AzureSession, module_id: str, ctx: ScanContext) -> None:
        if module_id == "blob":
            from .storage import run_blob
            return run_blob(session, ctx)
        if module_id in ("blob_anonymous_verification", "blob_data_inspection"):
            return None
        from . import posture
        runner = {"identity": posture.run_identity, "entra": posture.run_entra, "network": posture.run_network,
                  "keyvault": posture.run_keyvault, "compute": posture.run_compute, "databases": posture.run_databases,
                  "appservice": posture.run_appservice, "defender": posture.run_defender}.get(module_id)
        if runner is None:
            raise NotImplementedError(module_id)
        return runner(session, ctx)


PLUGIN = AzurePlugin()
