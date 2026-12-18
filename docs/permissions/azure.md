# Microsoft Azure

Modules covered: blob, blob_anonymous_verification, blob_data_inspection, identity, entra, network, keyvault, compute, databases, appservice, defender

## Custom role definition

File: `azure-custom-role.json`

```json
{
  "Name": "CloudSec Assessor (read-only)",
  "IsCustom": true,
  "Description": "Read-only access for CloudSec assessments. No listKeys, no secrets, no writes.",
  "Actions": [
    "Microsoft.Authorization/classicAdministrators/read",
    "Microsoft.Authorization/roleAssignments/read",
    "Microsoft.Authorization/roleDefinitions/read",
    "Microsoft.Compute/disks/read",
    "Microsoft.Compute/virtualMachines/read",
    "Microsoft.DBforMySQL/flexibleServers/firewallRules/read",
    "Microsoft.DBforMySQL/flexibleServers/read",
    "Microsoft.DBforPostgreSQL/flexibleServers/firewallRules/read",
    "Microsoft.DBforPostgreSQL/flexibleServers/read",
    "Microsoft.Insights/diagnosticSettings/read",
    "Microsoft.KeyVault/vaults/read",
    "Microsoft.Network/networkInterfaces/read",
    "Microsoft.Network/networkSecurityGroups/read",
    "Microsoft.Network/networkWatchers/flowLogs/read",
    "Microsoft.Network/networkWatchers/read",
    "Microsoft.Network/publicIPAddresses/read",
    "Microsoft.Network/virtualNetworks/read",
    "Microsoft.Resources/subscriptions/read",
    "Microsoft.Security/pricings/read",
    "Microsoft.Security/securityContacts/read",
    "Microsoft.Sql/servers/auditingSettings/read",
    "Microsoft.Sql/servers/databases/read",
    "Microsoft.Sql/servers/databases/transparentDataEncryption/read",
    "Microsoft.Sql/servers/firewallRules/read",
    "Microsoft.Sql/servers/read",
    "Microsoft.Storage/storageAccounts/blobServices/containers/read",
    "Microsoft.Storage/storageAccounts/blobServices/read",
    "Microsoft.Storage/storageAccounts/read",
    "Microsoft.Web/sites/config/read",
    "Microsoft.Web/sites/read"
  ],
  "NotActions": [
    "Microsoft.Storage/storageAccounts/listKeys/action",
    "Microsoft.Storage/storageAccounts/regeneratekey/action",
    "Microsoft.Storage/storageAccounts/listAccountSas/action",
    "Microsoft.Web/sites/config/list/action",
    "Microsoft.Web/sites/publishxml/action",
    "Microsoft.KeyVault/vaults/secrets/read",
    "Microsoft.Compute/disks/beginGetAccess/action",
    "Microsoft.Compute/snapshots/beginGetAccess/action"
  ],
  "DataActions": [
    "Microsoft.Storage/storageAccounts/blobServices/containers/blobs/read"
  ],
  "NotDataActions": [],
  "AssignableScopes": [
    "/subscriptions/<SUBSCRIPTION_ID>"
  ]
}
```

## Notes

- Alternatively assign the built-in 'Reader' role at subscription scope (it does not include listKeys, Key Vault secret reads or App Service settings).
- Key Vault keys, secrets and certificates are data-plane objects; the scanner never asks for a Key Vault data role, so their expiry dates are not checked.
- The Entra ID module needs these Microsoft Graph application permissions, all read-only, with admin consent: Directory.Read.All, Policy.Read.All, AuditLog.Read.All, Application.Read.All and RoleManagement.Read.Directory. Leave the module off if you cannot grant them; the rest of the scan does not need Graph.
- Name inspection additionally needs 'Storage Blob Data Reader' on the target accounts.
- Do not grant Contributor or Owner: the assessment never needs write access.

## Commands

```sh
az ad sp create-for-rbac --name cloudsec-assessor --create-cert --role Reader --scopes /subscriptions/<SUBSCRIPTION_ID>
```
