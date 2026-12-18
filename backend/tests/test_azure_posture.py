"""Azure posture modules against a fake ARM / Graph session.

The fake returns canned JSON shaped like the real REST responses, keyed by path.
A path missing from the routes raises a 403-style error, so we also prove that
a denied call is recorded as an error and never as a pass.
"""
from __future__ import annotations

from datetime import datetime, timedelta, timezone

import pytest

from app.providers.azure import posture
from app.providers.azure.plugin import PLUGIN
from tests.conftest import make_ctx

SUB = "11111111-1111-1111-1111-111111111111"
S = f"/subscriptions/{SUB}"


class Denied(Exception):
    status_code = 403


class FakeAzure:
    def __init__(self, arm: dict, graph: dict | None = None):
        self.subscription_id, self.tenant_id = SUB, "22222222-2222-2222-2222-222222222222"
        self.arm, self.graph = arm, graph or {}
        self.calls: list[str] = []

    def _look(self, table, path):
        self.calls.append(path)
        if path not in table:
            raise Denied(path)
        return table[path]

    def arm_list(self, path, api, limit=2000):
        return self._look(self.arm, path)

    def arm_get(self, path, api):
        return self._look(self.arm, path)

    def graph_list(self, path, limit=5000):
        return self._look(self.graph, path)


def ids(ctx):
    return {f.check_id for f in ctx.findings}


def outcome(ctx, check):
    return {c[2] for c in ctx.coverage if c[0] == check}


def ra(pid, role, ptype="User", scope=S):
    return {"properties": {"principalId": pid, "principalType": ptype, "scope": scope,
                           "roleDefinitionId": f"{S}/providers/Microsoft.Authorization/roleDefinitions/{role}"}}


AUTH = f"{S}/providers/Microsoft.Authorization"


def test_rbac_owners_uaa_service_principals_custom_roles_classic():
    arm = {
        f"{AUTH}/roleAssignments": [ra(f"u{i}", posture.OWNER) for i in range(4)] + [
            ra("sp1", posture.CONTRIBUTOR, "ServicePrincipal"), ra("u9", posture.UAA),
            ra("rg-owner", posture.OWNER, scope=f"{S}/resourceGroups/rg1")],
        f"{AUTH}/roleDefinitions?$filter=type%20eq%20'CustomRole'": [
            {"id": "rd1", "properties": {"type": "CustomRole", "roleName": "god", "assignableScopes": [S],
                                         "permissions": [{"actions": ["*"], "notActions": []}]}},
            {"id": "rd2", "properties": {"type": "CustomRole", "roleName": "reader2",
                                         "permissions": [{"actions": ["*/read"]}]}}],
        f"{AUTH}/classicAdministrators": [{"properties": {"emailAddress": "a@x", "role": "ServiceAdministrator;AccountAdministrator"}},
                                          {"properties": {"emailAddress": "b@x", "role": "CoAdministrator"}}],
    }
    ctx = make_ctx()
    posture.run_identity(FakeAzure(arm), ctx)
    f = {x.check_id: x for x in ctx.findings}
    assert {"AZ-IAM-001", "AZ-IAM-002", "AZ-IAM-003", "AZ-IAM-004", "AZ-IAM-005"} <= ids(ctx)
    assert len(f["AZ-IAM-001"].evidence["owners"]) == 4          # resource-group owner not counted
    assert [x.resource_id for x in ctx.findings if x.check_id == "AZ-IAM-003"] == ["rd1"]
    assert "pass" in outcome(ctx, "AZ-IAM-003")                     # reader2 passes


def test_rbac_denied_is_error_not_pass():
    ctx = make_ctx()
    posture.run_identity(FakeAzure({}), ctx)
    assert not ctx.findings
    for c in ("AZ-IAM-001", "AZ-IAM-003", "AZ-IAM-004"):
        assert outcome(ctx, c) == {"error"}


def test_nsg_priority_and_public_nic_without_nsg_and_flow_logs():
    def rule(name, prio, port, access="Allow", src="*"):
        return {"name": name, "properties": {"direction": "Inbound", "priority": prio, "protocol": "Tcp",
                                             "sourceAddressPrefix": src, "destinationPortRange": port, "access": access}}
    net = f"{S}/providers/Microsoft.Network"
    nsg_open = {"id": "nsg-open", "name": "open", "location": "eastus",
                "properties": {"networkInterfaces": [{"id": "nic1"}],
                               "securityRules": [rule("ssh", 100, "22"), rule("sql", 110, "1433", src="Internet")]}}
    nsg_shadowed = {"id": "nsg-ok", "name": "ok", "location": "eastus",
                    "properties": {"subnets": [{"id": "vnet1/subnets/a"}],
                                   "securityRules": [rule("deny", 100, "*", access="Deny"), rule("rdp", 200, "3389")]}}
    arm = {
        f"{net}/networkSecurityGroups": [nsg_open, nsg_shadowed],
        f"{net}/virtualNetworks": [{"id": "vnet1", "properties": {"subnets": [
            {"id": "vnet1/subnets/a", "properties": {"networkSecurityGroup": {"id": "nsg-ok"}}},
            {"id": "vnet1/subnets/b", "properties": {}}]}}],
        f"{net}/networkInterfaces": [
            {"id": "nic-bare", "name": "bare", "properties": {"ipConfigurations": [{"properties": {
                "publicIPAddress": {"id": "pip1"}, "subnet": {"id": "vnet1/subnets/b"}}}]}},
            {"id": "nic-covered", "name": "covered", "properties": {"ipConfigurations": [{"properties": {
                "publicIPAddress": {"id": "pip2"}, "subnet": {"id": "vnet1/subnets/a"}}}]}}],
        f"{net}/publicIPAddresses": [{"id": "pip1", "properties": {"ipAddress": "20.1.2.3"}}],
        f"{net}/networkWatchers": [{"id": "nw1"}],
        "nw1/flowLogs": [{"properties": {"enabled": True, "targetResourceId": "vnet1"}}],
    }
    ctx = make_ctx()
    posture.run_network(FakeAzure(arm), ctx)
    net_findings = [x for x in ctx.findings if x.check_id == "AZ-NET-001"]
    assert [x.resource_id for x in net_findings] == ["nsg-open"]
    assert "22/SSH" in net_findings[0].evidence["exposed"] and "1433/MSSQL" in net_findings[0].evidence["exposed"]
    assert net_findings[0].severity.value == "critical"            # DB port open and attached
    assert [x.resource_id for x in ctx.findings if x.check_id == "AZ-NET-003"] == ["nic-bare"]
    assert [x.resource_id for x in ctx.findings if x.check_id == "AZ-NET-002"] == ["nsg-open"]


def test_nsg_open_ports_helper():
    rules = [{"properties": {"direction": "Inbound", "priority": 300, "protocol": "*", "sourceAddressPrefix": "0.0.0.0/0",
                             "destinationPortRanges": ["20-23", "3300-3400"], "access": "Allow"}}]
    exposed, all_open = posture.nsg_open_ports(rules)
    assert "22/SSH" in exposed and "3389/RDP" in exposed and "3306/MySQL" in exposed and not all_open
    exposed, _ = posture.nsg_open_ports([{"properties": {**rules[0]["properties"], "sourceAddressPrefix": "10.0.0.0/8"}}])
    assert exposed == []


def test_keyvault_checks():
    kv = f"{S}/providers/Microsoft.KeyVault/vaults"
    arm = {kv: [
        {"id": "kv1", "name": "weak", "location": "eastus", "properties": {
            "enableSoftDelete": False, "enableRbacAuthorization": False,
            "accessPolicies": [{"objectId": "o1", "permissions": {"secrets": ["All"], "keys": ["get", "Purge"]}}]}},
        {"id": "kv2", "name": "good", "location": "eastus", "properties": {
            "enableSoftDelete": True, "enablePurgeProtection": True, "enableRbacAuthorization": True,
            "publicNetworkAccess": "Disabled"}}],
        "kv1/providers/Microsoft.Insights/diagnosticSettings": [],
        "kv2/providers/Microsoft.Insights/diagnosticSettings": [
            {"properties": {"logs": [{"categoryGroup": "audit", "enabled": True}]}}]}
    ctx = make_ctx()
    posture.run_keyvault(FakeAzure(arm), ctx)
    weak = {x.check_id for x in ctx.findings if x.resource_id == "kv1"}
    assert weak == {"AZ-KV-001", "AZ-KV-002", "AZ-KV-003", "AZ-KV-004", "AZ-KV-005", "AZ-KV-006"}
    assert not [x for x in ctx.findings if x.resource_id == "kv2"]
    # no data-plane call was made
    sess = FakeAzure(arm)
    posture.run_keyvault(sess, make_ctx())
    assert not any("/secrets" in c or "/keys" in c for c in sess.calls)


def test_compute_vm_identity_password_disk():
    comp = f"{S}/providers/Microsoft.Compute"
    arm = {
        f"{AUTH}/roleAssignments": [ra("mi-1", posture.CONTRIBUTOR, "ServicePrincipal")],
        f"{comp}/virtualMachines": [
            {"id": "vm1", "name": "lin", "location": "eastus", "identity": {"principalId": "MI-1"},
             "properties": {"osProfile": {"linuxConfiguration": {"disablePasswordAuthentication": False}}}},
            {"id": "vm2", "name": "safe", "location": "eastus",
             "properties": {"osProfile": {"linuxConfiguration": {"disablePasswordAuthentication": True}},
                            "securityProfile": {"encryptionAtHost": True}}}],
        f"{comp}/disks": [{"id": "d1", "name": "d1", "properties": {}},
                          {"id": "d2", "name": "d2", "properties": {"networkAccessPolicy": "DenyAll"}}],
    }
    ctx = make_ctx()
    posture.run_compute(FakeAzure(arm), ctx)
    got = {(x.check_id, x.resource_id) for x in ctx.findings}
    assert ("AZ-VM-001", "vm1") in got and ("AZ-VM-002", "vm1") in got and ("AZ-VM-004", "vm1") in got
    assert ("AZ-VM-003", "d1") in got and ("AZ-VM-003", "d2") not in got
    assert not [g for g in got if g[1] == "vm2"]


def test_sql_and_flexible_servers():
    sql = f"{S}/providers/Microsoft.Sql/servers"
    arm = {
        sql: [{"id": "srv", "name": "srv", "location": "eastus",
               "properties": {"minimalTlsVersion": "1.0", "publicNetworkAccess": "Enabled"}}],
        "srv/firewallRules": [{"name": "all", "properties": {"startIpAddress": "0.0.0.0", "endIpAddress": "255.255.255.255"}},
                              {"name": "AllowAllWindowsAzureIps", "properties": {"startIpAddress": "0.0.0.0", "endIpAddress": "0.0.0.0"}}],
        "srv/auditingSettings/default": {"properties": {"state": "Disabled"}},
        "srv/databases": [{"id": "srv/db/master", "name": "master"}, {"id": "srv/db/app", "name": "app"}],
        "srv/db/app/transparentDataEncryption/current": {"properties": {"state": "Disabled"}},
        f"{S}/providers/Microsoft.DBforPostgreSQL/flexibleServers": [{"id": "pg", "name": "pg"}],
        "pg/firewallRules": [{"name": "any", "properties": {"startIpAddress": "0.0.0.0", "endIpAddress": "255.255.255.255"}}],
        f"{S}/providers/Microsoft.DBforMySQL/flexibleServers": [],
    }
    ctx = make_ctx()
    posture.run_databases(FakeAzure(arm), ctx)
    assert {"AZ-SQL-001", "AZ-SQL-002", "AZ-SQL-003", "AZ-SQL-004", "AZ-SQL-005", "AZ-SQL-006", "AZ-DB-001"} <= ids(ctx)
    assert next(x for x in ctx.findings if x.check_id == "AZ-SQL-001").severity.value == "critical"


def test_appservice_and_defender():
    arm = {
        f"{S}/providers/Microsoft.Web/sites": [{"id": "app1", "name": "app1", "properties": {"httpsOnly": False}}],
        "app1/config/web": {"properties": {"minTlsVersion": "1.0", "ftpsState": "AllAllowed", "remoteDebuggingEnabled": True}},
        f"{S}/providers/Microsoft.Security/pricings": [{"name": "VirtualMachines", "properties": {"pricingTier": "Free"}},
                                                       {"name": "KeyVaults", "properties": {"pricingTier": "Standard"}}],
        f"{S}/providers/Microsoft.Security/securityContacts": [],
        f"{S}/providers/Microsoft.Insights/diagnosticSettings": [],
    }
    ctx = make_ctx()
    s = FakeAzure(arm)
    posture.run_appservice(s, ctx)
    posture.run_defender(s, ctx)
    assert {"AZ-APP-001", "AZ-APP-002", "AZ-APP-003", "AZ-APP-004", "AZ-DEF-001", "AZ-DEF-002", "AZ-LOG-001"} <= ids(ctx)
    assert next(x for x in ctx.findings if x.check_id == "AZ-DEF-001").evidence["free_plans"] == ["VirtualMachines"]
    # App settings / connection strings (config/list action) are never requested
    assert not any("appsettings" in c.lower() or "connectionstrings" in c.lower() for c in s.calls)


def test_entra_checks():
    now = datetime.now(timezone.utc)
    graph = {
        "/directoryRoles": [{"id": "r1", "roleTemplateId": posture.GLOBAL_ADMIN},
                            {"id": "r2", "roleTemplateId": "194ae4cb-b126-40b2-bd5b-6091b380977d"}],
        "/directoryRoles/r1/members?$select=id,displayName,userType,userPrincipalName": [
            {"@odata.type": "#microsoft.graph.user", "id": str(i), "userType": "Member"} for i in range(6)],
        "/directoryRoles/r2/members?$select=id,displayName,userType,userPrincipalName": [
            {"@odata.type": "#microsoft.graph.user", "id": "g1", "displayName": "Vendor", "userType": "Guest"}],
        "/policies/identitySecurityDefaultsEnforcementPolicy": {"isEnabled": False},
        "/identity/conditionalAccess/policies": [{"displayName": "admins only", "state": "enabled",
                                                  "grantControls": {"builtInControls": ["mfa"]},
                                                  "conditions": {"users": {"includeRoles": ["x"]}}}],
        "/reports/authenticationMethods/userRegistrationDetails?$filter=isMfaRegistered%20eq%20false": [
            {"userPrincipalName": "bob@x", "userType": "member"}],
        "/applications?$select=id,appId,displayName,passwordCredentials": [
            {"appId": "a1", "displayName": "legacy", "passwordCredentials": [
                {"hint": "abc", "startDateTime": (now - timedelta(days=10)).isoformat(),
                 "endDateTime": (now + timedelta(days=3650)).isoformat()}]},
            {"appId": "a2", "displayName": "fine", "passwordCredentials": [
                {"startDateTime": now.isoformat(), "endDateTime": (now + timedelta(days=180)).isoformat()}]}],
        f"/servicePrincipals?$filter=appId%20eq%20'{posture.GRAPH_APP_ID}'&$select=id,appRoles": [
            {"id": "graphsp", "appRoles": [{"id": "role-rw", "value": "RoleManagement.ReadWrite.Directory"},
                                           {"id": "role-r", "value": "User.Read.All"}]}],
        "/servicePrincipals/graphsp/appRoleAssignedTo": [
            {"principalId": "sp-evil", "principalDisplayName": "automation", "appRoleId": "role-rw"},
            {"principalId": "sp-ok", "principalDisplayName": "hr", "appRoleId": "role-r"}],
        "/policies/authorizationPolicy": {"allowInvitesFrom": "everyone",
                                          "defaultUserRolePermissions": {"allowedToCreateApps": True}},
    }
    ctx = make_ctx()
    posture.run_entra(FakeAzure({}, graph), ctx)
    assert {"AZ-ENT-001", "AZ-ENT-002", "AZ-ENT-003", "AZ-ENT-004", "AZ-ENT-005", "AZ-ENT-006", "AZ-ENT-007"} <= ids(ctx)
    assert [x.resource_id.rsplit(":", 1)[-1] for x in ctx.findings if x.check_id == "AZ-ENT-004"] == ["a1"]
    assert [x.resource_id.rsplit(":", 1)[-1] for x in ctx.findings if x.check_id == "AZ-ENT-005"] == ["sp-evil"]


def test_entra_without_graph_consent_records_errors():
    ctx = make_ctx()
    posture.run_entra(FakeAzure({}, {}), ctx)
    assert not ctx.findings
    assert outcome(ctx, "AZ-ENT-002") == {"error"} and outcome(ctx, "AZ-ENT-003") == {"error"}


def test_plugin_dispatch_and_template_has_no_secret_reads():
    names = {m.id for m in PLUGIN.modules() if m.status == "implemented"}
    assert {"identity", "entra", "network", "keyvault", "compute", "databases", "appservice", "defender"} <= names
    t = PLUGIN.permission_template(sorted(names))
    acts = t["custom_role"]["Actions"]
    assert all(a.endswith("/read") for a in acts), acts
    assert "Microsoft.Storage/storageAccounts/listKeys/action" in t["custom_role"]["NotActions"]
    assert "Microsoft.Web/sites/config/list/action" in t["custom_role"]["NotActions"]
    assert set(t["graph_application_permissions"]) == {"Directory.Read.All", "Policy.Read.All", "AuditLog.Read.All",
                                                        "Application.Read.All", "RoleManagement.Read.Directory"}
    with pytest.raises(NotImplementedError):
        PLUGIN.run_module(None, "nope", make_ctx())


def test_nsg_all_ports_open():
    r = [{"properties": {"direction": "Inbound", "priority": 100, "protocol": "*", "sourceAddressPrefix": "*",
                         "destinationPortRange": "*", "access": "Allow"}}]
    assert posture.nsg_open_ports(r)[1] is True
    r.insert(0, {"properties": {"direction": "Inbound", "priority": 50, "protocol": "*", "sourceAddressPrefix": "*",
                                "destinationPortRange": "40000", "access": "Deny"}})
    assert posture.nsg_open_ports(r)[1] is False
