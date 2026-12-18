"""OCI posture modules using real oci model classes and Response objects behind
fake clients. A client method that raises ServiceError(403) must be recorded as
an error, never as a pass."""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
from types import SimpleNamespace

import oci
from oci.response import Response

from app.providers.oci import posture as o
from app.providers.oci.plugin import PLUGIN
from tests.conftest import make_ctx

TEN = "ocid1.tenancy.oc1..aaaa"
NOW = datetime.now(timezone.utc)
im, cm = oci.identity.models, oci.core.models


def resp(data):
    return Response(200, {}, data, None)


def denied(*a, **k):
    raise oci.exceptions.ServiceError(403, "NotAuthorizedOrNotFound", {}, "denied")


def ids(ctx):
    return {f.check_id for f in ctx.findings}


def outcome(ctx, check):
    return {c[2] for c in ctx.coverage if c[0] == check}


def session(identity=None, vcn=None, compute=None):
    clients = {"oci.identity.IdentityClient": identity, "oci.core.VirtualNetworkClient": vcn,
               "oci.core.ComputeClient": compute}
    return SimpleNamespace(tenancy=TEN, region="ap-mumbai-1", client=lambda p: clients[p])


def test_parse_statement():
    p = o.parse_statement("Allow group 'Default'/'NetOps', Devs to manage all-resources in tenancy")
    assert p["kind"] == "group" and p["names"] == ["NetOps", "Devs"] and p["verb"] == "manage" and p["where"] == "tenancy"
    assert o.parse_statement("allow any-user to read buckets in compartment x where request.principal.type='fn'")["conditional"]
    assert o.parse_statement("define tenancy Foo as ocid1...") is None


def test_iam_policies_users_keys_password():
    pols = [im.Policy(id="p1", name="wide", statements=[
        "Allow group Administrators to manage all-resources in tenancy",
        "Allow group Contractors to manage all-resources in tenancy",
        "Allow any-user to use object-family in tenancy",
        "Allow dynamic-group Workers to manage all-resources in tenancy"])]
    users = [im.User(id="u1", name="alice", lifecycle_state="ACTIVE", is_mfa_activated=False,
                     capabilities=im.UserCapabilities(can_use_console_password=True)),
             im.User(id="u2", name="svc", lifecycle_state="ACTIVE", is_mfa_activated=False,
                     capabilities=im.UserCapabilities(can_use_console_password=False)),
             im.User(id="u3", name="bob", lifecycle_state="ACTIVE", is_mfa_activated=True,
                     capabilities=im.UserCapabilities(can_use_console_password=True))]
    keys = {"u2": [im.ApiKey(fingerprint="aa:bb", lifecycle_state="ACTIVE", time_created=NOW - timedelta(days=200))]}
    identity = SimpleNamespace(
        list_compartments=lambda *a, **k: resp([]),
        list_policies=lambda cid, **k: resp(pols),
        list_users=lambda cid, **k: resp(users),
        list_groups=lambda cid, **k: resp([im.Group(id="g-adm", name="Administrators")]),
        list_user_group_memberships=lambda cid, **k: resp([im.UserGroupMembership(user_id="u1", group_id="g-adm")]),
        list_api_keys=lambda uid: resp(keys.get(uid, [])),
        list_customer_secret_keys=lambda uid: resp([]),
        get_authentication_policy=lambda t: resp(im.AuthenticationPolicy(password_policy=im.PasswordPolicy(
            minimum_password_length=8, is_special_characters_required=False))),
    )
    ctx = make_ctx(account_ref=TEN)
    o.run_iam(session(identity=identity), ctx)
    f = [(x.check_id, x.resource_id) for x in ctx.findings]
    assert {"OCI-IAM-001", "OCI-IAM-002", "OCI-IAM-003", "OCI-IAM-004", "OCI-IAM-005", "OCI-IAM-006"} <= ids(ctx)
    assert sum(1 for c, _ in f if c == "OCI-IAM-001") == 1        # Administrators statement is not flagged
    mfa = [x for x in ctx.findings if x.check_id == "OCI-IAM-004"]
    assert [x.resource_id for x in mfa] == ["u1"] and mfa[0].severity.value == "high"   # admin without MFA
    assert ("OCI-IAM-005", "u2") in f


def test_iam_denied_is_error():
    identity = SimpleNamespace(list_compartments=denied, list_policies=denied, list_users=denied,
                               get_authentication_policy=denied)
    ctx = make_ctx(account_ref=TEN)
    o.run_iam(session(identity=identity), ctx)
    assert not ctx.findings
    assert outcome(ctx, "OCI-IAM-001") == {"error"} and outcome(ctx, "OCI-IAM-004") == {"error"}


def test_network_security_lists_nsgs_and_imds():
    def ing(src, proto, lo=None, hi=None):
        tcp = cm.TcpOptions(destination_port_range=cm.PortRange(min=lo, max=hi)) if lo else None
        return cm.IngressSecurityRule(source=src, protocol=proto, tcp_options=tcp)
    sls = [cm.SecurityList(id="sl-open", display_name="Default", ingress_security_rules=[
               ing("0.0.0.0/0", "6", 22, 22), ing("10.0.0.0/16", "all")]),
           cm.SecurityList(id="sl-web", display_name="web", ingress_security_rules=[ing("0.0.0.0/0", "6", 443, 443),
                                                                                    ing("0.0.0.0/0", "1")])]
    nsg_rules = {"nsg1": [cm.SecurityRule(direction="INGRESS", source="0.0.0.0/0", source_type="CIDR_BLOCK", protocol="all")],
                 "nsg2": [cm.SecurityRule(direction="INGRESS", source="0.0.0.0/0", source_type="CIDR_BLOCK", protocol="6",
                                          tcp_options=cm.TcpOptions(destination_port_range=cm.PortRange(min=1521, max=1522)))]}
    vcn = SimpleNamespace(
        list_security_lists=lambda cid, **k: resp(sls),
        list_network_security_groups=lambda **k: resp([cm.NetworkSecurityGroup(id="nsg1", display_name="any"),
                                                        cm.NetworkSecurityGroup(id="nsg2", display_name="db")]),
        list_network_security_group_security_rules=lambda nid, **k: resp(nsg_rules[nid]))
    compute = SimpleNamespace(list_instances=lambda cid, **k: resp([
        cm.Instance(id="i1", display_name="legacy", lifecycle_state="RUNNING",
                    instance_options=cm.InstanceOptions(are_legacy_imds_endpoints_disabled=False)),
        cm.Instance(id="i2", display_name="v2", lifecycle_state="RUNNING",
                    instance_options=cm.InstanceOptions(are_legacy_imds_endpoints_disabled=True))]))
    identity = SimpleNamespace(list_compartments=lambda *a, **k: resp([]))
    ctx = make_ctx(account_ref=TEN)
    o.run_network(session(identity=identity, vcn=vcn, compute=compute), ctx)
    got = {(x.check_id, x.resource_id): x for x in ctx.findings}
    assert set(got) == {("OCI-NET-001", "sl-open"), ("OCI-NET-002", "nsg1"), ("OCI-NET-002", "nsg2"), ("OCI-CMP-001", "i1")}
    assert got[("OCI-NET-002", "nsg1")].severity.value == "critical"
    assert got[("OCI-NET-002", "nsg2")].severity.value == "critical"   # Oracle DB listener
    assert got[("OCI-NET-001", "sl-open")].evidence["exposed"] == ["22/SSH"]


def test_plugin_modules_and_policy_verbs():
    impl = [m.id for m in PLUGIN.modules() if m.status == "implemented"]
    assert {"iam", "network"} <= set(impl)
    stmts = PLUGIN.permission_template(impl)["policy_statements"]
    assert all((" inspect " in s or " read " in s) for s in stmts)
    assert not [s for s in stmts if " manage " in s or " use " in s]
