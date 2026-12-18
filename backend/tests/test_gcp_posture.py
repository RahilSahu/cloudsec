"""Google Cloud posture modules against a fake REST session (exact URL routes).
A URL missing from the routes returns HTTP 403, which must be recorded as an
error and never as a pass."""
from __future__ import annotations

from datetime import datetime, timedelta, timezone

from app.providers.gcp import posture as g
from app.providers.gcp.plugin import PLUGIN
from app.providers.gcp.session import GcpHttpError
from tests.conftest import make_ctx

P = "acme-prod"


class FakeGcp:
    def __init__(self, routes):
        self.project_id, self.routes, self.calls = P, routes, []

    def get(self, url):
        self.calls.append(("GET", url))
        if url not in self.routes:
            raise GcpHttpError(403)
        return self.routes[url]

    def post(self, url, body):
        self.calls.append(("POST", url))
        if url not in self.routes:
            raise GcpHttpError(403)
        return self.routes[url]


def ids(ctx):
    return {f.check_id for f in ctx.findings}


def outcome(ctx, check):
    return {c[2] for c in ctx.coverage if c[0] == check}


def iso(days_ago):
    return (datetime.now(timezone.utc) - timedelta(days=days_ago)).strftime("%Y-%m-%dT%H:%M:%SZ")


SA = "app@acme-prod.iam.gserviceaccount.com"
IAM_ROUTES = {
    f"{g.CRM}/projects/{P}:getIamPolicy": {"bindings": [
        {"role": "roles/editor", "members": [f"serviceAccount:123-compute@developer.gserviceaccount.com",
                                             "user:dev@gmail.com"]},
        {"role": "roles/viewer", "members": ["allAuthenticatedUsers"]},
        {"role": "roles/iam.serviceAccountTokenCreator", "members": ["group:devs@acme.com"]},
        {"role": "roles/owner", "members": ["user:boss@acme.com"]}]},
    f"{g.IAM}/projects/{P}/serviceAccounts?pageSize=100": {"accounts": [
        {"email": SA, "name": f"projects/{P}/serviceAccounts/{SA}"},
        {"email": "clean@acme-prod.iam.gserviceaccount.com", "name": "clean"}]},
    f"{g.IAM}/projects/{P}/serviceAccounts/{SA}/keys?keyTypes=USER_MANAGED": {"keys": [
        {"name": "projects/x/serviceAccounts/y/keys/abc123", "validAfterTime": iso(400)}]},
    f"{g.IAM}/projects/{P}/serviceAccounts/clean@acme-prod.iam.gserviceaccount.com/keys?keyTypes=USER_MANAGED": {},
    f"{g.ORG}/projects/{P}/policies/iam.disableServiceAccountKeyCreation:getEffectivePolicy": {"spec": {"rules": [{"enforce": False}]}},
    f"{g.LOG}/projects/{P}/sinks": {"sinks": [{"name": "_Required"}, {"name": "_Default"}]},
}


def test_project_iam():
    ctx = make_ctx(account_ref=P)
    g.run_iam(FakeGcp(IAM_ROUTES), ctx)
    f = {x.check_id: x for x in ctx.findings}
    assert {"GCP-IAM-001", "GCP-IAM-002", "GCP-IAM-003", "GCP-IAM-004", "GCP-IAM-005", "GCP-ORG-001", "GCP-LOG-001"} <= set(f)
    assert f["GCP-IAM-005"].severity.value == "high"           # consumer gmail account with Editor
    assert f["GCP-IAM-003"].severity.value == "medium" and "abc123" in str(f["GCP-IAM-003"].evidence)
    assert "pass" in outcome(ctx, "GCP-IAM-003")                 # the clean SA


def test_iam_denied_records_errors():
    ctx = make_ctx(account_ref=P)
    g.run_iam(FakeGcp({}), ctx)
    assert not ctx.findings
    assert outcome(ctx, "GCP-IAM-002") == {"error"} and outcome(ctx, "GCP-IAM-003") == {"error"}


def test_firewall_network_and_instances():
    routes = {
        f"{g.CE}/projects/{P}/global/firewalls": {"items": [
            {"name": "allow-ssh", "network": "x/default", "sourceRanges": ["0.0.0.0/0"],
             "allowed": [{"IPProtocol": "tcp", "ports": ["22"]}]},
            {"name": "allow-all", "network": "x/prod", "sourceRanges": ["0.0.0.0/0"], "allowed": [{"IPProtocol": "all"}]},
            {"name": "internal", "network": "x/prod", "sourceRanges": ["10.0.0.0/8"], "allowed": [{"IPProtocol": "all"}]},
            {"name": "web", "network": "x/prod", "sourceRanges": ["0.0.0.0/0"],
             "allowed": [{"IPProtocol": "tcp", "ports": ["443"]}]},
            {"name": "off", "disabled": True, "sourceRanges": ["0.0.0.0/0"], "allowed": [{"IPProtocol": "all"}]}],
            "nextPageToken": "t2"},
        f"{g.CE}/projects/{P}/global/firewalls?pageToken=t2": {"items": [
            {"name": "db", "network": "x/prod", "sourceRanges": ["0.0.0.0/0"],
             "allowed": [{"IPProtocol": "tcp", "ports": ["5000-6000"]}]}]},
        f"{g.CE}/projects/{P}/global/networks": {"items": [{"name": "default"}, {"name": "prod"}]},
        f"{g.CE}/projects/{P}/aggregated/subnetworks": {"items": {"regions/asia-south1": {"subnetworks": [
            {"name": "s1", "selfLink": "s1", "region": "r/asia-south1"},
            {"name": "s2", "selfLink": "s2", "logConfig": {"enable": True}}]}}},
        f"{g.CE}/projects/{P}": {"commonInstanceMetadata": {"items": [{"key": "serial-port-enable", "value": "TRUE"}]}},
        f"{g.CE}/projects/{P}/aggregated/instances": {"items": {"zones/asia-south1-a": {"instances": [
            {"name": "web-1", "selfLink": "web-1", "zone": "z/asia-south1-a", "canIpForward": True,
             "networkInterfaces": [{"accessConfigs": [{"natIP": "34.1.2.3"}]}],
             "serviceAccounts": [{"email": "1-compute@developer.gserviceaccount.com",
                                  "scopes": ["https://www.googleapis.com/auth/cloud-platform"]}]},
            {"name": "safe", "selfLink": "safe", "zone": "z/asia-south1-a",
             "metadata": {"items": [{"key": "serial-port-enable", "value": "false"}]},
             "networkInterfaces": [{}], "serviceAccounts": [{"email": "app@x", "scopes": []}]}]},
            "zones/empty": {"warning": {"code": "NO_RESULTS_ON_PAGE"}}}},
    }
    ctx = make_ctx(account_ref=P)
    g.run_compute_network(FakeGcp(routes), ctx)
    fw = {x.resource_id.rsplit("/", 1)[-1]: x for x in ctx.findings if x.check_id == "GCP-NET-001"}
    assert set(fw) == {"allow-ssh", "allow-all", "db"}
    assert fw["allow-all"].severity.value == "critical" and fw["db"].severity.value == "critical"
    assert fw["allow-ssh"].severity.value == "high"
    got = {(x.check_id, x.resource_id) for x in ctx.findings}
    assert ("GCP-NET-003", "s1") in got and ("GCP-NET-003", "s2") not in got
    assert {("GCP-CE-001", "web-1"), ("GCP-CE-002", "web-1"), ("GCP-CE-004", "web-1"), ("GCP-CE-005", "web-1")} <= got
    assert not [x for x in got if x[1] == "safe"]
    assert "GCP-NET-002" in ids(ctx) and "GCP-CE-003" in ids(ctx)


def test_cloudsql_kms_gke():
    kr = f"projects/{P}/locations/global/keyRings/r1"
    routes = {
        f"{g.SQL}/projects/{P}/instances": {"items": [
            {"name": "db1", "region": "asia-south1", "settings": {
                "ipConfiguration": {"ipv4Enabled": True, "authorizedNetworks": [{"value": "0.0.0.0/0"}]},
                "backupConfiguration": {"enabled": False}}},
            {"name": "db2", "settings": {"ipConfiguration": {"ipv4Enabled": False},
                                         "backupConfiguration": {"enabled": True}}}]},
        f"{g.KMS}/projects/{P}/locations": {"locations": [{"locationId": "global"}]},
        f"{g.KMS}/projects/{P}/locations/global/keyRings": {"keyRings": [{"name": kr}]},
        f"{g.KMS}/{kr}/cryptoKeys": {"cryptoKeys": [
            {"name": f"{kr}/cryptoKeys/norot", "purpose": "ENCRYPT_DECRYPT"},
            {"name": f"{kr}/cryptoKeys/rot", "purpose": "ENCRYPT_DECRYPT", "rotationPeriod": "7776000s"}]},
        f"{g.KMS}/{kr}/cryptoKeys/norot:getIamPolicy": {"bindings": [
            {"role": "roles/cloudkms.cryptoKeyEncrypterDecrypter", "members": ["allUsers"]}]},
        f"{g.KMS}/{kr}/cryptoKeys/rot:getIamPolicy": {},
        f"{g.GKE}/projects/{P}/locations/-/clusters": {"clusters": [
            {"name": "c1", "location": "asia-south1", "legacyAbac": {"enabled": True},
             "nodePools": [{"name": "np", "config": {"serviceAccount": "default"}}]},
            {"name": "c2", "privateClusterConfig": {"enablePrivateEndpoint": True},
             "workloadIdentityConfig": {"workloadPool": f"{P}.svc.id.goog"},
             "nodePools": [{"name": "np2", "config": {"serviceAccount": "nodes@x"}}]}]},
    }
    ctx = make_ctx(account_ref=P)
    s = FakeGcp(routes)
    g.run_cloudsql(s, ctx)
    g.run_kms(s, ctx)
    g.run_gke(s, ctx)
    got = {(x.check_id, x.resource_id.rsplit("/", 1)[-1]) for x in ctx.findings}
    assert {("GCP-SQL-001", "db1"), ("GCP-SQL-002", "db1"), ("GCP-SQL-003", "db1")} <= got
    assert not [x for x in got if x[1] == "db2"]
    assert ("GCP-KMS-001", "norot") in got and ("GCP-KMS-001", "rot") not in got and ("GCP-KMS-002", "norot") in got
    assert {("GCP-GKE-001", "c1"), ("GCP-GKE-002", "c1"), ("GCP-GKE-003", "c1"), ("GCP-GKE-004", "c1")} <= got
    assert not [x for x in got if x[1] == "c2"]
    # only reads: no decrypt / connect / secret access calls
    assert all(m in ("GET", "POST") and not any(w in u for w in (":decrypt", ":encrypt", "secrets", "connect"))
               for m, u in s.calls)


def test_plugin_registers_modules_and_template_is_read_only():
    impl = [m.id for m in PLUGIN.modules() if m.status == "implemented"]
    assert {"iam", "compute_network", "cloudsql", "kms", "gke"} <= set(impl)
    perms = PLUGIN.permission_template(impl)["custom_role"]["includedPermissions"]
    bad = ("setIamPolicy", ".create", ".delete", ".update", "getAccessToken", "versions.access", "useToDecrypt", ".connect")
    assert not [p for p in perms if any(b in p for b in bad)]
