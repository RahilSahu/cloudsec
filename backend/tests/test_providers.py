"""Azure Blob, Google Cloud Storage, OCI Object Storage, S3-compatible and DigitalOcean
rule engines, exercised with recorded-shape snapshots (no live cloud accounts)."""
import copy
import json
from datetime import datetime, timedelta, timezone

import pytest

from app.core.plugin import AuthError
from app.core.registry import registry
from tests.conftest import make_ctx

NOW = datetime.now(timezone.utc)


def ids(findings):
    return {f.check_id for f in findings}


def high(findings):
    return [f for f in findings if f.severity.value in ("high", "critical")]


# ---------------------------------------------------------------- registry contract
def test_every_provider_honest_about_status():
    for pid, p in registry().items():
        mods = p.modules()
        impl = [m for m in mods if m.status == "implemented"]
        if p.status == "planned":
            assert not impl and not p.auth_methods(), pid
            with pytest.raises(AuthError):
                p.connect("x", {})
        else:
            assert impl, f"{pid} claims support but has no implemented module"


@pytest.mark.parametrize("pid", [p for p in registry() if registry()[p].status != "planned"])
def test_permission_templates_have_no_write_actions(pid):
    p = registry()[pid]
    t = p.permission_template([m.id for m in p.modules()])
    t.pop("notes", None)  # prose such as "do not grant writeFiles" is guidance, not a permission
    tpl = json.dumps(t).lower()
    for bad in ("s3:put", "s3:delete", '"s3:*"', "listkeys/action\"", "storage.objects.get\"", "storage.objects.delete",
                "manage buckets", "manage objects", "roles/owner\"", "roles/editor\"", "write"):
        if bad == "write" and pid == "azure":
            continue  # Azure template lists write actions only under NotActions
        assert bad not in tpl or "notactions" in tpl, (pid, bad)


@pytest.mark.parametrize("pid", [p for p in registry() if registry()[p].status != "planned"])
def test_secret_fields_are_marked_secret(pid):
    p = registry()[pid]
    for m in p.auth_methods():
        for f in m.fields:
            if any(k in f.name for k in ("secret", "private_key", "token", "passphrase", "password", "json")):
                assert f.secret, (pid, m.id, f.name)


# ---------------------------------------------------------------- Azure
AZ_SUB = {"subscription_id": "00000000-0000-0000-0000-000000000001", "defender_storage": {"pricing_tier": "Standard"}}
AZ_SECURE = {
    "id": "/subscriptions/00000000-0000-0000-0000-000000000001/resourceGroups/rg/providers/Microsoft.Storage/storageAccounts/secure1",
    "name": "secure1", "resource_group": "rg", "location": "centralindia", "kind": "StorageV2", "sku": "Standard_LRS",
    "props": {"allow_blob_public_access": False, "enable_https_traffic_only": True, "minimum_tls_version": "TLS1_2",
              "allow_shared_key_access": False, "public_network_access": "Disabled",
              "network_rule_set": {"default_action": "Deny", "ip_rules": []},
              "private_endpoint_connections": [{"id": "pe1"}],
              "encryption": {"key_source": "Microsoft.Keyvault", "require_infrastructure_encryption": True},
              "key_policy": {"key_expiration_period_in_days": 90}, "sas_policy": {"sas_expiration_period": "1.00:00:00"},
              "key_creation_time": {"key1": (NOW - timedelta(days=10)).isoformat(), "key2": (NOW - timedelta(days=10)).isoformat()},
              "allow_cross_tenant_replication": False, "immutable_storage_with_versioning": {"enabled": True},
              "primary_endpoints": {"blob": "https://secure1.blob.core.windows.net/"}},
    "containers": [{"name": "data", "public_access": "None"}],
    "blob_service": {"delete_retention_policy": {"enabled": True, "days": 14},
                     "container_delete_retention_policy": {"enabled": True, "days": 14},
                     "is_versioning_enabled": True, "cors": {"cors_rules": []}},
    "diagnostics": [{"logs": [{"category_group": "allLogs", "enabled": True}]}],
}


def az_insecure():
    s = copy.deepcopy(AZ_SECURE)
    s["name"] = "leaky1"
    s["id"] = s["id"].replace("secure1", "leaky1")
    p = s["props"]
    p.update(allow_blob_public_access=True, enable_https_traffic_only=False, minimum_tls_version="TLS1_0",
             allow_shared_key_access=True, public_network_access="Enabled",
             network_rule_set={"default_action": "Allow"}, private_endpoint_connections=[],
             encryption={"key_source": "Microsoft.Storage"}, key_policy=None, sas_policy=None,
             allow_cross_tenant_replication=True,
             primary_endpoints={"blob": "https://leaky1.blob.core.windows.net/", "web": "https://leaky1.z29.web.core.windows.net/"})
    s["containers"] = [{"name": "backups", "public_access": "Container"}, {"name": "private", "public_access": "None"},
                       {"name": "$web", "public_access": "None"}]
    s["blob_service"] = {"delete_retention_policy": {"enabled": False}, "container_delete_retention_policy": {"enabled": False},
                         "is_versioning_enabled": False,
                         "cors": {"cors_rules": [{"allowed_origins": ["*"], "allowed_methods": ["GET", "PUT"]}]}}
    s["diagnostics"] = []
    return s


def test_azure_secure_account_has_no_actionable_findings():
    from app.providers.azure.storage import evaluate_account
    F, cov, exposure = evaluate_account(AZ_SECURE, AZ_SUB)
    assert not [f for f in F if f.severity.value != "info"], [(f.check_id, f.title) for f in F]
    assert exposure == "private"
    assert not [c for c in cov if c[1] == "error"]


def test_azure_insecure_account():
    from app.providers.azure.storage import evaluate_account
    F, cov, exposure = evaluate_account(az_insecure(), {**AZ_SUB, "defender_storage": {"pricing_tier": "Free"}})
    assert {"AZ-STG-001", "AZ-STG-002", "AZ-STG-003", "AZ-STG-004", "AZ-STG-006", "AZ-STG-009", "AZ-STG-010",
            "AZ-STG-011", "AZ-STG-012", "AZ-STG-013", "AZ-STG-015", "AZ-STG-020"} <= ids(F)
    pub = [f for f in F if f.check_id == "AZ-STG-002"]
    assert len(pub) == 1 and pub[0].resource_id.endswith("/containers/backups") and pub[0].validation.value == "potential"
    assert exposure == "public"
    assert any(c[0] == "AZ-STG-002" and c[3].endswith("/containers/private") for c in cov if len(c) > 3)


def test_azure_container_public_but_blocked_by_account_is_latent_only():
    from app.providers.azure.storage import evaluate_account
    s = copy.deepcopy(AZ_SECURE)
    s["containers"] = [{"name": "old", "public_access": "Blob"}]
    F, _, exposure = evaluate_account(s, AZ_SUB)
    f = [x for x in F if x.check_id == "AZ-STG-002"][0]
    assert f.severity.value == "low" and f.validation.value == "informational" and exposure == "private"


def test_azure_unreadable_is_error_not_pass():
    from app.providers.azure.storage import UNKNOWN, evaluate_account
    s = copy.deepcopy(AZ_SECURE)
    s["containers"] = UNKNOWN
    s["diagnostics"] = UNKNOWN
    F, cov, exposure = evaluate_account(s, AZ_SUB)
    errs = {c[0] for c in cov if c[1] == "error"}
    assert {"AZ-STG-002", "AZ-STG-011"} <= errs and exposure == "unknown"
    assert "AZ-STG-011" not in ids(F)


def test_azure_anonymous_confirmation_and_names():
    from app.providers.azure.storage import evaluate_account
    anon = {"backups": {"list": {"allowed": True, "detail": "HTTP 200"}, "read": {"allowed": True, "detail": "HTTP 200"}},
            "private": {"list": {"allowed": False, "detail": "ResourceNotFound"}, "read": None}}
    insp = {"backups": [{"key": "db/prod-2026.bak"}, {"key": "terraform.tfstate"}]}
    F, cov, _ = evaluate_account(az_insecure(), AZ_SUB, anon=anon, inspection=insp)
    conf = [f for f in F if f.validation.value == "confirmed"]
    assert {"AZ-STG-017", "AZ-STG-018"} <= {f.check_id for f in conf}
    sens = [f for f in F if f.check_id == "AZ-STG-019"]
    assert sens and all(f.severity.value in ("high", "critical") for f in sens)


def test_azure_connect_validation():
    p = registry()["azure"]
    with pytest.raises(AuthError):
        p.connect("client_secret", {"tenant_id": "nope", "client_id": "x", "client_secret": "y", "subscription_id": "z"})
    with pytest.raises(AuthError):
        p.connect("managed_identity", {"subscription_id": "00000000-0000-0000-0000-000000000001",
                                       "tenant_id": "00000000-0000-0000-0000-000000000002"})


# ---------------------------------------------------------------- Google Cloud Storage
GCS_PROJECT = {"project_id": "acme-prod", "audit_configs": [{"service": "storage.googleapis.com", "auditLogConfigs": [
    {"logType": "DATA_READ"}, {"logType": "DATA_WRITE"}]}], "hmac_keys": []}
GCS_SECURE = {"id": "//storage.googleapis.com/projects/_/buckets/secure-b", "name": "secure-b", "location": "ASIA-SOUTH1",
              "props": {"iamConfiguration": {"uniformBucketLevelAccess": {"enabled": True},
                                             "publicAccessPrevention": "enforced"},
                        "encryption": {"defaultKmsKeyName": "projects/p/locations/l/keyRings/r/cryptoKeys/k"},
                        "versioning": {"enabled": True}, "softDeletePolicy": {"retentionDurationSeconds": "604800"},
                        "logging": {"logBucket": "logs-b"}},
              "iam": {"bindings": [{"role": "roles/storage.objectViewer", "members": ["group:eng@acme.com"]}]}}


def test_gcs_acl_only_public_is_003():
    from app.providers.gcp.gcs import evaluate_bucket
    s = gcs_public()
    s["iam"] = {"bindings": []}
    assert "GCP-GCS-003" in ids(evaluate_bucket(s, GCS_PROJECT)[0])


def gcs_public():
    s = copy.deepcopy(GCS_SECURE)
    s["name"], s["id"] = "open-b", s["id"].replace("secure-b", "open-b")
    s["props"]["iamConfiguration"] = {"uniformBucketLevelAccess": {"enabled": False}, "publicAccessPrevention": "inherited"}
    s["props"]["acl"] = [{"entity": "allUsers", "role": "READER"}]
    s["props"].pop("encryption")
    s["props"]["versioning"] = {"enabled": False}
    s["props"]["softDeletePolicy"] = {"retentionDurationSeconds": "0"}
    s["props"].pop("logging")
    s["props"]["cors"] = [{"origin": ["*"], "method": ["PUT", "GET"]}]
    s["props"]["website"] = {"mainPageSuffix": "index.html"}
    s["iam"] = {"bindings": [{"role": "roles/storage.objectViewer", "members": ["allUsers"]},
                             {"role": "roles/storage.legacyBucketReader", "members": ["allAuthenticatedUsers"]}]}
    return s


def test_gcs_secure_bucket():
    from app.providers.gcp.gcs import evaluate_bucket
    F, cov, exposure = evaluate_bucket(GCS_SECURE, GCS_PROJECT)
    assert not [f for f in F if f.severity.value != "info"], [(f.check_id, f.title) for f in F]
    assert exposure == "private"


def test_gcs_public_bucket():
    from app.providers.gcp.gcs import evaluate_bucket
    F, cov, exposure = evaluate_bucket(gcs_public(), {**GCS_PROJECT, "audit_configs": []})
    # allUsers via IAM and via ACL is reported once (GCP-GCS-001) with both grant paths in the evidence
    assert {"GCP-GCS-001", "GCP-GCS-002", "GCP-GCS-004", "GCP-GCS-006", "GCP-GCS-007",
            "GCP-GCS-008"} <= ids(F)
    assert exposure == "public"
    assert high([f for f in F if f.check_id == "GCP-GCS-001"])


def test_gcs_public_binding_neutralised_by_pap_is_informational():
    from app.providers.gcp.gcs import evaluate_bucket
    s = gcs_public()
    s["props"]["iamConfiguration"]["publicAccessPrevention"] = "enforced"
    s["props"]["acl"] = []
    F, _, exposure = evaluate_bucket(s, GCS_PROJECT)
    f = [x for x in F if x.check_id == "GCP-GCS-001"]
    assert f and all(x.validation.value == "informational" for x in f) and exposure != "public"


def test_gcs_external_principals_only_with_org_domains():
    from app.providers.gcp.gcs import evaluate_bucket
    s = copy.deepcopy(GCS_SECURE)
    s["iam"]["bindings"].append({"role": "roles/storage.objectAdmin", "members": ["user:someone@gmail.com"]})
    assert "GCP-GCS-011" not in ids(evaluate_bucket(s, GCS_PROJECT)[0])
    assert "GCP-GCS-011" in ids(evaluate_bucket(s, GCS_PROJECT, org_domains=["acme.com"])[0])


def test_gcs_hmac_keys():
    from app.providers.gcp.gcs import evaluate_project
    old = (NOW - timedelta(days=200)).isoformat()
    F, _ = evaluate_project({**GCS_PROJECT, "hmac_keys": [{"access_id": "GOOG1EXAMPLEXYZ", "state": "ACTIVE",
                                                           "time_created": old, "service_account_email": "sa@x.iam.gserviceaccount.com"}]})
    assert "GCP-GCS-012" in ids(F) and F[0].severity.value == "medium"
    assert "GOOG1EXAMPLEXYZ" not in F[0].technical_details  # only a prefix of the access id is shown


def test_gcs_anonymous_confirmed():
    from app.providers.gcp.gcs import evaluate_bucket
    F, _, _ = evaluate_bucket(gcs_public(), GCS_PROJECT, anon={"list": {"allowed": True, "detail": "HTTP 200"},
                                                               "read": {"allowed": False, "detail": "403"}})
    assert any(f.check_id == "GCP-GCS-013" and f.validation.value == "confirmed" for f in F)


def test_gcp_wif_rejects_untrusted_urls(monkeypatch):
    p = registry()["gcp"]
    monkeypatch.setenv("CLOUDSEC_GCP_ALLOW_WIF", "1")
    cfg = {"type": "external_account", "audience": "//iam.googleapis.com/x", "subject_token_type": "urn:ietf:params:oauth:token-type:jwt",
           "token_url": "http://169.254.169.254/token", "credential_source": {"file": "/etc/passwd"}}
    with pytest.raises(AuthError):
        p.connect("workload_identity_federation", {"project_id": "acme-prod", "wif_config_json": json.dumps(cfg)})


def test_gcp_sa_key_validation():
    p = registry()["gcp"]
    with pytest.raises(AuthError):
        p.connect("service_account_key", {"project_id": "acme-prod", "service_account_json": "{\"type\": \"authorized_user\"}"})


# ---------------------------------------------------------------- OCI Object Storage
OCI_TEN = {"tenancy": "ocid1.tenancy.oc1..aaaa", "namespace": "ns", "cloud_guard": {"status": "ENABLED"},
           "os_logs": [{"is_enabled": True, "configuration": {"source": {"resource": "secure", "category": c}}}
                       for c in ("read", "write")]}
OCI_SECURE = {"id": "oci:objectstorage:ap-mumbai-1:ns:secure", "name": "secure", "namespace": "ns", "region": "ap-mumbai-1",
              "bucket": {"public_access_type": "NoPublicAccess", "kms_key_id": "ocid1.key.oc1..k", "versioning": "Enabled",
                         "object_events_enabled": True, "storage_tier": "Standard", "approximate_count": 10},
              "pars": [], "retention": {"items": [{"display_name": "r"}]}}


def oci_open():
    s = copy.deepcopy(OCI_SECURE)
    s["name"], s["id"] = "open", s["id"].replace("secure", "open")
    s["bucket"].update(public_access_type="ObjectReadWithoutList", kms_key_id=None, versioning="Disabled",
                       object_events_enabled=False)
    s["pars"] = [{"id": "par1", "name": "share", "access_type": "AnyObjectReadWrite", "object_name": None,
                  "time_expires": (NOW + timedelta(days=3650)).isoformat(), "bucket_listing_action": "ListObjects"}]
    s["retention"] = {"items": []}
    return s


def test_oci_secure_bucket():
    from app.providers.oci.objectstorage import evaluate_bucket
    F, cov, exposure = evaluate_bucket(OCI_SECURE, OCI_TEN)
    assert not [f for f in F if f.severity.value != "info"], [(f.check_id, f.title) for f in F]
    assert exposure == "private"


def test_oci_open_bucket_and_par():
    from app.providers.oci.objectstorage import evaluate_bucket, evaluate_tenancy
    F, _, exposure = evaluate_bucket(oci_open(), {**OCI_TEN, "os_logs": []})
    assert {"OCI-OS-001", "OCI-OS-002", "OCI-OS-003", "OCI-OS-004", "OCI-OS-005", "OCI-OS-006", "OCI-OS-007"} <= ids(F)
    assert exposure == "public"
    par = [f for f in F if f.check_id == "OCI-OS-002"][0]
    assert "par1" not in json.dumps(par.evidence)  # PAR ids are bearer secrets: only a hash is kept
    F2, _ = evaluate_tenancy({**OCI_TEN, "cloud_guard": {"status": "DISABLED"}})
    assert "OCI-OS-008" in ids(F2)


def test_oci_connect_validation():
    p = registry()["oci"]
    with pytest.raises(AuthError):
        p.connect("api_key", {"tenancy_ocid": "ocid1.user.oc1..x", "region": "ap-mumbai-1"})
    with pytest.raises(AuthError):
        p.connect("instance_principal", {"tenancy_ocid": "ocid1.tenancy.oc1..aaaa", "region": "ap-mumbai-1"})


# ---------------------------------------------------------------- S3-compatible
def s3c_snap(**kw):
    base = {"id": "wasabi:s3.us-east-1.wasabisys.com:b", "name": "b", "region": "us-east-1",
            "acl": {"Grants": [{"Grantee": {"Type": "CanonicalUser", "ID": "o"}, "Permission": "FULL_CONTROL"}]},
            "policy": None, "cors": None, "versioning": {"Status": "Enabled"}, "encryption": None,
            "lifecycle": {"Rules": [{"ID": "x"}]}}
    base.update(kw)
    return base


def test_s3compat_public_acl_and_always_encrypted():
    from app.providers.s3compat.engine import ALL_USERS, PROFILES, evaluate_bucket
    snap = s3c_snap(acl={"Grants": [{"Grantee": {"Type": "Group", "URI": ALL_USERS}, "Permission": "READ"}]})
    F, cov, exposure = evaluate_bucket(snap, PROFILES["wasabi"])
    assert "S3C-001" in ids(F) and exposure == "public"
    assert ("S3C-005", "pass", "Wasabi encrypts all data at rest") in cov


def test_s3compat_unsupported_api_is_skipped_not_pass():
    from app.providers.s3compat.engine import PROFILES, Collector

    class Sess:
        profile = PROFILES["cloudflare_r2"]
        endpoint = "https://0123456789abcdef0123456789abcdef.r2.cloudflarestorage.com"
        region = "auto"
        client = None
    ctx = make_ctx()
    r = Collector(Sess(), ctx).call("S3C-001", "rid", "acl", lambda **k: {})
    assert r == "UNSUPPORTED"
    assert ctx.drain()[2][0][2] == "skipped"


def test_s3compat_b2_missing_encryption():
    from app.providers.s3compat.engine import PROFILES, evaluate_bucket
    F, _, _ = evaluate_bucket(s3c_snap(policy="UNSUPPORTED", versioning="UNSUPPORTED"), PROFILES["backblaze_b2"])
    assert "S3C-005" in ids(F) and "S3C-004" not in ids(F)


def test_s3compat_custom_endpoint_ssrf_guard():
    p = registry()["s3_custom"]
    for ep in ("http://169.254.169.254", "https://127.0.0.1:9000", "https://localhost", "file:///etc/passwd"):
        with pytest.raises(AuthError):
            p.connect("access_key", {"endpoint_url": ep, "access_key_id": "a", "secret_access_key": "b"})


def test_s3compat_region_and_r2_account_validation():
    with pytest.raises(AuthError):
        registry()["do_spaces"].connect("access_key", {"region": "mars1", "access_key_id": "a", "secret_access_key": "b"})
    with pytest.raises(AuthError):
        registry()["cloudflare_r2"].connect("access_key", {"account_id": "../evil", "access_key_id": "a",
                                                           "secret_access_key": "b"})


# ---------------------------------------------------------------- DigitalOcean
def test_digitalocean_network_rules():
    from app.providers.digitalocean.plugin import DoSession, run_network
    data = {
        "/v2/firewalls": {"firewalls": [
            {"id": "fw1", "name": "web", "droplet_ids": [1], "tags": [], "inbound_rules": [
                {"protocol": "tcp", "ports": "443", "sources": {"addresses": ["0.0.0.0/0"]}},
                {"protocol": "tcp", "ports": "22", "sources": {"addresses": ["0.0.0.0/0", "::/0"]}}]},
            {"id": "fw2", "name": "internal", "droplet_ids": [3], "tags": [], "inbound_rules": [
                {"protocol": "tcp", "ports": "5432", "sources": {"addresses": ["10.10.0.0/16"]}}]}]},
        "/v2/droplets": {"droplets": [
            {"id": 1, "name": "web-1", "region": {"slug": "blr1"}, "tags": [],
             "networks": {"v4": [{"type": "public", "ip_address": "203.0.113.10"}]}},
            {"id": 2, "name": "naked", "region": {"slug": "blr1"}, "tags": [],
             "networks": {"v4": [{"type": "public", "ip_address": "203.0.113.11"}]}},
            {"id": 3, "name": "db", "region": {"slug": "blr1"}, "tags": [],
             "networks": {"v4": [{"type": "private", "ip_address": "10.10.0.5"}]}}]},
        "/v2/databases": {"databases": [{"id": "d1", "name": "pg", "engine": "pg", "region": "blr1"},
                                        {"id": "d2", "name": "redis", "engine": "redis", "region": "blr1"}]},
        "/v2/databases/d1/firewall": {"rules": [{"type": "droplet", "value": "3"}]},
        "/v2/databases/d2/firewall": {"rules": []},
    }
    sess = DoSession(token="x", get_fn=lambda path, params: data[path])
    ctx = make_ctx(account_ref="team-uuid")
    run_network(sess, ctx)
    assets, F, cov = ctx.drain()
    got = {(f.check_id, f.resource_id) for f in F}
    assert ("DO-NET-001", "do:firewall:fw1") in got and ("DO-NET-001", "do:firewall:fw2") not in got
    assert ("DO-NET-002", "do:droplet:2") in got and ("DO-NET-002", "do:droplet:1") not in got
    assert ("DO-DB-001", "do:database:d2") in got and ("DO-DB-001", "do:database:d1") not in got
    fw1 = [f for f in F if f.resource_id == "do:firewall:fw1"][0]
    assert "22" in fw1.technical_details and "443" not in fw1.technical_details


def test_digitalocean_token_scope_error_is_recorded():
    from app.providers.digitalocean.plugin import DoHttpError, DoSession, run_network

    def get(path, params):
        raise DoHttpError(403)
    ctx = make_ctx()
    run_network(DoSession(token="x", get_fn=get), ctx)
    _, F, cov = ctx.drain()
    assert not F and {c[2] for c in cov} == {"error"}


def test_digitalocean_token_format():
    with pytest.raises(AuthError):
        registry()["digitalocean"].connect("api_token", {"token": "not a token"})


def test_export_permissions_writes_valid_read_only_templates(tmp_path):
    import json
    from app.cli import main
    assert main(["export-permissions", str(tmp_path)]) == 0
    pol = json.loads((tmp_path / "aws-permissions-policy.json").read_text())
    actions = [a for st in pol["Statement"] if st["Effect"] == "Allow" for a in st["Action"]]
    writes = [a for a in actions if a.split(":")[1].startswith(("Put", "Delete", "Create", "Update", "Attach"))]
    assert actions and not writes
    assert any(st["Effect"] == "Deny" and "s3:GetObject" in st["Action"] for st in pol["Statement"])
    role = json.loads((tmp_path / "azure-custom-role.json").read_text())
    assert "Microsoft.Storage/storageAccounts/listKeys/action" in role["NotActions"]
    assert "storage.objects.get" not in (tmp_path / "gcp-custom-role.json").read_text()
    assert (tmp_path / "README.md").exists()
