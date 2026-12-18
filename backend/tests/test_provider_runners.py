"""Runner wiring for Azure, GCP and OCI using the real SDK model classes / HTTP layer
with recorded-shape fake responses. Catches field-name drift between the SDKs and the rules."""
import json
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace

import pytest
import requests

from tests.conftest import make_ctx

NOW = datetime.now(timezone.utc)


# ---------------------------------------------------------------- Azure (real azure-mgmt-storage models)
def _azure_session():
    from azure.core.exceptions import HttpResponseError
    from azure.mgmt.storage import models as m

    acct = m.StorageAccount(location="centralindia", kind="StorageV2", sku=m.Sku(name="Standard_LRS"))
    acct.id = ("/subscriptions/00000000-0000-0000-0000-000000000001/resourceGroups/rg/providers/"
               "Microsoft.Storage/storageAccounts/leaky1")
    acct.name = "leaky1"
    acct.allow_blob_public_access = True
    acct.enable_https_traffic_only = False
    acct.minimum_tls_version = "TLS1_0"
    acct.network_rule_set = m.NetworkRuleSet(default_action="Allow")
    acct.encryption = m.Encryption(key_source="Microsoft.Storage")
    acct.primary_endpoints = m.Endpoints()
    acct.primary_endpoints.blob = "https://leaky1.blob.core.windows.net/"

    c1 = m.ListContainerItem()
    c1.name, c1.public_access = "backups", "Container"
    c2 = m.ListContainerItem()
    c2.name, c2.public_access = "private", "None"
    bsp = m.BlobServiceProperties(delete_retention_policy=m.DeleteRetentionPolicy(enabled=False),
                                  is_versioning_enabled=False)
    denied = HttpResponseError(message="AuthorizationFailed")
    denied.status_code = 403

    def arm_get(path, api_version):
        if path.endswith("/pricings/StorageAccounts"):
            return {"id": path, "name": "StorageAccounts", "properties": {"pricingTier": "Free"}}
        if "diagnosticSettings" in path:
            raise denied
        raise AssertionError(path)

    storage = SimpleNamespace(
        storage_accounts=SimpleNamespace(list=lambda: iter([acct])),
        blob_services=SimpleNamespace(get_service_properties=lambda rg, name: bsp),
        blob_containers=SimpleNamespace(list=lambda rg, name: iter([c1, c2])))
    return SimpleNamespace(subscription_id="00000000-0000-0000-0000-000000000001", credential=None,
                           storage=lambda: storage, arm_get=arm_get)


def test_azure_run_blob_with_sdk_models():
    from app.providers.azure.storage import run_blob
    ctx = make_ctx(account_ref="00000000-0000-0000-0000-000000000001")
    run_blob(_azure_session(), ctx)
    assets, F, cov = ctx.drain()
    got = {f.check_id for f in F}
    assert {"AZ-STG-001", "AZ-STG-002", "AZ-STG-003", "AZ-STG-004", "AZ-STG-006", "AZ-STG-009", "AZ-STG-010",
            "AZ-STG-012"} <= got, got
    # diagnostic settings were denied: recorded as an error, never as "logging missing"
    assert "AZ-STG-011" not in got and any(c[0] == "AZ-STG-011" and c[2] == "error" for c in cov)
    assert {a.name for a in assets} == {"leaky1", "leaky1/backups", "leaky1/private"}
    assert [a for a in assets if a.name == "leaky1"][0].exposure == "public"


def test_azure_normalizer_handles_rest_and_legacy_shapes():
    from app.providers.azure.storage import normalize
    rest = {"id": "x", "properties": {"supportsHttpsTrafficOnly": False, "networkAcls": {"defaultAction": "Allow"}},
            "tags": {"CostCenter": "A"}}
    legacy = {"id": "x", "enable_https_traffic_only": False, "network_rule_set": {"default_action": "Allow"},
              "tags": {"CostCenter": "A"}}
    assert normalize(rest) == normalize(legacy) == {"id": "x", "enable_https_traffic_only": False,
                                                    "network_rule_set": {"default_action": "Allow"},
                                                    "tags": {"CostCenter": "A"}}


def test_azure_run_respects_scope_exclusion():
    from app.providers.azure.storage import run_blob
    ctx = make_ctx(resource_filter=lambda t, n: n != "leaky1")
    run_blob(_azure_session(), ctx)
    assets, F, _ = ctx.drain()
    assert not assets and all(f.check_id == "AZ-STG-012" for f in F)


# ---------------------------------------------------------------- GCP (real google-cloud-storage client, fake HTTP)
class FakeAdapter(requests.adapters.BaseAdapter):
    def __init__(self, routes):
        super().__init__()
        self.routes, self.calls = routes, []

    def send(self, request, **kw):
        self.calls.append((request.method, request.url))
        for (method, frag), (status, body) in self.routes.items():
            if request.method == method and frag in request.url:
                break
        else:
            status, body = 404, {"error": {"code": 404, "message": "not found"}}
        r = requests.Response()
        r.status_code, r.url, r.request = status, request.url, request
        r._content = json.dumps(body).encode()
        r.headers["Content-Type"] = "application/json"
        return r

    def close(self):
        pass


def _gcp_session(routes):
    from google.auth.credentials import AnonymousCredentials
    from google.cloud import storage
    http = requests.Session()
    adapter = FakeAdapter(routes)
    http.mount("https://", adapter)
    http.is_mtls = False  # attribute google-auth AuthorizedSession provides
    client = storage.Client(project="acme-prod", credentials=AnonymousCredentials(), _http=http)

    def post(url, body):
        r = http.post(url, json=body)
        if r.status_code != 200:
            from app.providers.gcp.session import GcpHttpError
            raise GcpHttpError(r.status_code)
        return r.json()
    return SimpleNamespace(project_id="acme-prod", storage=lambda: client, post=post), adapter


GCP_ROUTES = {
    ("POST", "cloudresourcemanager.googleapis.com/v1/projects/acme-prod:getIamPolicy"): (200, {"bindings": []}),
    ("GET", "/projects/acme-prod/hmacKeys"): (200, {"items": [
        {"kind": "storage#hmacKeyMetadata", "accessId": "GOOG1EABCDEFGHIJK", "serviceAccountEmail": "sa@acme-prod.iam.gserviceaccount.com",
         "state": "ACTIVE", "timeCreated": (NOW - timedelta(days=400)).strftime("%Y-%m-%dT%H:%M:%S.%fZ")}]}),
    ("GET", "/storage/v1/b/open-b/iam"): (200, {"bindings": [{"role": "roles/storage.objectViewer", "members": ["allUsers"]}],
                                               "version": 3}),
    ("GET", "/storage/v1/b/safe-b/iam"): (403, {"error": {"code": 403, "message": "denied"}}),
    ("GET", "/storage/v1/b?"): (200, {"items": [
        {"kind": "storage#bucket", "name": "open-b", "location": "ASIA-SOUTH1",
         "iamConfiguration": {"uniformBucketLevelAccess": {"enabled": True}, "publicAccessPrevention": "inherited"},
         "versioning": {"enabled": False}},
        {"kind": "storage#bucket", "name": "safe-b", "location": "ASIA-SOUTH1",
         "iamConfiguration": {"uniformBucketLevelAccess": {"enabled": True}, "publicAccessPrevention": "enforced"},
         "versioning": {"enabled": True}, "softDeletePolicy": {"retentionDurationSeconds": "604800"},
         "encryption": {"defaultKmsKeyName": "projects/p/locations/l/keyRings/r/cryptoKeys/k"},
         "logging": {"logBucket": "logs"}}]}),
}


def test_gcp_run_gcs_with_sdk_http():
    from app.providers.gcp.gcs import run_gcs
    sess, adapter = _gcp_session(GCP_ROUTES)
    ctx = make_ctx(account_ref="acme-prod")
    run_gcs(sess, ctx)
    assets, F, cov = ctx.drain()
    by = {(f.check_id, f.resource_id.rsplit("/", 1)[-1]) for f in F}
    assert ("GCP-GCS-001", "open-b") in by and ("GCP-GCS-012", "acme-prod") in by
    assert ("GCP-GCS-008", "acme-prod") in by  # no Data Access audit logs configured for the project
    # IAM policy read denied for safe-b: an error, not "no public grants"
    assert any(c[0] == "GCP-GCS-001" and c[1].endswith("safe-b") and c[2] == "error" for c in cov)
    assert {a.name: a.exposure for a in assets}["open-b"] == "public"
    assert all(m in ("GET", "POST") for m, _ in adapter.calls)
    assert not [u for m, u in adapter.calls if m == "POST" and "storage.googleapis.com" in u]  # no writes to storage


# ---------------------------------------------------------------- OCI (real oci models + Response)
def _oci_session():
    import oci
    from oci.response import Response
    osm = oci.object_storage.models
    ten = "ocid1.tenancy.oc1..aaaa"

    def resp(data):
        return Response(200, {}, data, None)

    comp = oci.identity.models.Compartment(id="ocid1.compartment.oc1..c1", name="prod", lifecycle_state="ACTIVE")
    bucket = osm.Bucket(name="open", namespace="ns", compartment_id=comp.id, public_access_type="ObjectRead",
                        versioning="Disabled", object_events_enabled=False, storage_tier="Standard", approximate_count=3)
    par = osm.PreauthenticatedRequestSummary(id="par-secret-id", name="share", access_type="AnyObjectRead",
                                             time_expires=NOW + timedelta(days=3000), bucket_listing_action="ListObjects")
    clients = {
        "oci.identity.IdentityClient": SimpleNamespace(list_compartments=lambda *a, **k: resp([comp])),
        "oci.object_storage.ObjectStorageClient": SimpleNamespace(
            get_namespace=lambda: resp("ns"),
            list_buckets=lambda ns, cid, **k: resp([osm.BucketSummary(name="open", namespace="ns", compartment_id=cid)]
                                                   if cid == comp.id else []),
            get_bucket=lambda ns, name, **k: resp(bucket),
            list_preauthenticated_requests=lambda ns, name, **k: resp([par]),
            list_retention_rules=lambda ns, name: resp(osm.RetentionRuleCollection(items=[]))),
        "oci.cloud_guard.CloudGuardClient": SimpleNamespace(
            get_configuration=lambda t: resp(oci.cloud_guard.models.Configuration(status="DISABLED", reporting_region="ap-mumbai-1"))),
        "oci.logging.LoggingManagementClient": SimpleNamespace(list_log_groups=lambda cid, **k: resp([]),
                                                               list_logs=lambda gid, **k: resp([])),
    }
    return SimpleNamespace(tenancy=ten, region="ap-mumbai-1", client=lambda path: clients[path])


def test_oci_run_object_storage_with_sdk_models():
    from app.providers.oci.objectstorage import run_object_storage
    ctx = make_ctx(account_ref="ocid1.tenancy.oc1..aaaa")
    run_object_storage(_oci_session(), ctx, http_get=lambda url: pytest.fail("anonymous probe must not run without opt-in"))
    assets, F, cov = ctx.drain()
    got = {f.check_id for f in F}
    assert {"OCI-OS-001", "OCI-OS-002", "OCI-OS-003", "OCI-OS-004", "OCI-OS-005", "OCI-OS-006", "OCI-OS-007",
            "OCI-OS-008"} <= got, got
    assert "par-secret-id" not in json.dumps([f.evidence for f in F] + [f.technical_details for f in F], default=str)
    assert assets[0].exposure == "public"


def test_oci_anonymous_probe_opt_in():
    from app.providers.oci.objectstorage import run_object_storage
    urls = []

    def http_get(url):
        urls.append(url)
        return 200, {"objects": [{"name": "a"}]}
    ctx = make_ctx(options={"anonymous_verification": True}, scope_flags={"allow_anonymous_verification": True})
    run_object_storage(_oci_session(), ctx, http_get=http_get)
    _, F, _ = ctx.drain()
    assert urls == ["https://objectstorage.ap-mumbai-1.oraclecloud.com/n/ns/b/open/o?limit=1"]
    assert any(f.check_id == "OCI-OS-009" and f.validation.value == "confirmed" for f in F)


def test_gcp_runner_makes_no_unrequested_background_calls():
    import time
    from app.providers.gcp.gcs import run_gcs
    sess, adapter = _gcp_session(GCP_ROUTES)
    run_gcs(sess, make_ctx(account_ref="acme-prod"))
    time.sleep(0.3)
    assert not [u for _, u in adapter.calls if "projection=noAcl" in u]
