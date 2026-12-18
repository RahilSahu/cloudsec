"""Google Cloud provider plugin."""
from __future__ import annotations

from ...core.plugin import AuthError, AuthMethod, FieldSpec, Identity, ModuleSpec, ProviderPlugin, ScanContext
from .session import GcpHttpError, GcpSession, build_session

GCS_PERMS = ["storage.buckets.list", "storage.buckets.get", "storage.buckets.getIamPolicy",
             "resourcemanager.projects.get", "resourcemanager.projects.getIamPolicy", "storage.hmacKeys.list"]
MODULES = [
    ModuleSpec("gcs", "Cloud Storage security",
               "Public IAM/ACL grants, uniform bucket-level access, public access prevention, CMEK, versioning, "
               "soft delete/retention, usage and Data Access audit logs, CORS, website config, HMAC keys.", GCS_PERMS),
    ModuleSpec("gcs_anonymous_verification", "Anonymous access verification (opt-in)",
               "Unauthenticated objects.list (1 result) and object metadata GET to confirm public exposure. "
               "Never downloads object contents.", [], opt_in="anonymous_verification",
               opt_in_reason="Sends unauthenticated requests to your buckets."),
    ModuleSpec("gcs_data_inspection", "Sensitive file-name inspection (opt-in)",
               "Lists object names (bounded) and flags sensitive-looking names. Contents are never read.",
               ["storage.objects.list"], opt_in="data_inspection",
               opt_in_reason="Reads object names, which can themselves be sensitive."),
    ModuleSpec("iam", "Project IAM and service accounts",
               "Public members, service accounts with Owner/Editor, basic roles on users and consumer accounts, "
               "project-wide impersonation rights, user-managed service account keys and their age, the "
               "key-creation organisation policy, log sinks.",
               ["resourcemanager.projects.getIamPolicy", "iam.serviceAccounts.list", "iam.serviceAccountKeys.list",
                "orgpolicy.policy.get", "logging.sinks.list"]),
    ModuleSpec("compute_network", "VPC firewall and Compute Engine",
               "Firewall rules open to 0.0.0.0/0 on management/database ports or all ports, the default network, "
               "subnet flow logs, OS Login, instances on the default service account with full scope, serial "
               "ports, secure boot on public instances, IP forwarding.",
               ["compute.firewalls.list", "compute.networks.list", "compute.subnetworks.list",
                "compute.instances.list", "compute.projects.get"]),
    ModuleSpec("cloudsql", "Cloud SQL",
               "Public instances authorising 0.0.0.0/0, TLS not required, automated backups off. Database "
               "contents are never read.", ["cloudsql.instances.list"]),
    ModuleSpec("kms", "Cloud KMS",
               "Rotation period of symmetric keys and public members on key IAM policies. Keys are never used.",
               ["cloudkms.locations.list", "cloudkms.keyRings.list", "cloudkms.cryptoKeys.list",
                "cloudkms.cryptoKeys.getIamPolicy"]),
    ModuleSpec("gke", "Google Kubernetes Engine",
               "Public control plane without authorised networks, legacy ABAC, node pools on the default service "
               "account, Workload Identity. In-cluster RBAC and workloads are not inspected.",
               ["container.clusters.list"]),
]


class GcpPlugin(ProviderPlugin):
    id = "gcp"
    name = "Google Cloud"
    tier = 1
    status = "partial"
    summary = ("Cloud Storage, project IAM, VPC firewall/Compute Engine, Cloud SQL, Cloud KMS and GKE modules "
               "implemented and tested against fakes. Not validated against a live project.")

    def auth_methods(self) -> list[AuthMethod]:
        proj = FieldSpec("project_id", "Project ID", placeholder="my-project-123")
        return [
            AuthMethod("impersonation", "Service account impersonation (short-lived)", [
                proj, FieldSpec("target_service_account", "Service account email to impersonate")],
                preferred=True, short_lived=True, available=False,
                notes="The worker's own Google identity needs roles/iam.serviceAccountTokenCreator on the target. "
                      "Enable with CLOUDSEC_GCP_ALLOW_ADC=1 on a worker that has Application Default Credentials."),
            AuthMethod("workload_identity_federation", "Workload identity federation", [
                proj, FieldSpec("credential_config_json", "Credential configuration JSON", secret=True, multiline=True)],
                short_lived=True, available=False,
                notes="For workers running in AWS/Azure/OIDC environments; enable with CLOUDSEC_GCP_ALLOW_WIF=1."),
            AuthMethod("service_account_key", "Service account key (JSON)", [
                proj, FieldSpec("service_account_json", "Service account key JSON", secret=True, multiline=True)],
                notes="Long-lived key: create it only for this assessment and delete it afterwards."),
        ]

    def modules(self) -> list[ModuleSpec]:
        return MODULES

    def connect(self, auth_method: str, values: dict) -> GcpSession:
        return build_session(auth_method, values)

    def verify(self, session: GcpSession) -> Identity:
        try:
            proj = session.get(f"https://cloudresourcemanager.googleapis.com/v1/projects/{session.project_id}")
        except GcpHttpError as exc:
            raise AuthError("The identity cannot read this project (grant roles/viewer or roles/browser)"
                            if exc.status in (401, 403, 404) else f"Project lookup failed (HTTP {exc.status})") from None
        except Exception as exc:  # noqa: BLE001
            raise AuthError(f"Google rejected the credentials ({type(exc).__name__})") from None
        if proj.get("projectId") != session.project_id:
            raise AuthError("Project lookup returned a different project")
        warnings = []
        if session.method == "service_account_key":
            warnings.append("Service account keys are long-lived; delete the key when the assessment is finished.")
        if proj.get("lifecycleState") not in (None, "ACTIVE"):
            warnings.append(f"Project state is {proj.get('lifecycleState')}")
        return Identity(account_ref=session.project_id, principal=session.principal or "unknown",
                        details={"project_number": proj.get("projectNumber"), "name": proj.get("name")}, warnings=warnings)

    def check_permissions(self, session: GcpSession, module_ids: list[str]) -> dict:
        out = {}
        for mid in module_ids:
            spec = next((m for m in MODULES if m.id == mid), None)
            if spec is None:
                continue
            if not spec.permissions:
                out[mid] = {"status": "not_probed", "detail": "no permissions required"}
                continue
            proj_perms = [p for p in spec.permissions if p.startswith(("resourcemanager.", "storage.buckets.list", "storage.hmacKeys"))]
            try:
                r = session.post(f"https://cloudresourcemanager.googleapis.com/v1/projects/{session.project_id}:testIamPermissions",
                                 {"permissions": spec.permissions})
                have = set(r.get("permissions", []))
                missing = [p for p in spec.permissions if p not in have]
                out[mid] = {"status": "granted" if not missing else ("denied" if len(missing) == len(spec.permissions) else "partial"),
                            "missing": missing, "detail": "tested at project level"}
            except Exception as exc:  # noqa: BLE001
                out[mid] = {"status": "error", "detail": f"testIamPermissions failed ({type(exc).__name__})",
                            "checked": proj_perms}
        return out

    def permission_template(self, module_ids: list[str]) -> dict:
        perms = sorted({p for m in MODULES if m.id in module_ids for p in m.permissions})
        return {
            "custom_role": {"title": "CloudSec Assessor", "description": "Read-only CloudSec assessment role",
                            "stage": "GA", "includedPermissions": perms},
            "notes": ["A custom role keeps access minimal; avoid broad roles such as Editor or Owner.",
                      "storage.objects.get is never needed: object contents are not read.",
                      "Never add secretmanager.versions.access, iam.serviceAccountKeys.create, "
                      "iam.serviceAccounts.getAccessToken, cloudkms.cryptoKeyVersions.useToDecrypt or "
                      "cloudsql.instances.connect: the assessment needs none of them.",
                      "orgpolicy.policy.get only reads the effective policy; if your organisation does not allow "
                      "it, that one check is recorded as a permission error.",
                      "Prefer impersonation of this service account over downloading a JSON key."],
            "cli": [
                "gcloud iam roles create cloudsecAssessor --project <PROJECT_ID> --file role.yaml",
                "gcloud iam service-accounts create cloudsec-assessor --project <PROJECT_ID>",
                "gcloud projects add-iam-policy-binding <PROJECT_ID> --member serviceAccount:cloudsec-assessor@<PROJECT_ID>.iam.gserviceaccount.com --role projects/<PROJECT_ID>/roles/cloudsecAssessor",
            ],
        }

    def run_module(self, session: GcpSession, module_id: str, ctx: ScanContext) -> None:
        if module_id == "gcs":
            from .gcs import run_gcs
            return run_gcs(session, ctx)
        if module_id in ("gcs_anonymous_verification", "gcs_data_inspection"):
            return None
        from . import posture
        runner = {"iam": posture.run_iam, "compute_network": posture.run_compute_network,
                  "cloudsql": posture.run_cloudsql, "kms": posture.run_kms, "gke": posture.run_gke}.get(module_id)
        if runner is None:
            raise NotImplementedError(module_id)
        return runner(session, ctx)


PLUGIN = GcpPlugin()
