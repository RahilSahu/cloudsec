# Google Cloud

Modules covered: gcs, gcs_anonymous_verification, gcs_data_inspection, iam, compute_network, cloudsql, kms, gke

## Custom role definition

File: `gcp-custom-role.json`

```json
{
  "title": "CloudSec Assessor",
  "description": "Read-only CloudSec assessment role",
  "stage": "GA",
  "includedPermissions": [
    "cloudkms.cryptoKeys.getIamPolicy",
    "cloudkms.cryptoKeys.list",
    "cloudkms.keyRings.list",
    "cloudkms.locations.list",
    "cloudsql.instances.list",
    "compute.firewalls.list",
    "compute.instances.list",
    "compute.networks.list",
    "compute.projects.get",
    "compute.subnetworks.list",
    "container.clusters.list",
    "iam.serviceAccountKeys.list",
    "iam.serviceAccounts.list",
    "logging.sinks.list",
    "orgpolicy.policy.get",
    "resourcemanager.projects.get",
    "resourcemanager.projects.getIamPolicy",
    "storage.buckets.get",
    "storage.buckets.getIamPolicy",
    "storage.buckets.list",
    "storage.hmacKeys.list",
    "storage.objects.list"
  ]
}
```

## Notes

- A custom role keeps access minimal; avoid broad roles such as Editor or Owner.
- storage.objects.get is never needed: object contents are not read.
- Never add secretmanager.versions.access, iam.serviceAccountKeys.create, iam.serviceAccounts.getAccessToken, cloudkms.cryptoKeyVersions.useToDecrypt or cloudsql.instances.connect: the assessment needs none of them.
- orgpolicy.policy.get only reads the effective policy; if your organisation does not allow it, that one check is recorded as a permission error.
- Prefer impersonation of this service account over downloading a JSON key.

## Commands

```sh
gcloud iam roles create cloudsecAssessor --project <PROJECT_ID> --file role.yaml
gcloud iam service-accounts create cloudsec-assessor --project <PROJECT_ID>
gcloud projects add-iam-policy-binding <PROJECT_ID> --member serviceAccount:cloudsec-assessor@<PROJECT_ID>.iam.gserviceaccount.com --role projects/<PROJECT_ID>/roles/cloudsecAssessor
```
