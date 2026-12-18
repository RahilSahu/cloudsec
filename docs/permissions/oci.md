# Oracle Cloud Infrastructure

Modules covered: object_storage, object_storage_anonymous_verification, object_storage_data_inspection, iam, network

## Policy statements

File: `oci-policy-statements.txt`

```txt
Allow group CloudSecAssessors to inspect authentication-policies in tenancy
Allow group CloudSecAssessors to inspect compartments in tenancy
Allow group CloudSecAssessors to inspect groups in tenancy
Allow group CloudSecAssessors to inspect objectstorage-namespaces in tenancy
Allow group CloudSecAssessors to read buckets in tenancy
Allow group CloudSecAssessors to read cloud-guard-config in tenancy
Allow group CloudSecAssessors to read instances in tenancy
Allow group CloudSecAssessors to read log-content in tenancy
Allow group CloudSecAssessors to read log-groups in tenancy
Allow group CloudSecAssessors to read objects in tenancy where request.permission='OBJECT_INSPECT'
Allow group CloudSecAssessors to read policies in tenancy
Allow group CloudSecAssessors to read users in tenancy
Allow group CloudSecAssessors to read virtual-network-family in tenancy
```

## Notes

- Create group CloudSecAssessors with one dedicated API-key user.
- No 'manage' or 'use' verbs are needed; objects are never read (only OBJECT_INSPECT for name listing).
- 'read users' lists users, API key fingerprints and key dates; key values are never returned by OCI and Vault secret contents are never requested.

## Commands

```sh
oci iam group create --name CloudSecAssessors --description 'read-only assessment'
oci iam policy create --compartment-id <TENANCY_OCID> --name CloudSecAssessors --statements file://statements.json --description 'CloudSec read-only'
```
