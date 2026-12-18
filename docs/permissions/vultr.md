# Vultr Object Storage

Modules covered: storage, storage_anonymous_verification, storage_data_inspection

**Endpoint:** https://{region}.vultrobjects.com

**Supported checks:** acl, cors, lifecycle, policy, versioning

## Notes

- Vultr keys are per subscription and cannot be scoped read-only; use a dedicated subscription for assessment where possible and rotate the key after the assessment.
