# Other S3-compatible (custom endpoint, e.g. MinIO)

Modules covered: storage, storage_anonymous_verification, storage_data_inspection

**Endpoint:** 

**Supported checks:** acl, cors, encryption, lifecycle, policy, versioning

## Notes

- Create a user whose policy allows only the List/GetBucket* actions listed here.
