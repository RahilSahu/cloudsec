# Wasabi

Modules covered: storage, storage_anonymous_verification, storage_data_inspection

**Endpoint:** https://s3.{region}.wasabisys.com

**Supported checks:** acl, cors, lifecycle, logging, object_lock, policy, versioning

## Notes

- Create a dedicated sub-user and attach the read-only policy shown here (bucket metadata only).
