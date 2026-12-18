# Backblaze B2

Modules covered: storage, storage_anonymous_verification, storage_data_inspection

**Endpoint:** https://s3.{region}.backblazeb2.com

**Supported checks:** acl, cors, encryption, lifecycle, object_lock

## Notes

- Create an application key with capabilities listBuckets, readBuckets, readBucketEncryption (and listFiles only if you enable file-name inspection). Do not grant writeFiles or deleteFiles.
