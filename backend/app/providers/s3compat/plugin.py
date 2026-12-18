"""S3-compatible storage providers: one plugin per service, sharing one engine.

Each service has its own capability profile (see engine.PROFILES) so that we
never assume it behaves exactly like AWS S3.
"""
from __future__ import annotations

from ...core.plugin import (AuthMethod, FieldSpec, Identity, ModuleSpec, ProviderPlugin, ProviderSession,
                            ScanContext)
from .engine import PROFILES, Profile, S3CompatSession, build_session, run_storage, verify_session

PERM_NOTES = {
    "do_spaces": ["Create a Spaces access key limited to read-only access on the buckets in scope "
                  "(Control Panel → Spaces Object Storage → Access Keys → Limited access, Read)."],
    "wasabi": ["Create a dedicated sub-user and attach the read-only policy shown here (bucket metadata only)."],
    "backblaze_b2": ["Create an application key with capabilities listBuckets, readBuckets, readBucketEncryption "
                     "(and listFiles only if you enable file-name inspection). Do not grant writeFiles or deleteFiles."],
    "cloudflare_r2": ["Create an R2 API token with 'Object Read only' permission scoped to the buckets in scope."],
    "linode": ["Create an Object Storage access key with Read Only access to the buckets in scope."],
    "vultr": ["Vultr keys are per subscription and cannot be scoped read-only; use a dedicated subscription for "
              "assessment where possible and rotate the key after the assessment."],
    "s3_custom": ["Create a user whose policy allows only the List/GetBucket* actions listed here."],
}
READ_ACTIONS = ["s3:ListAllMyBuckets", "s3:GetBucketAcl", "s3:GetBucketPolicy", "s3:GetBucketCORS",
                "s3:GetBucketVersioning", "s3:GetEncryptionConfiguration", "s3:GetLifecycleConfiguration"]


class S3CompatPlugin(ProviderPlugin):
    tier = 2
    status = "partial"

    def __init__(self, profile: Profile):
        self.profile = profile
        self.id = profile.id
        self.name = profile.name
        self.summary = (f"Bucket ACL, policy, CORS, versioning, encryption and lifecycle checks over the "
                        f"S3-compatible API, using a {profile.name}-specific capability profile. {profile.notes}").strip()

    def auth_methods(self) -> list[AuthMethod]:
        fields = [FieldSpec("access_key_id", "Access key ID"),
                  FieldSpec("secret_access_key", "Secret access key", secret=True)]
        if self.profile.id == "cloudflare_r2":
            fields.insert(0, FieldSpec("account_id", "Cloudflare account ID", help="32 hex characters"))
        elif self.profile.id == "s3_custom":
            fields.insert(0, FieldSpec("endpoint_url", "Endpoint URL", placeholder="https://minio.example.com"))
            fields.insert(1, FieldSpec("region", "Region", required=False, placeholder="us-east-1"))
        else:
            fields.insert(0, FieldSpec("region", "Region", placeholder=self.profile.regions[0],
                                       help="One of: " + ", ".join(self.profile.regions)))
        fields.append(FieldSpec("account_label", "Account label", required=False,
                                help="Optional stable name for this account (used to match scopes)."))
        return [AuthMethod("access_key", "Read-only access key", fields, preferred=True,
                           notes=" ".join(PERM_NOTES.get(self.profile.id, [])))]

    def modules(self) -> list[ModuleSpec]:
        return [
            ModuleSpec("storage", f"{self.profile.name} bucket security",
                       "ACL, bucket policy, CORS, versioning, encryption and lifecycle, as far as the service implements them.",
                       READ_ACTIONS),
            ModuleSpec("storage_anonymous_verification", "Anonymous access verification (opt-in)",
                       "Unsigned ListObjectsV2 (MaxKeys=1) to confirm public listing.", [],
                       opt_in="anonymous_verification", opt_in_reason="Sends unauthenticated requests to your buckets."),
            ModuleSpec("storage_data_inspection", "Sensitive file-name inspection (opt-in)",
                       "Lists object names (bounded) and flags sensitive-looking names. Contents are never read.",
                       ["s3:ListBucket"], opt_in="data_inspection",
                       opt_in_reason="Reads object names, which can themselves be sensitive."),
        ]

    def connect(self, auth_method: str, values: dict) -> S3CompatSession:
        sess = build_session(self.profile, values)
        sess.label = str(values.get("account_label") or "").strip()[:120]  # type: ignore[attr-defined]
        return sess

    def verify(self, session: S3CompatSession) -> Identity:
        label = getattr(session, "label", "")
        ref, owner = verify_session(session, label)
        warnings = []
        if self.profile.id == "vultr":
            warnings.append("Vultr keys cannot be limited to read-only; treat this key as sensitive and rotate it after use.")
        return Identity(account_ref=ref, principal=f"access key …{session.key_hash[-6:]} (hash)",
                        details={"endpoint": session.endpoint, "owner_id": owner, "region": session.region},
                        warnings=warnings)

    def check_permissions(self, session: ProviderSession, module_ids: list[str]) -> dict:
        return {m: {"status": "unknown", "detail": f"{self.profile.name} has no permission-simulation API; "
                                                  "missing permissions show as errors in the scan coverage."}
                for m in module_ids}

    def permission_template(self, module_ids: list[str]) -> dict:
        tpl = {"notes": PERM_NOTES.get(self.profile.id, []), "endpoint": self.profile.endpoint,
               "supported_checks": sorted(self.profile.caps)}
        if self.profile.id in ("wasabi", "s3_custom", "linode"):
            acts = list(READ_ACTIONS) + (["s3:ListBucket"] if "storage_data_inspection" in module_ids else [])
            tpl["policy"] = {"Version": "2012-10-17", "Statement": [
                {"Sid": "CloudSecReadOnly", "Effect": "Allow", "Action": acts, "Resource": "*"}]}
        return tpl

    def run_module(self, session: S3CompatSession, module_id: str, ctx: ScanContext) -> None:
        if module_id == "storage":
            return run_storage(session, ctx)
        if module_id.startswith("storage_"):
            return None
        raise NotImplementedError(module_id)


PLUGINS = [S3CompatPlugin(p) for p in PROFILES.values()]
