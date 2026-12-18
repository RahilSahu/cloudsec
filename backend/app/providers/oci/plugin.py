"""Oracle Cloud Infrastructure provider plugin (Object Storage + tenancy controls)."""
from __future__ import annotations

import os
import re
from dataclasses import dataclass, field
from typing import Any

from ...core.plugin import (AuthError, AuthMethod, FieldSpec, Identity, ModuleSpec, ProviderPlugin, ProviderSession,
                            ScanContext)

OCID = re.compile(r"^ocid1\.[a-z0-9]+\.[a-z0-9-]*\.[a-z0-9-]*\.[a-z0-9]+$")
REGION = re.compile(r"^[a-z]{2,3}-[a-z]+-\d$")
FP = re.compile(r"^([0-9a-f]{2}:){15}[0-9a-f]{2}$")

OS_PERMS = [
    "Allow group CloudSecAssessors to inspect compartments in tenancy",
    "Allow group CloudSecAssessors to read buckets in tenancy",
    "Allow group CloudSecAssessors to inspect objectstorage-namespaces in tenancy",
    "Allow group CloudSecAssessors to read log-groups in tenancy",
    "Allow group CloudSecAssessors to read log-content in tenancy",
    "Allow group CloudSecAssessors to read cloud-guard-config in tenancy",
]
MODULES = [
    ModuleSpec("object_storage", "Object Storage security",
               "Bucket visibility, pre-authenticated requests, encryption key, versioning, object events, retention "
               "rules, read/write logging, and tenancy Cloud Guard status.", OS_PERMS),
    ModuleSpec("object_storage_anonymous_verification", "Anonymous access verification (opt-in)",
               "Unauthenticated ListObjects (limit 1) against buckets marked public, to confirm exposure.", [],
               opt_in="anonymous_verification", opt_in_reason="Sends unauthenticated requests to your buckets."),
    ModuleSpec("object_storage_data_inspection", "Sensitive file-name inspection (opt-in)",
               "Lists object names (bounded) and flags sensitive-looking names. Contents are never read.",
               ["Allow group CloudSecAssessors to read objects in tenancy where request.permission='OBJECT_INSPECT'"],
               opt_in="data_inspection", opt_in_reason="Reads object names, which can themselves be sensitive."),
    ModuleSpec("iam", "IAM policies, users and keys",
               "Tenancy-wide 'manage all-resources' outside Administrators, any-user/any-group statements, dynamic "
               "groups with tenancy-wide manage, console users without MFA, API signing and customer secret keys "
               "older than 90 days, password policy.",
               ["Allow group CloudSecAssessors to inspect compartments in tenancy",
                "Allow group CloudSecAssessors to read policies in tenancy",
                "Allow group CloudSecAssessors to read users in tenancy",
                "Allow group CloudSecAssessors to inspect groups in tenancy",
                "Allow group CloudSecAssessors to inspect authentication-policies in tenancy"]),
    ModuleSpec("network", "Security lists, NSGs and instance metadata",
               "Security lists and network security groups open to 0.0.0.0/0 on management/database ports or all "
               "ports; instances that still serve the legacy v1 metadata endpoint.",
               ["Allow group CloudSecAssessors to inspect compartments in tenancy",
                "Allow group CloudSecAssessors to read virtual-network-family in tenancy",
                "Allow group CloudSecAssessors to read instances in tenancy"]),
]


@dataclass
class OciSession(ProviderSession):
    config: dict
    signer: Any = None
    tenancy: str = ""
    region: str = ""
    _clients: dict = field(default_factory=dict)

    def client(self, cls_path: str):
        if cls_path not in self._clients:
            import importlib
            mod, cls = cls_path.rsplit(".", 1)
            klass = getattr(importlib.import_module(mod), cls)
            kw = {"signer": self.signer} if self.signer else {}
            c = klass(self.config, **kw)
            c.base_client.timeout = (10, 60)
            self._clients[cls_path] = c
        return self._clients[cls_path]

    def close(self) -> None:
        self._clients.clear()
        self.config = {}


class OciPlugin(ProviderPlugin):
    id = "oci"
    name = "Oracle Cloud Infrastructure"
    tier = 1
    status = "partial"
    summary = ("Object Storage, IAM (policies, users, keys, password policy) and network/instance-metadata modules "
               "implemented and tested against fakes. Not validated against a live tenancy.")

    def auth_methods(self) -> list[AuthMethod]:
        return [
            AuthMethod("api_key", "API signing key", [
                FieldSpec("tenancy_ocid", "Tenancy OCID"), FieldSpec("user_ocid", "User OCID"),
                FieldSpec("fingerprint", "Key fingerprint", placeholder="aa:bb:…"),
                FieldSpec("region", "Home region", placeholder="ap-mumbai-1"),
                FieldSpec("private_key_pem", "Private API signing key (PEM)", secret=True, multiline=True),
                FieldSpec("passphrase", "Key passphrase", secret=True, required=False)],
                preferred=True, notes="Create a dedicated user in a group that only has the read policies shown."),
            AuthMethod("instance_principal", "Instance principal (OCI-hosted worker)", [
                FieldSpec("tenancy_ocid", "Tenancy OCID"), FieldSpec("region", "Region")],
                short_lived=True, available=False,
                notes="Only when the worker runs on OCI compute in a dynamic group; enable with CLOUDSEC_OCI_ALLOW_INSTANCE_PRINCIPAL=1."),
        ]

    def modules(self) -> list[ModuleSpec]:
        return MODULES

    def connect(self, auth_method: str, v: dict) -> OciSession:
        tenancy = str(v.get("tenancy_ocid") or "").strip()
        region = str(v.get("region") or "").strip()
        if not OCID.match(tenancy) or not tenancy.startswith("ocid1.tenancy."):
            raise AuthError("Tenancy OCID is not valid")
        if not REGION.match(region):
            raise AuthError("Region is not valid")
        if auth_method == "api_key":
            user = str(v.get("user_ocid") or "").strip()
            fp = str(v.get("fingerprint") or "").strip().lower()
            key = str(v.get("private_key_pem") or "")
            if not OCID.match(user) or not user.startswith("ocid1.user."):
                raise AuthError("User OCID is not valid")
            if not FP.match(fp):
                raise AuthError("Fingerprint must look like aa:bb:…(16 pairs)")
            if "PRIVATE KEY" not in key:
                raise AuthError("Private key must be PEM")
            cfg = {"user": user, "fingerprint": fp, "tenancy": tenancy, "region": region, "key_content": key}
            if v.get("passphrase"):
                cfg["pass_phrase"] = v["passphrase"]
            try:
                import oci
                oci.config.validate_config(cfg)
            except Exception:  # noqa: BLE001
                raise AuthError("OCI configuration is invalid") from None
            return OciSession(config=cfg, tenancy=tenancy, region=region)
        if auth_method == "instance_principal":
            if os.environ.get("CLOUDSEC_OCI_ALLOW_INSTANCE_PRINCIPAL") != "1":
                raise AuthError("Instance principal is disabled on this deployment")
            import oci
            signer = oci.auth.signers.InstancePrincipalsSecurityTokenSigner()
            return OciSession(config={"region": region, "tenancy": tenancy}, signer=signer, tenancy=tenancy, region=region)
        raise AuthError(f"unsupported OCI auth method '{auth_method}'")

    def verify(self, session: OciSession) -> Identity:
        import oci
        ident = session.client("oci.identity.IdentityClient")
        try:
            ten = ident.get_tenancy(session.tenancy).data
            principal = session.config.get("user", "instance-principal")
            if "user" in session.config:
                u = ident.get_user(session.config["user"]).data
                principal = u.name or principal
        except oci.exceptions.ServiceError as exc:
            raise AuthError("OCI rejected the credentials" if exc.status in (401, 404)
                            else f"OCI identity lookup failed ({exc.status} {exc.code})") from None
        except Exception as exc:  # noqa: BLE001
            raise AuthError(f"OCI identity lookup failed ({type(exc).__name__})") from None
        return Identity(account_ref=session.tenancy, principal=principal,
                        details={"tenancy_name": ten.name, "home_region": ten.home_region_key})

    def permission_template(self, module_ids: list[str]) -> dict:
        stmts = sorted({p for m in MODULES if m.id in module_ids for p in m.permissions})
        return {"policy_statements": stmts,
                "notes": ["Create group CloudSecAssessors with one dedicated API-key user.",
                          "No 'manage' or 'use' verbs are needed; objects are never read (only OBJECT_INSPECT for name listing).",
                          "'read users' lists users, API key fingerprints and key dates; key values are never returned "
                          "by OCI and Vault secret contents are never requested."],
                "cli": ["oci iam group create --name CloudSecAssessors --description 'read-only assessment'",
                        "oci iam policy create --compartment-id <TENANCY_OCID> --name CloudSecAssessors --statements file://statements.json --description 'CloudSec read-only'"]}

    def run_module(self, session: OciSession, module_id: str, ctx: ScanContext) -> None:
        if module_id == "object_storage":
            from .objectstorage import run_object_storage
            return run_object_storage(session, ctx)
        if module_id.startswith("object_storage_"):
            return None
        if module_id in ("iam", "network"):
            from . import posture
            return (posture.run_iam if module_id == "iam" else posture.run_network)(session, ctx)
        raise NotImplementedError(module_id)


PLUGIN = OciPlugin()
