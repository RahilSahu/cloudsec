"""Tier 2 providers that are architected but not yet implemented.

They appear in the console so users can see the roadmap, but they expose no
runnable module and no authentication method, so nothing can claim to have
assessed them. Status is always "planned".
"""
from __future__ import annotations

from ...core.plugin import AuthError, AuthMethod, Identity, ModuleSpec, ProviderPlugin, ProviderSession, ScanContext

PLANNED = [
    ("ibm", "IBM Cloud", "Cloud Object Storage (S3-compatible API with IAM), VPC security groups, IAM access groups."),
    ("alibaba", "Alibaba Cloud", "OSS buckets (ACL, policy, encryption), RAM users and policies, security groups."),
    ("tencent", "Tencent Cloud", "COS buckets, CAM policies, security groups."),
    ("cloudflare", "Cloudflare", "R2 is supported via the Cloudflare R2 provider; zone security settings, WAF and "
                                 "Access policies via the API are planned."),
    ("hetzner", "Hetzner Cloud", "Firewalls and server exposure via the Hetzner Cloud API; Object Storage via S3-compatible."),
    ("ovhcloud", "OVHcloud", "Public Cloud security groups and Object Storage (S3-compatible)."),
]


class PlannedPlugin(ProviderPlugin):
    tier = 2
    status = "planned"

    def __init__(self, pid: str, name: str, scope: str):
        self.id, self.name, self.summary = pid, name, f"Planned: {scope}"

    def auth_methods(self) -> list[AuthMethod]:
        return []

    def modules(self) -> list[ModuleSpec]:
        return [ModuleSpec("core", self.summary, "", [], status="planned")]

    def connect(self, auth_method: str, values: dict) -> ProviderSession:
        raise AuthError(f"{self.name} is not implemented yet")

    def verify(self, session: ProviderSession) -> Identity:
        raise AuthError(f"{self.name} is not implemented yet")

    def permission_template(self, module_ids: list[str]) -> dict:
        return {"notes": [f"{self.name} is planned; no permissions are needed yet."]}

    def run_module(self, session: ProviderSession, module_id: str, ctx: ScanContext) -> None:
        raise NotImplementedError(module_id)


PLUGINS = [PlannedPlugin(*p) for p in PLANNED]
