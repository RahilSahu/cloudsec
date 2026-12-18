"""Google Cloud authentication."""
from __future__ import annotations

import json
import os
import re
from dataclasses import dataclass, field
from typing import Any

from ...core.plugin import AuthError, ProviderSession

PROJECT_RE = re.compile(r"^[a-z][a-z0-9-]{4,28}[a-z0-9]$")
SCOPES = ["https://www.googleapis.com/auth/cloud-platform.read-only",
          "https://www.googleapis.com/auth/devstorage.read_only"]


@dataclass
class GcpSession(ProviderSession):
    credentials: Any
    project_id: str
    method: str
    principal: str = ""
    _clients: dict = field(default_factory=dict)

    def storage(self):
        if "storage" not in self._clients:
            from google.cloud import storage
            self._clients["storage"] = storage.Client(project=self.project_id, credentials=self.credentials)
        return self._clients["storage"]

    def http(self):
        if "http" not in self._clients:
            from google.auth.transport.requests import AuthorizedSession
            self._clients["http"] = AuthorizedSession(self.credentials)
        return self._clients["http"]

    def get(self, url: str, **kw) -> dict:
        r = self.http().get(url, timeout=30, **kw)
        if r.status_code >= 400:
            raise GcpHttpError(r.status_code)
        return r.json()

    def post(self, url: str, body: dict) -> dict:
        r = self.http().post(url, json=body, timeout=30)
        if r.status_code >= 400:
            raise GcpHttpError(r.status_code)
        return r.json()

    def close(self) -> None:
        for c in self._clients.values():
            try:
                c.close()
            except Exception:  # noqa: BLE001
                pass
        self._clients.clear()


class GcpHttpError(Exception):
    def __init__(self, status: int):
        super().__init__(f"HTTP {status}")
        self.status = status


def build_session(method: str, v: dict) -> GcpSession:
    project = str(v.get("project_id") or "").strip()
    if not PROJECT_RE.match(project):
        raise AuthError("Project ID is not valid")
    try:
        if method == "service_account_key":
            from google.oauth2 import service_account
            try:
                info = json.loads(v.get("service_account_json") or "")
            except ValueError:
                raise AuthError("Service account key must be the JSON key file contents") from None
            if info.get("type") != "service_account":
                raise AuthError("JSON is not a service account key")
            creds = service_account.Credentials.from_service_account_info(info, scopes=SCOPES)
            principal = info.get("client_email", "")
        elif method == "workload_identity_federation":
            from google.auth import identity_pool
            try:
                info = json.loads(v.get("credential_config_json") or "")
            except ValueError:
                raise AuthError("Credential configuration must be JSON") from None
            if info.get("type") != "external_account":
                raise AuthError("JSON is not a workload identity federation credential configuration")
            # The config names URLs/files the worker would read and call. Only the
            # Google STS / IAM endpoints are accepted, and only when the operator has
            # enabled federation for workers that actually run in the federated environment.
            if os.environ.get("CLOUDSEC_GCP_ALLOW_WIF") != "1":
                raise AuthError("Workload identity federation is disabled on this deployment (CLOUDSEC_GCP_ALLOW_WIF=1)")
            src = info.get("credential_source") or {}
            if src.get("executable"):
                raise AuthError("Executable-sourced credentials are not allowed")
            if info.get("token_url", "https://sts.googleapis.com/v1/token") != "https://sts.googleapis.com/v1/token":
                raise AuthError("token_url must be https://sts.googleapis.com/v1/token")
            imp = info.get("service_account_impersonation_url", "")
            if imp and not imp.startswith("https://iamcredentials.googleapis.com/"):
                raise AuthError("service_account_impersonation_url must be on iamcredentials.googleapis.com")
            creds = identity_pool.Credentials.from_info(info, scopes=SCOPES)
            principal = info.get("service_account_impersonation_url", "").rsplit("/", 1)[-1].split(":")[0]
        elif method == "impersonation":
            if os.environ.get("CLOUDSEC_GCP_ALLOW_ADC") != "1":
                raise AuthError("Impersonation from the worker's own identity is disabled (set CLOUDSEC_GCP_ALLOW_ADC=1)")
            import google.auth
            from google.auth import impersonated_credentials
            target = str(v.get("target_service_account") or "")
            if not re.match(r"^[a-z0-9-]+@[a-z0-9-]+\.iam\.gserviceaccount\.com$", target):
                raise AuthError("Target must be a service account email")
            src, _ = google.auth.default(scopes=["https://www.googleapis.com/auth/cloud-platform"])
            creds = impersonated_credentials.Credentials(source_credentials=src, target_principal=target,
                                                         target_scopes=SCOPES, lifetime=3600)
            principal = target
        else:
            raise AuthError(f"unsupported GCP auth method '{method}'")
    except AuthError:
        raise
    except Exception as exc:  # noqa: BLE001
        raise AuthError(f"Could not build Google credentials ({type(exc).__name__})") from None
    return GcpSession(credentials=creds, project_id=project, method=method, principal=principal)
