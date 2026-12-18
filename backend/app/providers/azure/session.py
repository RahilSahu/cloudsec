"""Azure authentication. Builds an azure-identity credential and verifies it
against the subscription named in the connection form."""
from __future__ import annotations

import base64
import json
import os
import re
from dataclasses import dataclass, field
from typing import Any

from ...core.plugin import AuthError, ProviderSession

GUID = re.compile(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")
ARM = "https://management.azure.com"
GRAPH = "https://graph.microsoft.com"


class GraphError(Exception):
    def __init__(self, status: int, code: str = ""):
        super().__init__(f"Graph {status} {code}".strip())
        self.status_code, self.code = status, code


def _guid(v: Any, label: str) -> str:
    v = str(v or "").strip()
    if not GUID.match(v):
        raise AuthError(f"{label} must be a GUID")
    return v.lower()


@dataclass
class AzureSession(ProviderSession):
    credential: Any
    subscription_id: str
    tenant_id: str
    method: str
    _clients: dict = field(default_factory=dict)

    def storage(self):
        if "storage" not in self._clients:
            from azure.mgmt.storage import StorageManagementClient
            self._clients["storage"] = StorageManagementClient(self.credential, self.subscription_id)
        return self._clients["storage"]

    def monitor(self):
        if "monitor" not in self._clients:
            from azure.mgmt.monitor import MonitorManagementClient
            self._clients["monitor"] = MonitorManagementClient(self.credential, self.subscription_id)
        return self._clients["monitor"]

    def security(self):
        if "security" not in self._clients:
            from azure.mgmt.security import SecurityCenter
            self._clients["security"] = SecurityCenter(self.credential, self.subscription_id)
        return self._clients["security"]

    def arm_get(self, path: str, api_version: str) -> dict:
        """GET on Azure Resource Manager using the storage client's pipeline (proxy/TLS aware)."""
        from azure.core.rest import HttpRequest
        req = HttpRequest("GET", f"{ARM}{path}", params={"api-version": api_version})
        resp = self.storage()._send_request(req)
        resp.raise_for_status()
        return resp.json()

    def arm_list(self, path: str, api_version: str, limit: int = 2000) -> list[dict]:
        """All items of an ARM list call, following nextLink (capped at ``limit``)."""
        from azure.core.rest import HttpRequest
        req = HttpRequest("GET", f"{ARM}{path}", params={"api-version": api_version})
        out: list[dict] = []
        while True:
            resp = self.storage()._send_request(req)
            resp.raise_for_status()
            data = resp.json()
            out += data.get("value", [])
            nxt = data.get("nextLink")
            if not nxt or len(out) >= limit or not nxt.startswith(ARM + "/"):
                return out[:limit]
            req = HttpRequest("GET", nxt)

    def graph_list(self, path: str, limit: int = 5000) -> list[dict] | dict:
        """Read-only Microsoft Graph GET (v1.0), following @odata.nextLink. The
        access token is requested per call, used in one header and not kept."""
        import requests
        url = f"{GRAPH}/v1.0{path}"
        out: list[dict] = []
        while True:
            tok = self.credential.get_token(f"{GRAPH}/.default").token
            resp = requests.get(url, headers={"Authorization": f"Bearer {tok}", "ConsistencyLevel": "eventual"}, timeout=30)
            tok = None  # noqa: F841
            if resp.status_code >= 400:
                raise GraphError(resp.status_code, (resp.json().get("error") or {}).get("code", "") if
                                 resp.headers.get("content-type", "").startswith("application/json") else "")
            data = resp.json()
            if "value" not in data:
                return data
            out += data["value"]
            nxt = data.get("@odata.nextLink")
            if not nxt or len(out) >= limit or not nxt.startswith(GRAPH + "/"):
                return out[:limit]
            url = nxt

    def close(self) -> None:
        for c in self._clients.values():
            try:
                c.close()
            except Exception:  # noqa: BLE001
                pass
        try:
            self.credential.close()
        except Exception:  # noqa: BLE001
            pass
        self._clients.clear()


def token_claims(credential: Any) -> dict:
    """Read non-secret identity claims (tid/oid/appid) from an ARM token. The token itself is discarded."""
    tok = credential.get_token(f"{ARM}/.default").token
    try:
        payload = tok.split(".")[1]
        payload += "=" * (-len(payload) % 4)
        c = json.loads(base64.urlsafe_b64decode(payload))
    except Exception:  # noqa: BLE001
        c = {}
    finally:
        tok = None  # noqa: F841
    return {k: c.get(k) for k in ("tid", "oid", "appid", "upn", "idtyp") if c.get(k)}


def build_session(method: str, v: dict) -> AzureSession:
    from azure.identity import CertificateCredential, ClientSecretCredential, ManagedIdentityCredential
    sub = _guid(v.get("subscription_id"), "Subscription ID")
    tenant = _guid(v.get("tenant_id"), "Tenant ID") if method != "managed_identity" else str(v.get("tenant_id") or "")
    try:
        if method == "client_secret":
            cred = ClientSecretCredential(tenant, _guid(v.get("client_id"), "Client ID"), str(v.get("client_secret") or ""))
            if not v.get("client_secret"):
                raise AuthError("Client secret is required")
        elif method == "client_certificate":
            pem = str(v.get("certificate_pem") or "").encode()
            if b"PRIVATE KEY" not in pem:
                raise AuthError("Certificate must be a PEM bundle containing the private key")
            cred = CertificateCredential(tenant, _guid(v.get("client_id"), "Client ID"), certificate_data=pem,
                                         password=(v.get("certificate_password") or None))
        elif method == "managed_identity":
            if os.environ.get("CLOUDSEC_AZURE_ALLOW_MANAGED_IDENTITY") != "1":
                raise AuthError("Managed identity is disabled on this deployment (set CLOUDSEC_AZURE_ALLOW_MANAGED_IDENTITY=1 on an Azure-hosted worker)")
            cid = v.get("client_id") or None
            cred = ManagedIdentityCredential(client_id=_guid(cid, "Client ID") if cid else None)
        else:
            raise AuthError(f"unsupported Azure auth method '{method}'")
    except AuthError:
        raise
    except Exception as exc:  # noqa: BLE001
        raise AuthError(f"Could not build Azure credential ({type(exc).__name__})") from None
    return AzureSession(credential=cred, subscription_id=sub, tenant_id=tenant, method=method)
