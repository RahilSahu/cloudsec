"""AWS authentication: assume-role (preferred), static/temporary keys, CLI profile."""
from __future__ import annotations

import re
import threading
from dataclasses import dataclass, field
from typing import Any

import boto3
from botocore.config import Config
from botocore.exceptions import BotoCoreError, ClientError, NoCredentialsError

from ...config import get_settings
from ...core.plugin import AuthError, ProviderSession

ROLE_ARN_RE = re.compile(r"^arn:aws(-[a-z]+)*:iam::\d{12}:role/[\w+=,.@\-/]{1,512}$")
ACCESS_KEY_RE = re.compile(r"^(AKIA|ASIA)[A-Z0-9]{16}$")
DENIED_CODES = {"AccessDenied", "AccessDeniedException", "UnauthorizedOperation", "AllAccessDisabled",
                "UnauthorizedAccess", "AuthorizationError", "InvalidClientTokenId", "SignatureDoesNotMatch",
                "ExpiredToken", "403"}

BOTO_CFG = Config(retries={"max_attempts": 6, "mode": "adaptive"}, connect_timeout=10, read_timeout=30,
                  user_agent_extra="CloudSec/1.0 read-only-assessment")


def error_code(exc: Exception) -> str:
    if isinstance(exc, ClientError):
        return str(exc.response.get("Error", {}).get("Code", ""))
    return type(exc).__name__


def is_denied(exc: Exception) -> bool:
    return error_code(exc) in DENIED_CODES



def _lab_strip_host_prefix(endpoint: str):
    """Lab emulator only. s3control's endpoint rules put the account ID in front
    of the host (123456789012.127.0.0.1); send such requests to the lab host."""
    from urllib.parse import urlsplit, urlunsplit
    lab = urlsplit(endpoint).netloc

    def handler(request, **_):
        parts = urlsplit(request.url)
        if parts.netloc != lab and parts.netloc.endswith("." + lab):
            request.url = urlunsplit(parts._replace(netloc=lab))
            request.headers["Host"] = lab
    return handler

@dataclass
class AwsSession(ProviderSession):
    boto: boto3.Session
    method: str
    default_region: str = "us-east-1"
    endpoint_url: str | None = None     # for tests / S3-compatible reuse
    _clients: dict = field(default_factory=dict)
    _lock: threading.Lock = field(default_factory=threading.Lock)
    account_id: str = ""

    def client(self, service: str, region: str | None = None) -> Any:
        region = region or self.default_region
        key = (service, region)
        with self._lock:
            if key not in self._clients:
                kw = {"region_name": region, "config": BOTO_CFG}
                if self.endpoint_url:
                    # Lab emulator only: one local endpoint for every service,
                    # so account-id host prefixes (s3control) must not be added.
                    kw["endpoint_url"] = self.endpoint_url
                    kw["config"] = BOTO_CFG.merge(Config(inject_host_prefix=False))
                c = self.boto.client(service, **kw)
                if self.endpoint_url:
                    c.meta.events.register("before-send", _lab_strip_host_prefix(self.endpoint_url))
                self._clients[key] = c
            return self._clients[key]

    def close(self) -> None:
        self._clients.clear()


def _lab_endpoint() -> str | None:
    st = get_settings()
    return None if st.is_production else (st.lab_aws_endpoint or None)


def build_session(method: str, v: dict) -> AwsSession:
    region = (v.get("region") or "us-east-1").strip()
    lab = _lab_endpoint()
    if not re.fullmatch(r"[a-z]{2}(-gov)?-[a-z]+-\d", region):
        raise AuthError("invalid AWS region")
    try:
        if method == "assume_role":
            role_arn = (v.get("role_arn") or "").strip()
            if not ROLE_ARN_RE.match(role_arn):
                raise AuthError("role_arn must look like arn:aws:iam::123456789012:role/Name")
            base = boto3.Session(profile_name=get_settings().aws_base_profile) if get_settings().aws_base_profile \
                else boto3.Session()
            # Optional caller-supplied source credentials (e.g. a dedicated, low-privilege hop user)
            if v.get("source_access_key_id") and v.get("source_secret_access_key"):
                base = boto3.Session(aws_access_key_id=v["source_access_key_id"],
                                     aws_secret_access_key=v["source_secret_access_key"],
                                     aws_session_token=v.get("source_session_token") or None)
            sts = base.client("sts", region_name=region, config=BOTO_CFG,
                              **({"endpoint_url": lab} if lab else {}))
            kw = {"RoleArn": role_arn, "RoleSessionName": "cloudsec-assessment",
                  "DurationSeconds": int(v.get("duration_seconds") or 3600)}
            if v.get("external_id"):
                kw["ExternalId"] = v["external_id"]
            creds = sts.assume_role(**kw)["Credentials"]
            sess = boto3.Session(aws_access_key_id=creds["AccessKeyId"],
                                 aws_secret_access_key=creds["SecretAccessKey"],
                                 aws_session_token=creds["SessionToken"], region_name=region)
            return AwsSession(sess, method, region, endpoint_url=lab)
        if method == "access_keys":
            akid = (v.get("access_key_id") or "").strip()
            if not ACCESS_KEY_RE.match(akid):
                raise AuthError("access_key_id has an unexpected format")
            if not v.get("secret_access_key"):
                raise AuthError("secret_access_key is required")
            sess = boto3.Session(aws_access_key_id=akid, aws_secret_access_key=v["secret_access_key"].strip(),
                                 aws_session_token=(v.get("session_token") or "").strip() or None,
                                 region_name=region)
            return AwsSession(sess, method, region, endpoint_url=lab)
        if method == "profile":
            allowed = [p.strip() for p in (v.get("_allowed_profiles") or "").split(",") if p.strip()]
            name = (v.get("profile_name") or "").strip()
            if not name or (allowed and name not in allowed):
                raise AuthError("profile is not on the operator allow-list")
            return AwsSession(boto3.Session(profile_name=name, region_name=region), method, region, endpoint_url=lab)
    except AuthError:
        raise
    except ClientError as exc:
        raise AuthError(f"AWS rejected the request ({error_code(exc)})") from None
    except (BotoCoreError, NoCredentialsError) as exc:
        raise AuthError(f"AWS authentication failed ({type(exc).__name__})") from None
    raise AuthError(f"unsupported auth method '{method}'")
