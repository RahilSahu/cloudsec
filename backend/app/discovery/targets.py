"""Classify what the operator typed into the discovery box.

Accepted: a website URL, a bare domain, an IP address, a storage endpoint URL,
or a cloud resource identifier (``arn:aws:s3:::bucket``, ``s3://bucket``,
``gs://bucket``, ``oci://namespace/bucket``, Azure resource ids). Everything
else is rejected with a reason. Nothing here touches the network.
"""
from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass, field
from urllib.parse import urlsplit

_LABEL = re.compile(r"^(?!-)[a-z0-9-]{1,63}(?<!-)$", re.I)
_ARN = re.compile(r"^arn:(aws|aws-cn|aws-us-gov):([a-z0-9-]+):([a-z0-9-]*):(\d{12})?:(.+)$")
_AZ_ID = re.compile(r"^/subscriptions/([0-9a-f-]{36})(/resourceGroups/[^/]+)?(/providers/.+)?$", re.I)


@dataclass
class Target:
    raw: str
    kind: str                       # url | domain | ip | storage_endpoint | cloud_resource
    host: str = ""
    url: str = ""
    ip: str = ""
    provider_hint: str = ""         # set for cloud resource identifiers
    resource: dict = field(default_factory=dict)


class TargetError(ValueError):
    pass


def valid_hostname(h: str) -> bool:
    h = h.rstrip(".")
    if not h or len(h) > 253 or "." not in h:
        return False
    return all(_LABEL.match(x) for x in h.split("."))


def parse(raw: str) -> Target:
    s = (raw or "").strip()
    if not s:
        raise TargetError("Enter a website URL, IP address, domain, storage endpoint, or cloud resource.")
    if len(s) > 2048 or any(c in s for c in "\r\n\t\x00 "):
        raise TargetError("That input is too long or contains whitespace.")
    low = s.lower()

    m = _ARN.match(s)
    if m:
        part, service, region, acct, res = m.groups()
        d = {"partition": part, "service": service, "region": region, "account_id": acct or "", "resource": res}
        return Target(s, "cloud_resource", provider_hint="aws", resource=d)
    if low.startswith(("s3://", "gs://", "oci://", "az://")):
        scheme, rest = low.split("://", 1)
        if not rest.strip("/"):
            raise TargetError("Missing bucket name.")
        prov = {"s3": "aws", "gs": "gcp", "oci": "oci", "az": "azure"}[scheme]
        return Target(s, "cloud_resource", provider_hint=prov, resource={"bucket": s.split("://", 1)[1].strip("/")})
    m = _AZ_ID.match(s)
    if m:
        return Target(s, "cloud_resource", provider_hint="azure", resource={"subscription_id": m.group(1), "id": s})
    if low.startswith("projects/") or low.startswith("//storage.googleapis.com/"):
        return Target(s, "cloud_resource", provider_hint="gcp", resource={"name": s})
    if low.startswith("ocid1."):
        return Target(s, "cloud_resource", provider_hint="oci", resource={"ocid": s})

    try:
        ip = ipaddress.ip_address(s.strip("[]"))
        return Target(s, "ip", ip=str(ip))
    except ValueError:
        pass

    if "://" in s:
        parts = urlsplit(s)
        if parts.scheme not in ("http", "https"):
            raise TargetError("Only http:// and https:// URLs are accepted.")
        if parts.username or parts.password:
            raise TargetError("URLs with embedded credentials are not accepted.")
        host = (parts.hostname or "").lower()
        try:
            ipaddress.ip_address(host)
            return Target(s, "ip", ip=host, url=s)
        except ValueError:
            pass
        if not valid_hostname(host):
            raise TargetError("That URL does not contain a valid hostname.")
        kind = "storage_endpoint" if _looks_storage(host) else "url"
        return Target(s, kind, host=host, url=s)

    host = low.split("/", 1)[0].rstrip(".")
    if ":" in host:
        host = host.rsplit(":", 1)[0]
    if not valid_hostname(host):
        raise TargetError("Enter a website URL, IP address, domain, storage endpoint, or cloud resource.")
    kind = "storage_endpoint" if _looks_storage(host) else "domain"
    return Target(s, kind, host=host, url=f"https://{low}" if "/" in low else f"https://{host}/")


def _looks_storage(host: str) -> bool:
    from .signatures import HOST_SIGS
    return any(sig.category == "storage" and sig.rx.search(host) for sig in HOST_SIGS)
