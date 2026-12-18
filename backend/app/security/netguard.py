"""SSRF guard for every outbound request whose destination a user influences.

Rules
-----
* Only http/https, only ports in CLOUDSEC_DISCOVERY_ALLOWED_PORTS.
* The hostname is resolved by *us*; every resolved address must be globally
  routable and not on the explicit deny list (cloud metadata / wire servers).
  If any address is prohibited the request is refused (prevents split-answer
  rebinding).
* The connection is made to the vetted IP (pinned), with Host header and TLS
  SNI set to the original hostname, so a second DNS lookup by the HTTP stack
  cannot be raced (DNS rebinding).
* Redirects are never followed automatically. Each hop is re-parsed,
  re-resolved and re-checked before connecting.
* Responses are size-capped and time-limited.
"""
from __future__ import annotations

import ipaddress
import socket
from dataclasses import dataclass, field
from typing import Callable
from urllib.parse import urljoin, urlsplit

import httpx

from ..config import get_settings


class BlockedDestination(Exception):
    pass


# Addresses that are publicly routable but must never be reachable from a
# user-supplied URL (cloud metadata / host agents).
_DENY_NETS = [ipaddress.ip_network(n) for n in (
    "169.254.0.0/16",        # link-local incl. AWS/GCP/Azure/OCI IMDS 169.254.169.254
    "168.63.129.16/32",      # Azure WireServer
    "100.100.100.200/32",    # Alibaba Cloud metadata
    "fd00:ec2::254/128",     # AWS IMDS IPv6
    "100.64.0.0/10",         # CGNAT (also covers some provider internal services)
    "0.0.0.0/8",
    "192.0.0.0/24",          # IETF protocol assignments incl. OCI 192.0.0.192
)]
_DENY_HOST_SUFFIXES = (".internal", ".local", ".localhost", ".localdomain", ".home.arpa", ".corp", ".lan")
_DENY_HOSTS = {"localhost", "metadata", "metadata.google.internal", "instance-data", "instance-data.ec2.internal",
               "metadata.azure.com", "kubernetes.default", "kubernetes.default.svc"}


def check_ip(ip_str: str) -> None:
    """Raise BlockedDestination unless the IP may be contacted."""
    settings = get_settings()
    ip = ipaddress.ip_address(ip_str)
    # Unwrap IPv4-mapped / NAT64 / 6to4 embeddings so they can't smuggle v4 targets
    if isinstance(ip, ipaddress.IPv6Address):
        if ip.ipv4_mapped:
            return check_ip(str(ip.ipv4_mapped))
        if ip in ipaddress.ip_network("64:ff9b::/96"):
            return check_ip(str(ipaddress.IPv4Address(int(ip) & 0xFFFFFFFF)))
        if ip.sixtofour:
            return check_ip(str(ip.sixtofour))
        if ip.teredo:
            raise BlockedDestination(f"{ip} is a Teredo address")
    for net in _DENY_NETS:
        if ip.version == net.version and ip in net:
            raise BlockedDestination(f"{ip} is in a prohibited range ({net})")
    if settings.allow_private_targets and settings.env != "production":
        return
    if not ip.is_global or ip.is_multicast or ip.is_reserved or ip.is_unspecified:
        raise BlockedDestination(f"{ip} is not a public internet address")


def check_hostname(host: str) -> None:
    h = host.rstrip(".").lower()
    if not h:
        raise BlockedDestination("empty host")
    if h in _DENY_HOSTS or h.endswith(_DENY_HOST_SUFFIXES):
        raise BlockedDestination(f"hostname '{h}' is not allowed")
    if "_" in h and not h.startswith("_"):
        pass  # underscores are legal in DNS labels used by some services


Resolver = Callable[[str], list[str]]


def system_resolve(host: str) -> list[str]:
    infos = socket.getaddrinfo(host, None, proto=socket.IPPROTO_TCP)
    return sorted({i[4][0] for i in infos})


def resolve_and_check(host: str, resolver: Resolver | None = None) -> list[str]:
    """Resolve host and verify *every* address. Returns the vetted list."""
    check_hostname(host)
    try:
        ipaddress.ip_address(host)
        addrs = [host]
    except ValueError:
        addrs = (resolver or system_resolve)(host)
    if not addrs:
        raise BlockedDestination(f"'{host}' did not resolve")
    for a in addrs:
        check_ip(a)
    return addrs


@dataclass
class Hop:
    url: str
    ip: str
    status: int
    headers: dict[str, str]
    location: str | None = None


@dataclass
class FetchResult:
    final_url: str
    status: int
    headers: dict[str, str]
    body: bytes
    truncated: bool
    hops: list[Hop] = field(default_factory=list)
    error: str = ""
    tls: dict = field(default_factory=dict)   # final hop: version, cipher, peer certificate (DER)


def validate_url(url: str) -> tuple[str, str, int]:
    parts = urlsplit(url)
    if parts.scheme not in ("http", "https"):
        raise BlockedDestination("only http and https URLs are allowed")
    if parts.username or parts.password:
        raise BlockedDestination("URLs with embedded credentials are not allowed")
    host = parts.hostname or ""
    port = parts.port or (443 if parts.scheme == "https" else 80)
    if port not in get_settings().allowed_ports:
        raise BlockedDestination(f"port {port} is not allowed for discovery")
    return parts.scheme, host, port


def _tls_info(resp: httpx.Response) -> dict:
    try:
        stream = resp.extensions.get("network_stream")
        ssl_obj = stream.get_extra_info("ssl_object") if stream is not None else None
        if ssl_obj is None:
            return {}
        cipher = ssl_obj.cipher()
        return {"version": ssl_obj.version(), "cipher": cipher[0] if cipher else "",
                "cert_der": ssl_obj.getpeercert(binary_form=True)}
    except Exception:  # noqa: BLE001
        return {}


def safe_fetch(url: str, *, method: str = "GET", max_redirects: int = 3,
               resolver: Resolver | None = None, transport: httpx.BaseTransport | None = None,
               max_bytes: int | None = None, timeout: float | None = None,
               extra_headers: dict | None = None) -> FetchResult:
    settings = get_settings()
    max_bytes = max_bytes or settings.discovery_max_body_bytes
    timeout = timeout or settings.discovery_http_timeout
    hops: list[Hop] = []
    current = url
    for _ in range(max_redirects + 1):
        scheme, host, port = validate_url(current)
        ips = resolve_and_check(host, resolver)  # re-resolved on every hop
        ip = ips[0]
        parts = urlsplit(current)
        ip_host = f"[{ip}]" if ":" in ip else ip
        pinned = parts._replace(netloc=f"{ip_host}:{port}").geturl()
        headers = {"Host": host if port in (80, 443) else f"{host}:{port}",
                   "User-Agent": "CloudSec-Discovery/1.0 (+passive)",
                   "Accept": "text/html,application/xhtml+xml,*/*;q=0.5"}
        if extra_headers:
            headers.update(extra_headers)
        tls: dict = {}
        with httpx.Client(transport=transport, timeout=timeout, follow_redirects=False,
                          trust_env=False, verify=True, proxy=settings.discovery_proxy or None) as client:
            req = client.build_request(method, pinned, headers=headers,
                                       extensions={"sni_hostname": host} if scheme == "https" else {})
            resp = client.send(req, stream=True)
            try:
                if scheme == "https":
                    tls = _tls_info(resp)
                body = b""
                truncated = False
                for chunk in resp.iter_bytes():
                    body += chunk
                    if len(body) > max_bytes:
                        body = body[:max_bytes]
                        truncated = True
                        break
            finally:
                resp.close()
        hdrs = {k.lower(): v for k, v in resp.headers.items()}
        loc = hdrs.get("location")
        hops.append(Hop(current, ip, resp.status_code, hdrs, loc))
        if resp.status_code in (301, 302, 303, 307, 308) and loc:
            current = urljoin(current, loc)
            continue
        return FetchResult(current, resp.status_code, hdrs, body, truncated, hops, tls=tls)
    return FetchResult(current, hops[-1].status if hops else 0, hops[-1].headers if hops else {},
                       b"", False, hops, error="too many redirects")
