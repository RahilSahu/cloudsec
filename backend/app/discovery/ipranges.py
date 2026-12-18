"""Providers' own published IP range files.

An address inside a provider's published range proves the *provider* operates
that address (e.g. a CloudFront edge). It says nothing about which customer
account a website belongs to: CDN and shared hosting addresses serve many
customers. The discovery engine labels evidence accordingly.

Feeds are downloaded from fixed, provider-owned URLs (not user input), cached
on disk, and refreshed after ``ip_ranges_max_age_hours``. Azure publishes its
Service Tags file under a URL that changes weekly and cannot be fetched
anonymously in a stable way, so Azure is detected from DNS/HTTP signatures
instead (documented limitation).
"""
from __future__ import annotations

import ipaddress
import json
import logging
import os
import threading
import time
from dataclasses import dataclass
from typing import Callable

import httpx

from ..config import get_settings

log = logging.getLogger(__name__)

FEEDS = {
    "aws": "https://ip-ranges.amazonaws.com/ip-ranges.json",
    "gcp": "https://www.gstatic.com/ipranges/cloud.json",
    "oci": "https://docs.oracle.com/en-us/iaas/tools/public_ip_ranges.json",
    "cloudflare_v4": "https://www.cloudflare.com/ips-v4",
    "cloudflare_v6": "https://www.cloudflare.com/ips-v6",
    "digitalocean": "https://digitalocean.com/geo/google.csv",
}


@dataclass(frozen=True)
class Range:
    net: ipaddress._BaseNetwork
    provider: str
    service: str
    region: str


def parse_aws(data: dict) -> list[Range]:
    out = []
    for p in data.get("prefixes", []):
        out.append(Range(ipaddress.ip_network(p["ip_prefix"]), "aws", p.get("service", ""), p.get("region", "")))
    for p in data.get("ipv6_prefixes", []):
        out.append(Range(ipaddress.ip_network(p["ipv6_prefix"]), "aws", p.get("service", ""), p.get("region", "")))
    return out


def parse_gcp(data: dict) -> list[Range]:
    out = []
    for p in data.get("prefixes", []):
        pfx = p.get("ipv4Prefix") or p.get("ipv6Prefix")
        if pfx:
            out.append(Range(ipaddress.ip_network(pfx), "gcp", p.get("service", "Google Cloud"), p.get("scope", "")))
    return out


def parse_oci(data: dict) -> list[Range]:
    out = []
    for reg in data.get("regions", []):
        for c in reg.get("cidrs", []):
            tags = ",".join(c.get("tags", []))
            out.append(Range(ipaddress.ip_network(c["cidr"]), "oci", tags or "OCI", reg.get("region", "")))
    return out


def parse_lines(text: str, provider: str, service: str) -> list[Range]:
    out = []
    for line in text.splitlines():
        line = line.strip()
        if line and not line.startswith("#"):
            out.append(Range(ipaddress.ip_network(line, strict=False), provider, service, ""))
    return out


def parse_do_csv(text: str) -> list[Range]:
    out = []
    for line in text.splitlines():
        cols = [c.strip() for c in line.split(",")]
        if cols and cols[0]:
            try:
                out.append(Range(ipaddress.ip_network(cols[0], strict=False), "digitalocean", "DigitalOcean",
                                 cols[3] if len(cols) > 3 else ""))
            except ValueError:
                continue
    return out


PARSERS: dict[str, Callable] = {
    "aws": lambda b: parse_aws(json.loads(b)),
    "gcp": lambda b: parse_gcp(json.loads(b)),
    "oci": lambda b: parse_oci(json.loads(b)),
    "cloudflare_v4": lambda b: parse_lines(b.decode(), "cloudflare", "Cloudflare edge"),
    "cloudflare_v6": lambda b: parse_lines(b.decode(), "cloudflare", "Cloudflare edge"),
    "digitalocean": lambda b: parse_do_csv(b.decode()),
}


class RangeIndex:
    def __init__(self, ranges: list[Range] | None = None, status: dict | None = None):
        self.ranges = ranges or []
        self.status = status or {}

    def lookup(self, ip: str) -> list[Range]:
        addr = ipaddress.ip_address(ip)
        hits = [r for r in self.ranges if r.net.version == addr.version and addr in r.net]
        # most specific first; AWS lists the generic "AMAZON" alongside the specific service
        hits.sort(key=lambda r: (-r.net.prefixlen, r.service == "AMAZON"))
        return hits


_lock = threading.Lock()
_cached: tuple[float, RangeIndex] | None = None


def load(fetch: Callable[[str], bytes] | None = None, force: bool = False) -> RangeIndex:
    """Load ranges from the disk cache, refreshing stale feeds. A feed that
    cannot be fetched is reported as unavailable, never guessed."""
    global _cached
    s = get_settings()
    with _lock:
        if _cached and not force and time.time() - _cached[0] < 3600:
            return _cached[1]
        os.makedirs(s.ip_ranges_cache_dir, exist_ok=True)
        ranges: list[Range] = []
        status: dict[str, str] = {}
        for name, url in FEEDS.items():
            path = os.path.join(s.ip_ranges_cache_dir, name)
            raw = None
            fresh = os.path.exists(path) and time.time() - os.path.getmtime(path) < s.ip_ranges_max_age_hours * 3600
            if not fresh:
                try:
                    raw = (fetch or _http_get)(url)
                    with open(path + ".tmp", "wb") as fh:
                        fh.write(raw)
                    os.replace(path + ".tmp", path)
                except Exception as exc:  # noqa: BLE001
                    log.info("ip range feed %s unavailable: %s", name, type(exc).__name__)
            if raw is None and os.path.exists(path):
                with open(path, "rb") as fh:
                    raw = fh.read()
                status[name] = "cached" if fresh else "stale"
            elif raw is not None:
                status[name] = "fresh"
            if raw is None:
                status[name] = "unavailable"
                continue
            try:
                ranges += PARSERS[name](raw)
            except Exception:  # noqa: BLE001
                status[name] = "unparseable"
        idx = RangeIndex(ranges, status)
        _cached = (time.time(), idx)
        return idx


def _http_get(url: str) -> bytes:
    with httpx.Client(timeout=20.0, follow_redirects=True, max_redirects=3) as c:
        r = c.get(url)
        r.raise_for_status()
        if len(r.content) > 50_000_000:
            raise ValueError("feed too large")
        return r.content


def reset_cache() -> None:
    global _cached
    with _lock:
        _cached = None
