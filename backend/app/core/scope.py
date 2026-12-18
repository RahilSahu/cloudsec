"""Authorisation scope.

A scope is the assessor's recorded authorisation: which providers, which
accounts / resources / hosts, what is excluded, which optional (non-default)
test classes are allowed, and until when. Nothing is assessed unless a scope
names it. Target entries::

    {"type": "cloud_account", "provider": "aws", "value": "123456789012"}
    {"type": "resource", "provider": "aws", "resource_type": "AWS::S3::Bucket", "pattern": "prod-*"}
    {"type": "domain", "value": "example.com"}           # host and its subdomains
    {"type": "host", "value": "www.example.com"}         # exact host
    {"type": "ip", "value": "203.0.113.0/28"}            # address or CIDR
"""
from __future__ import annotations

import fnmatch
import ipaddress
from datetime import datetime, timezone
from typing import Callable

from ..models import Scope

TARGET_TYPES = {"cloud_account", "resource", "domain", "host", "ip"}


class ScopeViolation(Exception):
    pass


def validate_targets(entries: list) -> list[dict]:
    out = []
    for e in entries or []:
        if not isinstance(e, dict) or e.get("type") not in TARGET_TYPES:
            raise ValueError("each target needs a 'type' of " + ", ".join(sorted(TARGET_TYPES)))
        t = e["type"]
        if t == "cloud_account":
            if not e.get("provider") or not str(e.get("value", "")).strip():
                raise ValueError("cloud_account target needs provider and value")
            out.append({"type": t, "provider": str(e["provider"]), "value": str(e["value"]).strip()})
        elif t == "resource":
            if not e.get("provider") or not e.get("resource_type") or not e.get("pattern"):
                raise ValueError("resource target needs provider, resource_type and pattern")
            out.append({"type": t, "provider": str(e["provider"]), "resource_type": str(e["resource_type"]),
                        "pattern": str(e["pattern"])[:300]})
        elif t in ("domain", "host"):
            v = str(e.get("value", "")).strip().lower().rstrip(".")
            if not v or "/" in v or " " in v or len(v) > 253:
                raise ValueError(f"invalid {t}: {v!r}")
            out.append({"type": t, "value": v})
        else:
            v = str(e.get("value", "")).strip()
            ipaddress.ip_network(v, strict=False)
            out.append({"type": t, "value": v})
    return out


def is_active(scope: Scope, now: datetime | None = None) -> bool:
    now = now or datetime.now(timezone.utc)
    if scope.status != "active":
        return False
    exp = scope.expires_at
    if exp is not None:
        if exp.tzinfo is None:
            exp = exp.replace(tzinfo=timezone.utc)
        if exp <= now:
            return False
    return True


def covers_account(scope: Scope, provider: str, account_ref: str) -> bool:
    if provider not in (scope.providers or []):
        return False
    return any(t.get("type") == "cloud_account" and t.get("provider") == provider and t.get("value") == account_ref
               for t in scope.targets or [])


def resource_filter(scope: Scope, provider: str) -> Callable[[str, str], bool]:
    includes = [t for t in scope.targets or [] if t.get("type") == "resource" and t.get("provider") == provider]
    excludes = [t for t in scope.exclusions or [] if t.get("type") == "resource" and t.get("provider") == provider]

    def f(rtype: str, name: str) -> bool:
        for x in excludes:
            if x["resource_type"] in (rtype, "*") and fnmatch.fnmatchcase(name, x["pattern"]):
                return False
        typed = [x for x in includes if x["resource_type"] in (rtype, "*")]
        if not typed:
            return True    # whole account in scope for this resource type
        return any(fnmatch.fnmatchcase(name, x["pattern"]) for x in typed)
    return f


def host_in_scope(scope: Scope, host: str) -> bool:
    """A hostname is in scope only through a host/domain entry; an IP entry
    authorises that address only, never every name that happens to resolve to
    it (shared CDN / hosting addresses)."""
    host = host.lower().rstrip(".")
    for x in scope.exclusions or []:
        if x.get("type") == "host" and x["value"] == host:
            return False
        if x.get("type") == "domain" and (host == x["value"] or host.endswith("." + x["value"])):
            return False
    for t in scope.targets or []:
        if t.get("type") == "host" and t["value"] == host:
            return True
        if t.get("type") == "domain" and (host == t["value"] or host.endswith("." + t["value"])):
            return True
        if t.get("type") == "ip":
            try:
                net = ipaddress.ip_network(t["value"], strict=False)
                try:
                    if ipaddress.ip_address(host) in net:
                        return True
                except ValueError:
                    continue
            except ValueError:
                continue
    return False
