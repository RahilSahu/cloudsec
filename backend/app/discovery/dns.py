"""DNS lookups for discovery.

Two back ends behind one interface:

* ``system`` – dnspython against the host's configured resolvers.
* ``doh``    – DNS-over-HTTPS (RFC 8484 JSON API) to one fixed, operator
  configured resolver. The resolver URL is never user-influenced, so this is
  not an SSRF vector; only the *query name* comes from the user.

``auto`` tries the system resolver and falls back to DoH when the host has no
working resolver (common in locked-down containers).
"""
from __future__ import annotations

import ipaddress
import logging
from typing import Callable

import httpx

from ..config import get_settings

log = logging.getLogger(__name__)
RTYPES = {"A": 1, "AAAA": 28, "CNAME": 5, "MX": 15, "NS": 2, "TXT": 16, "PTR": 12, "CAA": 257}


class DnsError(Exception):
    pass


def _system(name: str, rtype: str) -> list[str]:
    import dns.exception
    import dns.resolver
    try:
        ans = dns.resolver.resolve(name, rtype, lifetime=4.0, raise_on_no_answer=False)
    except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer):
        return []
    except dns.resolver.NoNameservers as exc:
        raise DnsError("no nameserver answered") from exc
    except dns.exception.Timeout as exc:
        raise DnsError("timeout") from exc
    except dns.resolver.NoResolverConfiguration as exc:
        raise DnsError("no resolver configured") from exc
    out = []
    for r in ans or []:
        if rtype == "MX":
            out.append(str(r.exchange).rstrip("."))
        elif rtype == "TXT":
            out.append(b"".join(r.strings).decode("utf-8", "replace"))
        else:
            out.append(r.to_text().rstrip("."))
    return out


def _doh(name: str, rtype: str, client: httpx.Client | None = None) -> list[str]:
    s = get_settings()
    own = client is None
    client = client or httpx.Client(timeout=6.0)
    try:
        r = client.get(s.discovery_doh_url, params={"name": name, "type": rtype},
                       headers={"accept": "application/dns-json"})
        if r.status_code != 200:
            raise DnsError(f"DoH HTTP {r.status_code}")
        data = r.json()
    except httpx.HTTPError as exc:
        raise DnsError(f"DoH {type(exc).__name__}") from exc
    finally:
        if own:
            client.close()
    status = data.get("Status")
    if status == 3:                  # NXDOMAIN
        return []
    if status not in (0, None):      # SERVFAIL, REFUSED, ...
        raise DnsError(f"DoH rcode {status}")
    want = RTYPES[rtype]
    out = []
    for a in data.get("Answer") or []:
        if a.get("type") != want:
            continue
        val = str(a.get("data", ""))
        if rtype == "MX":
            val = val.split()[-1] if val else val
        if rtype == "TXT":
            val = val.strip('"').replace('" "', "")
        out.append(val.rstrip("."))
    return out


class Resolver:
    def __init__(self, mode: str | None = None, doh_client: httpx.Client | None = None,
                 system_fn: Callable[[str, str], list[str]] | None = None):
        self.mode = mode or get_settings().discovery_dns
        self.doh_client = doh_client
        self.system_fn = system_fn or _system
        self.used = set()
        self._system_broken = False

    def query(self, name: str, rtype: str) -> list[str]:
        return [_norm(v, rtype) for v in self._query(name, rtype)]

    def _query(self, name: str, rtype: str) -> list[str]:
        if rtype not in RTYPES:
            raise ValueError(rtype)
        if self.mode in ("system", "auto") and not self._system_broken:
            try:
                res = self.system_fn(name, rtype)
                self.used.add("system")
                return res
            except DnsError:
                if self.mode == "system":
                    raise
                self._system_broken = True
        self.used.add("doh")
        return _doh(name, rtype, self.doh_client)

    def addresses(self, host: str) -> list[str]:
        """A + AAAA; used by the SSRF guard so it vets exactly what we connect to."""
        out: list[str] = []
        for t in ("A", "AAAA"):
            try:
                out += [x for x in self.query(host, t) if _is_ip(x)]
            except DnsError:
                continue
        return sorted(set(out))

    def ptr(self, ip: str) -> list[str]:
        rev = ipaddress.ip_address(ip).reverse_pointer
        try:
            return self.query(rev, "PTR")
        except DnsError:
            return []


def _norm(v: str, rtype: str) -> str:
    """Host-valued records lose the root dot; MX keeps its preference ("10 mx.example.com")."""
    v = v.strip()
    if rtype in ("CNAME", "NS", "PTR"):
        return v.rstrip(".").lower()
    if rtype == "MX":
        parts = v.split()
        return " ".join(parts[:-1] + [parts[-1].rstrip(".").lower()]) if parts else v
    if rtype == "TXT":
        return v.replace('" "', "").strip('"')
    return v


def _is_ip(x: str) -> bool:
    try:
        ipaddress.ip_address(x)
        return True
    except ValueError:
        return False
