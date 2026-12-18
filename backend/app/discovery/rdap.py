"""IP ownership via RDAP (the successor to WHOIS).

Queries go to rdap.org, which redirects to the authoritative regional
registry. Only those registries are followed; the queried address has already
been validated as a public IP. Returns the registered network name, owning
organisation, country and, where the registry publishes it, the origin ASN.
"""
from __future__ import annotations

import ipaddress
from urllib.parse import urlsplit

import httpx

RDAP_HOSTS = {"rdap.org", "rdap.arin.net", "rdap.db.ripe.net", "rdap.apnic.net", "rdap.lacnic.net",
              "rdap.afrinic.net"}

OWNER_HINTS = [("AMAZON", "aws"), ("AWS", "aws"), ("MICROSOFT", "azure"), ("MSFT", "azure"), ("GOOGLE", "gcp"),
               ("ORACLE", "oci"), ("DIGITALOCEAN", "digitalocean"), ("CLOUDFLARE", "cloudflare"),
               ("LINODE", "linode"), ("AKAMAI", "akamai"), ("FASTLY", "fastly"), ("HETZNER", "hetzner"),
               ("OVH", "ovhcloud"), ("ALIBABA", "alibaba"), ("TENCENT", "tencent"), ("VULTR", "vultr"),
               ("CHOOPA", "vultr"), ("IBM", "ibm"), ("SOFTLAYER", "ibm")]


def _org(entities: list) -> str:
    for e in entities or []:
        if "registrant" in (e.get("roles") or []):
            for item in (e.get("vcardArray") or [None, []])[1]:
                if item and item[0] == "fn":
                    return str(item[3])[:200]
    return ""


def lookup(ip: str, client: httpx.Client | None = None) -> dict:
    ipaddress.ip_address(ip)
    own = client is None
    client = client or httpx.Client(timeout=8.0)
    try:
        url = f"https://rdap.org/ip/{ip}"
        for _ in range(4):
            if urlsplit(url).hostname not in RDAP_HOSTS:
                return {"error": "redirect to an unexpected registry was not followed"}
            r = client.get(url, headers={"accept": "application/rdap+json"})
            if r.status_code in (301, 302, 303, 307, 308) and r.headers.get("location"):
                url = r.headers["location"]
                continue
            if r.status_code != 200:
                return {"error": f"RDAP HTTP {r.status_code}"}
            d = r.json()
            break
        else:
            return {"error": "too many RDAP redirects"}
    except (httpx.HTTPError, ValueError) as exc:
        return {"error": f"RDAP unavailable ({type(exc).__name__})"}
    finally:
        if own:
            client.close()
    asns = d.get("arin_originas0_originautnums") or []
    out = {"network": str(d.get("name", ""))[:100], "handle": str(d.get("handle", ""))[:100],
           "country": str(d.get("country", ""))[:8], "org": _org(d.get("entities")),
           "range": f"{d.get('startAddress', '')} - {d.get('endAddress', '')}",
           "asn": [int(a) for a in asns if str(a).isdigit()][:5], "registry": urlsplit(url).hostname}
    text = f"{out['network']} {out['org']}".upper()
    out["owner_provider"] = next((pid for key, pid in OWNER_HINTS if key in text), "")
    return out
