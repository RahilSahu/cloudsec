"""Passive discovery: what cloud services does this target appear to use?

``collect`` gathers raw observations with ordinary, non-intrusive requests: DNS
records, the provider's published IP ranges, reverse DNS, RDAP ownership, one
page load over HTTP(S) through the SSRF guard (headers, TLS certificate,
redirects, page title, storage URLs in the page). No ports are scanned, no
paths are guessed, no storage is probed.

``analyze`` is pure: it turns observations into evidence, groups evidence by
provider and grades confidence from how many *independent* indicators agree.
It never infers who owns an account; the output says so explicitly.
"""
from __future__ import annotations

import ipaddress
import logging
import re
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from typing import Any, Callable

from ..models import Discovery, utcnow
from ..security.netguard import BlockedDestination, check_ip, safe_fetch
from ..security.redact import redact_text
from . import ipranges
from .dns import DnsError, Resolver
from .signatures import (ASSESSABLE, HEADER_SIGS, HOST_SIGS, HTML_TECH, MX_SIGS, NS_SIGS, PROVIDER_NAMES,
                         RANGE_SERVICE_CATEGORY, STORAGE_REFS, STRENGTH_POINTS, TECH, TXT_SIGS, Sig)
from .targets import Target, TargetError, parse

log = logging.getLogger(__name__)
MAX_IPS = 8
MAX_RDAP = 3
CNAME_DEPTH = 6
SAAS = {"google_workspace", "microsoft_365"}
EDGE = {"cdn", "waf"}
CIRCUMSTANTIAL = {"dns", "email", "saas"}
# discovered provider -> platform provider ids that can assess it with credentials
ASSESS_MAP = {"aws": ["aws"], "azure": ["azure"], "gcp": ["gcp"], "oci": ["oci"],
              "digitalocean": ["digitalocean", "do_spaces"], "wasabi": ["wasabi"], "backblaze_b2": ["backblaze_b2"],
              "linode": ["linode"], "vultr": ["vultr"], "cloudflare": ["cloudflare_r2"]}


@dataclass
class Evidence:
    provider: str
    service: str
    category: str
    kind: str
    strength: str
    observation: str
    signature: str
    note: str = ""


# ----------------------------------------------------------------- collection
def _registrable(host: str) -> list[str]:
    """Candidate zone apexes (host, parent, grandparent) for NS/MX/TXT."""
    parts = host.split(".")
    return [".".join(parts[i:]) for i in range(0, max(1, len(parts) - 1)) if len(parts) - i >= 2][:3]


def _cert_summary(der: bytes) -> dict:
    try:
        from cryptography import x509
        from cryptography.x509.oid import ExtensionOID, NameOID
        c = x509.load_der_x509_certificate(der)
        def name(n, oid):
            v = n.get_attributes_for_oid(oid)
            return v[0].value if v else ""
        try:
            sans = c.extensions.get_extension_for_oid(ExtensionOID.SUBJECT_ALTERNATIVE_NAME).value.get_values_for_type(x509.DNSName)
        except x509.ExtensionNotFound:
            sans = []
        nb, na = c.not_valid_before_utc, c.not_valid_after_utc
        return {"subject_cn": name(c.subject, NameOID.COMMON_NAME), "issuer_cn": name(c.issuer, NameOID.COMMON_NAME),
                "issuer_org": name(c.issuer, NameOID.ORGANIZATION_NAME), "sans": sans[:50], "san_count": len(sans),
                "not_before": nb.isoformat(), "not_after": na.isoformat(),
                "days_left": (na - datetime.now(timezone.utc)).days, "self_signed": c.issuer == c.subject,
                "serial": format(c.serial_number, "x")}
    except Exception as exc:  # noqa: BLE001
        return {"error": f"certificate not parsed ({type(exc).__name__})"}


def _http(url: str, resolver: Resolver, fetch: Callable | None) -> dict:
    fetch = fetch or safe_fetch
    try:
        r = fetch(url, resolver=resolver.addresses)
    except BlockedDestination as exc:
        return {"url": url, "error": f"blocked by SSRF guard: {exc}"}
    except Exception as exc:  # noqa: BLE001
        return {"url": url, "error": f"{type(exc).__name__}: {redact_text(str(exc))[:200]}"}
    body = r.body.decode("utf-8", "replace") if r.body else ""
    cookies = []
    for h in r.hops:
        raw = h.headers.get("set-cookie", "")
        for part in re.split(r",(?=\s*[A-Za-z0-9_\-]+=)", raw) if raw else []:
            name = part.split("=", 1)[0].strip()
            low = part.lower()
            cookies.append({"name": name[:80], "secure": "secure" in low, "httponly": "httponly" in low,
                            "samesite": (re.search(r"samesite=(\w+)", low) or [None, ""])[1]})
    headers = {k: v for k, v in r.headers.items() if k != "set-cookie"}
    title = re.search(r"<title[^>]*>([^<]{0,200})", body, re.I)
    return {"url": url, "final_url": r.final_url, "status": r.status, "headers": headers,
            "redirects": [{"url": h.url, "status": h.status, "ip": h.ip, "location": h.location,
                           "headers": {k: v for k, v in h.headers.items() if k != "set-cookie"}} for h in r.hops],
            "title": title.group(1).strip() if title else "", "body_excerpt_bytes": len(r.body),
            "truncated": r.truncated, "cookies": cookies[:30], "error": r.error,
            "tls": ({k: v for k, v in r.tls.items() if k != "cert_der"} |
                    ({"certificate": _cert_summary(r.tls["cert_der"])} if r.tls.get("cert_der") else {})),
            "_body": body}


def collect(target: Target, *, resolver: Resolver | None = None, ranges: ipranges.RangeIndex | None = None,
            fetch: Callable | None = None, rdap_fn: Callable | None = None, emit: Callable[[str], None] | None = None) -> dict:
    resolver = resolver or Resolver()
    emit = emit or (lambda m: None)
    raw: dict[str, Any] = {"target": asdict(target), "dns": {}, "cnames": [], "ips": [], "ip_info": {},
                           "http": [], "errors": [], "range_feeds": {}}
    if target.kind == "cloud_resource":
        return raw
    if target.kind == "ip":
        try:
            check_ip(target.ip)
        except BlockedDestination as exc:
            # Never probe, and never fetch provider feeds for, a private, loopback or reserved address.
            raw["ip_info"][target.ip] = {"ip": target.ip, "public": False, "note": str(exc)}
            raw["ips"] = [target.ip]
            raw["errors"].append(f"Blocked: {exc}. Discovery only contacts public internet addresses "
                                 "(outbound address guard), so nothing was requested from it.")
            return raw
    ranges = ranges if ranges is not None else ipranges.load()
    raw["range_feeds"] = ranges.status
    ips: list[str] = []
    if target.kind == "ip":
        ips = [target.ip]
    else:
        host = target.host
        emit(f"Resolving DNS for {host}")
        name = host
        for _ in range(CNAME_DEPTH):
            try:
                c = resolver.query(name, "CNAME")
            except DnsError as exc:
                raw["errors"].append(f"CNAME {name}: {exc}")
                break
            if not c:
                break
            raw["cnames"].append({"from": name, "to": c[0].lower()})
            name = c[0].lower()
        for rt in ("A", "AAAA"):
            try:
                raw["dns"][rt] = resolver.query(host, rt)
            except DnsError as exc:
                raw["errors"].append(f"{rt} {host}: {exc}")
                raw["dns"][rt] = []
        ips = [x for x in raw["dns"].get("A", []) + raw["dns"].get("AAAA", []) if _is_ip(x)]
        for zone in _registrable(host):
            for rt in ("NS", "MX", "TXT"):
                if raw["dns"].get(rt):
                    continue
                try:
                    v = resolver.query(zone, rt)
                except DnsError:
                    continue
                if v:
                    raw["dns"][rt] = v[:20]
                    raw["dns"][f"{rt}_zone"] = zone
        raw["dns_backend"] = sorted(resolver.used)
    for ip in ips[:MAX_IPS]:
        info: dict[str, Any] = {"ip": ip}
        try:
            check_ip(ip)
            info["public"] = True
        except BlockedDestination as exc:
            info["public"] = False
            info["note"] = str(exc)
            raw["ip_info"][ip] = info
            continue
        hits = ranges.lookup(ip)
        info["ranges"] = [{"provider": h.provider, "service": h.service, "region": h.region, "prefix": str(h.net)}
                          for h in hits[:4]]
        info["ptr"] = resolver.ptr(ip)[:5]
        raw["ip_info"][ip] = info
    raw["ips"] = ips
    for ip in [i for i in ips if raw["ip_info"].get(i, {}).get("public")][:MAX_RDAP]:
        from .rdap import lookup
        raw["ip_info"][ip]["rdap"] = (rdap_fn or lookup)(ip)
    if target.kind in ("url", "domain", "storage_endpoint"):
        emit(f"Loading {target.url} (headers and certificate only; one page load)")
        res = _http(target.url, resolver, fetch)
        raw["http"].append(res)
        if res.get("error") and target.url.startswith("https://") and "SSRF" not in res["error"]:
            raw["http"].append(_http("http://" + target.url[len("https://"):], resolver, fetch))
    elif target.kind == "ip" and raw["ip_info"].get(target.ip, {}).get("public"):
        raw["http"].append(_http(target.url or f"http://{target.ip}/", resolver, fetch))
    return raw


def _is_ip(x: str) -> bool:
    try:
        ipaddress.ip_address(x)
        return True
    except ValueError:
        return False


# -------------------------------------------------------------------- analysis
def _ev(sig: Sig, obs: str) -> Evidence:
    return Evidence(sig.provider, sig.service, sig.category, sig.kind, sig.strength, obs, sig.id, sig.note)


def _header_match(sig: Sig, headers: dict) -> str | None:
    name, rx = sig.pattern.split(":", 1)
    val = headers.get(name.lower())
    if val is None:
        return None
    return f"{name}: {val[:120]}" if re.search(rx, val, re.I) else None


def analyze(raw: dict) -> dict:
    t = raw["target"]
    ev: list[Evidence] = []
    if t["kind"] == "cloud_resource":
        prov = t["provider_hint"]
        ev.append(Evidence(prov, "resource identifier", "storage" if "bucket" in t["resource"] else "hosting",
                           "identifier", "definitive", f"input is a {PROVIDER_NAMES.get(prov, prov)} resource identifier",
                           f"id.{prov}"))
    hosts = ([t["host"]] if t.get("host") else []) + [c["to"] for c in raw.get("cnames", [])]
    for h in hosts:
        for sig in HOST_SIGS:
            if sig.rx.search(h):
                where = "input hostname" if h == t.get("host") else "CNAME target"
                strength = "definitive" if (h == t.get("host") and sig.category == "storage") else sig.strength
                e = _ev(sig, f"{where} {h}")
                e.strength = strength
                ev.append(e)
    for ip, info in (raw.get("ip_info") or {}).items():
        for r in info.get("ranges", [])[:2]:
            svc, cat = RANGE_SERVICE_CATEGORY.get((r["provider"], r["service"]), (r["service"] or r["provider"], "hosting"))
            strength = "medium" if r["service"] in ("AMAZON", "Google Cloud", "") else "strong"
            ev.append(Evidence(r["provider"], svc, cat, "ip_range", strength,
                               f"{ip} is in {PROVIDER_NAMES.get(r['provider'], r['provider'])}'s published range "
                               f"{r['prefix']} ({r['service']}{', ' + r['region'] if r['region'] else ''})",
                               f"range.{r['provider']}.{r['service']}",
                               "address operated by the provider; shared by many customers"))
        rd = info.get("rdap") or {}
        if rd.get("owner_provider"):
            ev.append(Evidence(rd["owner_provider"], "network registration", "hosting", "rdap", "medium",
                               f"{ip} registered to {rd.get('org') or rd.get('network')} ({rd.get('registry')})",
                               f"rdap.{rd['owner_provider']}", "registry record of the address block owner"))
        for ptr in info.get("ptr", []):
            for sig in HOST_SIGS:
                if sig.rx.search(ptr):
                    ev.append(_ev(sig, f"reverse DNS of {ip} is {ptr}"))
    dns = raw.get("dns", {})
    for ns in dns.get("NS", []):
        ev += [_ev(s, f"NS {ns}") for s in NS_SIGS if s.rx.search(ns.lower())]
    for mx in dns.get("MX", []):
        host_mx = (mx.split() or [""])[-1].rstrip(".").lower()
        ev += [_ev(s, f"MX {host_mx}") for s in MX_SIGS if s.rx.search(host_mx)]
    for txt in dns.get("TXT", []):
        ev += [_ev(s, "SPF record includes " + s.pattern.split(":", 1)[1].replace("\\", ""))
               for s in TXT_SIGS if s.rx.search(txt)]
    storage_refs: dict[tuple, dict] = {}
    tech: set[str] = set()
    header_seen: set[str] = set()
    for h in raw.get("http", []):
        headers = h.get("headers") or {}
        for hop in h.get("redirects", []):
            for sig in HEADER_SIGS:
                m = _header_match(sig, hop.get("headers", {}) if "headers" in hop else {})
                if m and sig.id not in header_seen:
                    header_seen.add(sig.id)
                    ev.append(_ev(sig, f"response header {m}"))
        for sig in HEADER_SIGS:
            m = _header_match(sig, headers)
            if m and sig.id not in header_seen:
                header_seen.add(sig.id)
                ev.append(_ev(sig, f"response header {m}"))
        for hname, rx, fmt in TECH:
            v = headers.get(hname)
            mm = rx.search(v) if v else None
            if mm:
                tech.add(fmt.format(*[g or "" for g in mm.groups()]).strip())
        body = h.get("_body") or ""
        for rx, label in HTML_TECH:
            mm = rx.search(body)
            if mm:
                tech.add(label.format(*mm.groups()) if mm.groups() else label)
        blob = body + "\n" + "\n".join(f"{k}: {v}" for k, v in headers.items())
        for prov, svc, rx, fmt in STORAGE_REFS:
            for mm in rx.finditer(blob):
                groups = [g or "" for g in mm.groups()]
                name = fmt.format(*groups).rstrip("/")
                key = (prov, name.lower())
                if key not in storage_refs and len(storage_refs) < 50:
                    storage_refs[key] = {"provider": prov, "service": svc, "name": name,
                                         "reference": mm.group(0)[:200], "found_in": "page/headers"}
    for c in raw.get("cnames", []):
        for prov, svc, rx, fmt in STORAGE_REFS:
            mm = rx.search(c["to"])
            if mm:
                name = fmt.format(*[g or "" for g in mm.groups()]).rstrip("/")
                storage_refs.setdefault((prov, name.lower()), {"provider": prov, "service": svc, "name": name,
                                                               "reference": c["to"], "found_in": "CNAME"})
    if t.get("host"):
        for prov, svc, rx, fmt in STORAGE_REFS:
            mm = rx.search(t["host"])
            if mm:
                name = fmt.format(*[g or "" for g in mm.groups()]).rstrip("/")
                storage_refs.setdefault((prov, name.lower()), {"provider": prov, "service": svc, "name": name,
                                                               "reference": t["host"], "found_in": "input"})
    for ref in storage_refs.values():
        if ref["found_in"] == "page/headers":
            ev.append(Evidence(ref["provider"], ref["service"], "storage", "storage_reference", "medium",
                               f"page references {ref['reference']}", f"ref.{ref['provider']}",
                               "the site links to this storage; it may belong to a third party"))
    providers = _grade(ev)
    tls = next((h.get("tls") for h in raw.get("http", []) if h.get("tls")), {})
    return {
        "target": t, "evidence": [asdict(e) for e in ev], "providers": providers,
        "infrastructure": [p for p in providers if p["role"] == "infrastructure"],
        "saas": [p for p in providers if p["role"] != "infrastructure"],
        "storage_references": list(storage_refs.values()), "technologies": sorted(tech),
        "dns": {k: v for k, v in dns.items()}, "cnames": raw.get("cnames", []),
        "ip_info": raw.get("ip_info", {}),
        "http": [{k: v for k, v in h.items() if k != "_body"} for h in raw.get("http", [])],
        "tls": tls, "errors": raw.get("errors", []), "range_feeds": raw.get("range_feeds", {}),
        "recommendations": _recommend(providers),
        "ownership_note": ("These indicators show which providers serve or host parts of this target. They do not show "
                           "who owns the cloud accounts involved. Shared CDN, hosting and DNS addresses serve many "
                           "customers. Only assess accounts and assets you are authorised to test."),
    }


def _grade(ev: list[Evidence]) -> list[dict]:
    by: dict[str, list[Evidence]] = {}
    for e in ev:
        by.setdefault(e.provider, []).append(e)
    out = []
    for prov, items in by.items():
        best: dict[str, Evidence] = {}
        for e in items:
            if e.signature not in best or STRENGTH_POINTS[e.strength] > STRENGTH_POINTS[best[e.signature].strength]:
                best[e.signature] = e
        uniq = list(best.values())
        points = sum(STRENGTH_POINTS[e.strength] for e in uniq)
        kinds = {e.kind for e in uniq}
        cats = {e.category for e in uniq}
        definitive = any(e.strength == "definitive" for e in uniq)
        if definitive or (points >= 6 and len(kinds) >= 2):
            conf = "high"
        elif points >= 3:
            conf = "medium"
        else:
            conf = "low"
        caveats = []
        if prov in SAAS:
            role = "saas"
            caveats.append("Software-as-a-service usage, not cloud infrastructure you can assess with this platform.")
        elif cats <= CIRCUMSTANTIAL:
            role = "circumstantial"
            conf = "low"
            caveats.append("Only DNS or email indicators: the provider runs DNS or mail for the domain, not necessarily "
                           "any hosting or storage.")
        else:
            role = "infrastructure"
        edge_only = role == "infrastructure" and cats - CIRCUMSTANTIAL <= EDGE
        if edge_only:
            if conf == "high":
                conf = "medium"   # strong evidence of the CDN, weak evidence of hosting
            caveats.append("Only edge/CDN indicators: the provider sits in front of the site. The origin may be hosted "
                           "anywhere, so this alone does not mean an account with this provider hosts the site.")
        services: dict[str, dict] = {}
        for e in uniq:
            s = services.setdefault(e.service, {"service": e.service, "category": e.category, "evidence": []})
            s["evidence"].append(e.observation)
        out.append({"provider": prov, "name": PROVIDER_NAMES.get(prov, prov), "confidence": conf, "points": points,
                    "indicator_kinds": sorted(kinds), "categories": sorted(cats), "role": role, "edge_only": edge_only,
                    "services": list(services.values()), "caveats": caveats,
                    "assessable_with": ASSESS_MAP.get(prov, []) if role == "infrastructure" else []})
    rank = {"high": 0, "medium": 1, "low": 2}
    out.sort(key=lambda p: (p["role"] != "infrastructure", rank[p["confidence"]], -p["points"]))
    return out


def _recommend(providers: list[dict]) -> list[dict]:
    recs = []
    for p in providers:
        if p["role"] != "infrastructure" or not p["assessable_with"]:
            continue
        recs.append({"provider": p["provider"], "confidence": p["confidence"], "platform_providers": p["assessable_with"],
                     "caveats": p["caveats"],
                     "prompt": f"Potential {p['name']} infrastructure detected. Would you like to perform an "
                               f"authorized {p['name']} security assessment?",
                     "actions": ["continue", "select_another_provider", "multi_cloud_discovery", "cancel"]})
    return recs


# ------------------------------------------------------------------- job runner
def run_discovery(discovery_id: str, **kw) -> str:
    from ..db import SessionLocal
    db = SessionLocal()
    try:
        d = db.get(Discovery, discovery_id)
        if d is None or d.status != "queued":
            return d.status if d else "missing"
        d.status = "running"
        db.commit()
        try:
            target = parse(d.raw_input)
            raw = collect(target, **kw)
            d.result = analyze(raw)
            d.target_kind = target.kind
            d.status = "completed"
        except TargetError as exc:
            d.status, d.error = "failed", str(exc)
        except Exception as exc:  # noqa: BLE001
            log.warning("discovery %s failed: %s", discovery_id, type(exc).__name__)
            d.status, d.error = "failed", f"Discovery failed: {type(exc).__name__}"
        d.finished_at = utcnow()
        db.commit()
        return d.status
    finally:
        db.close()
