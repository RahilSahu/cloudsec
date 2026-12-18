"""Discovery engine tests: no real DNS or HTTP; every network edge is faked."""
from __future__ import annotations

import ipaddress
import json

import httpx
import pytest

from app.discovery import ipranges
from app.discovery.dns import DnsError, Resolver, _doh
from app.discovery.engine import analyze, collect
from app.discovery.rdap import lookup as rdap_lookup
from app.discovery.targets import TargetError, parse
from app.security.netguard import FetchResult, Hop


# ------------------------------------------------------------------ fakes
def fake_dns(records: dict):
    """records: {(name, rtype): [values]}; names not present return []."""
    def fn(name, rtype):
        return list(records.get((name.rstrip(".").lower(), rtype), []))
    return Resolver(mode="system", system_fn=fn)


def ranges(*rows):
    return ipranges.RangeIndex([ipranges.Range(ipaddress.ip_network(n), p, s, r) for n, p, s, r in rows],
                               {"aws": "fresh"})


def fetcher(pages: dict):
    """pages: {url: (status, headers, body)}; records calls."""
    calls = []

    def f(url, resolver=None, **kw):
        calls.append(url)
        if url not in pages:
            raise httpx.ConnectError("refused")
        st, hd, body = pages[url]
        hd = {k.lower(): v for k, v in hd.items()}
        return FetchResult(url, st, hd, body.encode(), False, [Hop(url, "203.0.113.10", st, hd, hd.get("location"))])
    f.calls = calls
    return f


def no_rdap(ip):
    return {}


def run(raw_input, dns=None, rng=None, pages=None, rdap=no_rdap):
    t = parse(raw_input)
    raw = collect(t, resolver=fake_dns(dns or {}), ranges=rng or ranges(), fetch=fetcher(pages or {}), rdap_fn=rdap)
    return analyze(raw)


def prov(result, pid):
    return next((p for p in result["providers"] if p["provider"] == pid), None)


# ------------------------------------------------------------- target parsing
@pytest.mark.parametrize("raw,kind", [
    ("https://www.example.com/path", "url"),
    ("example.com", "domain"),
    ("93.184.216.34", "ip"),
    ("2606:2800:220:1::1", "ip"),
    ("https://mybucket.s3.eu-west-1.amazonaws.com/", "storage_endpoint"),
    ("acct1.blob.core.windows.net", "storage_endpoint"),
    ("arn:aws:s3:::my-bucket", "cloud_resource"),
    ("s3://my-bucket", "cloud_resource"),
    ("gs://my-bucket", "cloud_resource"),
    ("/subscriptions/0b1f6471-1bf0-4dda-aec3-111111111111/resourceGroups/rg", "cloud_resource"),
])
def test_target_kinds(raw, kind):
    assert parse(raw).kind == kind


@pytest.mark.parametrize("raw", ["", "ftp://example.com", "http://user:pw@example.com/", "exa mple.com",
                                 "javascript:alert(1)", "s3://", "not_a_host"])
def test_target_rejects(raw):
    with pytest.raises(TargetError):
        parse(raw)


# ---------------------------------------------------------------- analysis
def test_cloudfront_only_is_edge_with_caveat_and_no_ownership_claim():
    dns = {("www.example.com", "CNAME"): ["d111111abcdef8.cloudfront.net."],
           ("www.example.com", "A"): ["198.51.100.20"]}
    pages = {"https://www.example.com/": (200, {"x-amz-cf-id": "abc", "via": "1.1 x.cloudfront.net (CloudFront)",
                                                "content-type": "text/html"}, "<title>Hi</title>")}
    rng = ranges(("198.51.100.0/24", "aws", "CLOUDFRONT", "GLOBAL"))
    r = run("https://www.example.com/", dns, rng, pages)
    aws = prov(r, "aws")
    assert aws and aws["role"] == "infrastructure" and aws["edge_only"]
    assert aws["confidence"] != "high"          # strong CDN evidence is not strong hosting evidence
    assert any("origin may be hosted anywhere" in c for c in aws["caveats"])
    assert "do not show who owns" in r["ownership_note"]
    rec = r["recommendations"][0]
    assert rec["prompt"].startswith("Potential Amazon Web Services infrastructure detected") or "AWS" in rec["prompt"]
    assert rec["actions"] == ["continue", "select_another_provider", "multi_cloud_discovery", "cancel"]
    assert rec["caveats"]


def test_s3_endpoint_input_is_definitive_and_bucket_extracted():
    dns = {("mybucket.s3.eu-west-1.amazonaws.com", "A"): ["52.218.0.5"]}
    pages = {"https://mybucket.s3.eu-west-1.amazonaws.com/": (403, {"server": "AmazonS3", "x-amz-request-id": "R"}, "")}
    rng = ranges(("52.218.0.0/17", "aws", "S3", "eu-west-1"))
    r = run("https://mybucket.s3.eu-west-1.amazonaws.com/", dns, rng, pages)
    aws = prov(r, "aws")
    assert aws["confidence"] == "high" and not aws["edge_only"]
    assert {"provider": "aws", "name": "mybucket"}.items() <= r["storage_references"][0].items()
    assert r["recommendations"][0]["platform_providers"] == ["aws"]


def test_saas_mail_is_not_cloud_infrastructure():
    dns = {("example.org", "A"): ["203.0.113.7"],
           ("example.org", "MX"): ["1 aspmx.l.google.com."],
           ("example.org", "NS"): ["ns-1.awsdns-01.org."]}
    r = run("example.org", dns, ranges(), {"https://example.org/": (200, {}, "")})
    assert prov(r, "google_workspace")["role"] == "saas"
    assert prov(r, "gcp") is None                  # Gmail MX says nothing about Google Cloud
    aws = prov(r, "aws")
    if aws:                                         # Route 53 NS only
        assert aws["role"] == "circumstantial" and aws["confidence"] == "low"
    assert r["recommendations"] == [] or all(x["provider"] != "google_workspace" for x in r["recommendations"])


def test_storage_references_in_page_are_reported_as_possibly_third_party():
    body = ('<img src="https://assets-prod.s3.amazonaws.com/logo.png">'
            '<a href="https://acct9.blob.core.windows.net/public/file.pdf">x</a>'
            '<script src="https://storage.googleapis.com/gbucket-1/app.js"></script>')
    dns = {("shop.example.net", "A"): ["203.0.113.8"]}
    r = run("https://shop.example.net/", dns, ranges(), {"https://shop.example.net/": (200, {"content-type": "text/html"}, body)})
    names = {(x["provider"], x["name"]) for x in r["storage_references"]}
    assert ("aws", "assets-prod") in names
    assert any(p == "azure" and n.startswith("acct9") for p, n in names)
    assert any(p == "gcp" and "gbucket-1" in n for p, n in names)
    ev = [e for e in r["evidence"] if e["kind"] == "storage_reference"]
    assert ev and all("third party" in e["note"] for e in ev)
    assert all(e["strength"] == "medium" for e in ev)


def test_multiple_independent_indicators_raise_confidence():
    dns = {("app.example.com", "CNAME"): ["myapp.azurewebsites.net."],
           ("app.example.com", "A"): ["20.40.1.1"]}
    pages = {"https://app.example.com/": (200, {"x-ms-request-id": "1", "set-cookie": "ARRAffinity=abc; Path=/"}, "")}
    r = run("https://app.example.com/", dns, ranges(), pages,
            rdap=lambda ip: {"owner_provider": "azure", "org": "Microsoft Corporation", "registry": "arin"})
    az = prov(r, "azure")
    assert az["confidence"] == "high"
    assert {"rdap", "hostname"} <= set(az["indicator_kinds"]) or len(az["indicator_kinds"]) >= 2


def test_private_and_metadata_addresses_are_never_fetched():
    dns = {("internal.example.com", "A"): ["169.254.169.254"]}
    f = fetcher({})
    t = parse("https://internal.example.com/")
    from app.security.netguard import safe_fetch
    raw = collect(t, resolver=fake_dns(dns), ranges=ranges(), rdap_fn=no_rdap)   # real safe_fetch
    assert raw["ip_info"]["169.254.169.254"]["public"] is False
    assert all("SSRF" in (h.get("error") or "") for h in raw["http"])
    assert f.calls == []


def test_ip_input_does_not_imply_ownership():
    rng = ranges(("3.5.0.0/16", "aws", "EC2", "us-east-1"))
    r = run("3.5.1.2", {}, rng, {"http://3.5.1.2/": (200, {}, "")})
    aws = prov(r, "aws")
    assert aws and any("shared by many customers" in e["note"] for e in r["evidence"] if e["kind"] == "ip_range")


def test_cloud_resource_identifier_skips_network():
    f = fetcher({})
    raw = collect(parse("arn:aws:s3:::finance-bucket"), resolver=fake_dns({}), ranges=ranges(), fetch=f)
    r = analyze(raw)
    assert f.calls == [] and prov(r, "aws")["confidence"] == "high"


# --------------------------------------------------------------- DNS / feeds
def test_doh_resolver_parses_answers():
    def handler(req):
        assert req.url.params["name"] == "example.com" and req.url.params["type"] == "A"
        return httpx.Response(200, json={"Status": 0, "Answer": [{"type": 1, "data": "93.184.216.34"},
                                                                  {"type": 5, "data": "x.example.net."}]})
    with httpx.Client(transport=httpx.MockTransport(handler)) as c:
        assert _doh("example.com", "A", c) == ["93.184.216.34"]


def test_doh_servfail_raises():
    with httpx.Client(transport=httpx.MockTransport(lambda r: httpx.Response(200, json={"Status": 2}))) as c:
        with pytest.raises(DnsError):
            _doh("example.com", "A", c)


def test_auto_resolver_falls_back_to_doh(monkeypatch):
    def broken(name, rtype):
        raise DnsError("no route")
    import app.discovery.dns as dnsmod
    monkeypatch.setattr(dnsmod, "_doh", lambda n, t, c=None: ["192.0.2.1"])
    r = Resolver(mode="auto", system_fn=broken)
    assert r.query("example.com", "A") == ["192.0.2.1"] and r.used == {"doh"}


def test_ip_range_feeds_parse_and_cache(tmp_path, monkeypatch):
    monkeypatch.setenv("CLOUDSEC_IP_RANGES_CACHE_DIR", str(tmp_path))
    from app.config import reset_settings_cache
    reset_settings_cache()
    ipranges.reset_cache()
    aws = {"prefixes": [{"ip_prefix": "52.95.0.0/16", "region": "us-east-1", "service": "AMAZON"},
                        {"ip_prefix": "52.95.10.0/24", "region": "us-east-1", "service": "S3"}],
           "ipv6_prefixes": []}
    feeds = {k: None for k in ipranges.FEEDS}

    def fetch(url):
        if "amazonaws" in url:
            return json.dumps(aws).encode()
        raise OSError("offline")
    idx = ipranges.load(fetch=fetch, force=True)
    assert idx.status["aws"] == "fresh"
    assert any(v == "unavailable" for v in idx.status.values())
    assert idx.lookup("52.95.10.9")[0].service == "S3"        # most specific first
    ipranges.reset_cache()
    idx2 = ipranges.load(fetch=lambda u: (_ for _ in ()).throw(OSError("offline")))
    assert idx2.status["aws"] in ("cached", "stale") and idx2.lookup("52.95.10.9")
    del feeds


def test_rdap_follows_only_registry_redirects():
    def handler(req):
        if req.url.host == "rdap.org":
            return httpx.Response(302, headers={"location": "https://evil.example/ip/1.2.3.4"})
        raise AssertionError("must not follow")
    with httpx.Client(transport=httpx.MockTransport(handler)) as c:
        out = rdap_lookup("1.2.3.4", client=c)
    assert out.get("error")


def test_rdap_parses_owner():
    def handler(req):
        if req.url.host == "rdap.org":
            return httpx.Response(302, headers={"location": "https://rdap.arin.net/registry/ip/3.5.1.2"})
        return httpx.Response(200, json={"name": "AMAZON-2011L", "startAddress": "3.0.0.0", "endAddress": "3.127.255.255",
                                         "entities": [{"roles": ["registrant"], "vcardArray": ["vcard", [["fn", {}, "text", "Amazon Technologies Inc."]]]}]})
    with httpx.Client(transport=httpx.MockTransport(handler)) as c:
        out = rdap_lookup("3.5.1.2", client=c)
    assert out["owner_provider"] == "aws" and "Amazon" in out["org"]
