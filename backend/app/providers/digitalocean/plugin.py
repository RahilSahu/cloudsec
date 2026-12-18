"""DigitalOcean provider: account verification and network-exposure checks over
the public API with a read-only scoped token. Spaces buckets are assessed by the
``do_spaces`` S3-compatible plugin, because Spaces uses separate keys.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any, Callable

from ...core.plugin import (AssetRecord, AuthError, AuthMethod, FieldSpec, FindingDraft, Identity, ModuleSpec,
                            ProviderPlugin, ProviderSession, ScanContext, Severity as S, Validation as V)

API = "https://api.digitalocean.com"
TOKEN_RE = re.compile(r"^(dop_v1_[a-f0-9]{64}|[a-f0-9]{64})$")
WORLD = {"0.0.0.0/0", "::/0"}
SENSITIVE_PORTS = {22: "SSH", 3389: "RDP", 3306: "MySQL", 5432: "PostgreSQL", 6379: "Redis", 27017: "MongoDB",
                   9200: "Elasticsearch", 11211: "Memcached", 2375: "Docker API", 5601: "Kibana", 25060: "Managed DB",
                   1433: "SQL Server", 5984: "CouchDB", 9000: "Admin consoles", 8080: "HTTP admin"}
SCOPES = ["account:read", "droplet:read", "firewall:read", "database:read", "load_balancer:read"]


class DoHttpError(Exception):
    def __init__(self, status: int):
        super().__init__(f"HTTP {status}")
        self.status = status


@dataclass
class DoSession(ProviderSession):
    token: str
    get_fn: Callable[[str, dict], Any] | None = None
    _client: Any = field(default=None, repr=False)

    def get(self, path: str, params: dict | None = None) -> dict:
        if self.get_fn:
            return self.get_fn(path, params or {})
        import httpx
        if self._client is None:
            self._client = httpx.Client(base_url=API, timeout=20, follow_redirects=False,
                                        headers={"Authorization": f"Bearer {self.token}",
                                                 "User-Agent": "CloudSec/1.0 read-only-assessment"})
        r = self._client.get(path, params=params)
        if r.status_code != 200:
            raise DoHttpError(r.status_code)
        return r.json()

    def pages(self, path: str, key: str, ctx: ScanContext | None = None) -> list:
        out, page = [], 1
        while page and page <= 50:
            if ctx:
                ctx.check_cancel()
                ctx.throttle()
            r = self.get(path, {"page": page, "per_page": 200})
            out += r.get(key, [])
            page = page + 1 if (r.get("links", {}).get("pages") or {}).get("next") else 0
        return out

    def close(self) -> None:
        if self._client is not None:
            self._client.close()
        self._client = None
        self.token = ""


def _rule_ports(rule: dict) -> set[int] | str:
    ports = str(rule.get("ports") or "0")
    if ports in ("0", "all", "1-65535"):
        return "all"
    if "-" in ports:
        a, b = ports.split("-", 1)
        lo, hi = int(a), int(b)
        return {p for p in SENSITIVE_PORTS if lo <= p <= hi}
    return {int(ports)}


def evaluate_firewalls(firewalls: list[dict]) -> tuple[list[FindingDraft], list[tuple]]:
    F, cov = [], []
    for fw in firewalls:
        rid = f"do:firewall:{fw['id']}"
        bad = []
        for rule in fw.get("inbound_rules", []):
            src = set((rule.get("sources") or {}).get("addresses") or [])
            if not (src & WORLD) or rule.get("protocol") == "icmp":
                continue
            ports = _rule_ports(rule)
            if ports == "all":
                bad.append(("all ports", rule.get("protocol")))
            else:
                bad += [(f"{p} ({SENSITIVE_PORTS[p]})", rule.get("protocol")) for p in ports if p in SENSITIVE_PORTS]
        if bad:
            allp = any(b[0] == "all ports" for b in bad)
            F.append(FindingDraft(
                check_id="DO-NET-001", title="Cloud firewall allows internet access to sensitive ports",
                severity=S.HIGH if allp or any(b[0].startswith(("22", "3389", "6379", "27017", "9200", "2375")) for b in bad) else S.MEDIUM,
                validation=V.POTENTIAL, resource_id=rid, resource_type="do:firewall", region="global",
                category="network-exposure", cwe="CWE-284",
                description=f"Firewall '{fw.get('name')}' accepts traffic from 0.0.0.0/0 or ::/0 on administrative or data ports.",
                technical_details="Open rules: " + ", ".join(f"{p}/{proto}" for p, proto in bad[:20])
                                  + f". Applies to {len(fw.get('droplet_ids') or [])} droplet(s) and tags {fw.get('tags') or []}.",
                impact="Services behind these ports can be brute-forced or exploited from anywhere.",
                remediation="Restrict sources to known IP ranges or a VPN/bastion, and close ports that do not need to be public.",
                references=["https://docs.digitalocean.com/products/networking/firewalls/how-to/configure-rules/"],
                evidence={"open": bad[:50], "droplet_ids": (fw.get("droplet_ids") or [])[:50]}))
        else:
            cov.append(("DO-NET-001", rid, "pass", ""))
    return F, cov


def evaluate_droplets(droplets: list[dict], firewalls: list[dict]) -> tuple[list[FindingDraft], list[tuple], list[AssetRecord]]:
    F, cov, assets = [], [], []
    protected_ids = {d for fw in firewalls for d in (fw.get("droplet_ids") or [])}
    protected_tags = {t for fw in firewalls for t in (fw.get("tags") or [])}
    open_ids = set()
    for fw in firewalls:
        for rule in fw.get("inbound_rules", []):
            src = set((rule.get("sources") or {}).get("addresses") or [])
            if src & WORLD and rule.get("protocol") != "icmp" and _rule_ports(rule) != set():
                open_ids |= set(fw.get("droplet_ids") or [])
    for d in droplets:
        rid = f"do:droplet:{d['id']}"
        v4 = [n["ip_address"] for n in (d.get("networks") or {}).get("v4", []) if n.get("type") == "public"]
        covered = d["id"] in protected_ids or bool(set(d.get("tags") or []) & protected_tags)
        exposure = "public" if v4 and (not covered or d["id"] in open_ids) else ("private" if not v4 else "restricted")
        assets.append(AssetRecord("do:droplet", rid, d.get("name", str(d["id"])), (d.get("region") or {}).get("slug", ""),
                                  exposure, {"public_ipv4": v4, "tags": d.get("tags") or [], "firewall": covered}))
        if v4 and not covered:
            F.append(FindingDraft(
                check_id="DO-NET-002", title="Droplet with a public IP has no cloud firewall",
                severity=S.MEDIUM, validation=V.POTENTIAL, resource_id=rid, resource_type="do:droplet",
                region=(d.get("region") or {}).get("slug", ""), category="network-exposure", cwe="CWE-284",
                description=f"Droplet '{d.get('name')}' has a public IPv4 address and is not attached to any DigitalOcean cloud firewall.",
                technical_details=f"Public IPv4: {', '.join(v4)}. Host-level firewalls (ufw/iptables) cannot be seen through the API, "
                                  "so this is a potential finding until the host configuration is checked.",
                impact="Every listening service on the droplet may be reachable from the internet.",
                remediation="Attach a cloud firewall that allows only required ports from known sources.",
                references=["https://docs.digitalocean.com/products/networking/firewalls/"],
                evidence={"public_ipv4": v4, "tags": d.get("tags") or []}))
        else:
            cov.append(("DO-NET-002", rid, "pass", "firewalled" if v4 else "no public IPv4"))
    return F, cov, assets


def evaluate_databases(dbs: list[dict], rules: dict[str, Any]) -> tuple[list[FindingDraft], list[tuple], list[AssetRecord]]:
    F, cov, assets = [], [], []
    for db in dbs:
        rid = f"do:database:{db['id']}"
        r = rules.get(db["id"])
        assets.append(AssetRecord("do:database", rid, db.get("name", db["id"]), db.get("region", ""),
                                  "unknown" if r is None else ("public" if not r else "restricted"),
                                  {"engine": db.get("engine"), "version": db.get("version")}))
        if r is None:
            cov.append(("DO-DB-001", rid, "error", "trusted sources could not be read"))
        elif not r:
            F.append(FindingDraft(
                check_id="DO-DB-001", title="Managed database accepts connections from any IP (no trusted sources)",
                severity=S.HIGH, validation=V.POTENTIAL, resource_id=rid, resource_type="do:database",
                region=db.get("region", ""), category="network-exposure", cwe="CWE-284",
                description=f"Database cluster '{db.get('name')}' ({db.get('engine')}) has no trusted sources, so its public "
                            "endpoint accepts connections from any address (credentials are still required).",
                technical_details="GET /v2/databases/{id}/firewall returned no rules.",
                impact="The database login is exposed to internet-wide brute force and to any leaked credential.",
                remediation="Add trusted sources (droplets, tags, apps or IP ranges) and connect over the VPC network.",
                references=["https://docs.digitalocean.com/products/databases/postgresql/how-to/secure/"],
                evidence={"engine": db.get("engine"), "trusted_sources": 0}))
        else:
            cov.append(("DO-DB-001", rid, "pass", f"{len(r)} trusted source(s)"))
    return F, cov, assets


def run_network(sess: DoSession, ctx: ScanContext) -> None:
    def fetch(path, key, check):
        try:
            return sess.pages(path, key, ctx)
        except DoHttpError as exc:
            ctx.record(check, "do:account", "error", "permission denied (token scope)" if exc.status in (401, 403)
                       else f"API error (HTTP {exc.status})")
            return None
    firewalls = fetch("/v2/firewalls", "firewalls", "DO-NET-001")
    droplets = fetch("/v2/droplets", "droplets", "DO-NET-002")
    if firewalls is not None:
        fw = [f for f in firewalls if ctx.in_scope("do:firewall", f.get("name", ""))]
        F, cov = evaluate_firewalls(fw)
        for f in F:
            ctx.add_finding(f)
        for c in cov:
            ctx.record(c[0], c[1], c[2], c[3])
        if droplets is not None:
            ds = [d for d in droplets if ctx.in_scope("do:droplet", d.get("name", ""))]
            F, cov, assets = evaluate_droplets(ds, firewalls)
            for a in assets:
                ctx.add_asset(a)
            for f in F:
                ctx.add_finding(f)
            for c in cov:
                ctx.record(c[0], c[1], c[2], c[3])
    dbs = fetch("/v2/databases", "databases", "DO-DB-001")
    if dbs is not None:
        dbs = [d for d in dbs if ctx.in_scope("do:database", d.get("name", ""))]
        rules: dict[str, Any] = {}
        for d in dbs:
            ctx.check_cancel()
            ctx.throttle()
            try:
                rules[d["id"]] = sess.get(f"/v2/databases/{d['id']}/firewall").get("rules", [])
            except DoHttpError:
                rules[d["id"]] = None
        F, cov, assets = evaluate_databases(dbs, rules)
        for a in assets:
            ctx.add_asset(a)
        for f in F:
            ctx.add_finding(f)
        for c in cov:
            ctx.record(c[0], c[1], c[2], c[3])
    ctx.event("info", f"DigitalOcean: {len(firewalls or [])} firewall(s), {len(droplets or [])} droplet(s), "
                      f"{len(dbs or [])} database(s) assessed")


class DigitalOceanPlugin(ProviderPlugin):
    id = "digitalocean"
    name = "DigitalOcean"
    tier = 2
    status = "partial"
    summary = ("Cloud firewall, droplet and managed-database exposure checks with a read-only scoped token. "
               "Spaces buckets are assessed through the DigitalOcean Spaces provider.")

    def auth_methods(self) -> list[AuthMethod]:
        return [AuthMethod("api_token", "Read-only scoped API token",
                           [FieldSpec("token", "Personal access token", secret=True,
                                      help="Custom scopes: " + ", ".join(SCOPES))], preferred=True,
                           notes="Create a token with custom read scopes only and a short expiry (e.g. 30 days).")]

    def modules(self) -> list[ModuleSpec]:
        return [ModuleSpec("network", "Firewalls, droplets and database exposure",
                           "Internet-open sensitive ports, droplets without cloud firewalls, databases without trusted sources.",
                           SCOPES),
                ModuleSpec("kubernetes", "Kubernetes clusters", "", [], status="planned"),
                ModuleSpec("apps", "App Platform", "", [], status="planned")]

    def connect(self, auth_method: str, values: dict) -> DoSession:
        if auth_method != "api_token":
            raise AuthError("unsupported DigitalOcean auth method")
        tok = str(values.get("token") or "").strip()
        if not TOKEN_RE.match(tok):
            raise AuthError("Token format is not valid")
        return DoSession(token=tok)

    def verify(self, session: DoSession) -> Identity:
        try:
            acct = session.get("/v2/account").get("account", {})
        except DoHttpError as exc:
            raise AuthError("DigitalOcean rejected the token" if exc.status in (401, 403)
                            else f"DigitalOcean account lookup failed (HTTP {exc.status})") from None
        except Exception as exc:  # noqa: BLE001
            raise AuthError(f"Could not reach DigitalOcean ({type(exc).__name__})") from None
        uuid = acct.get("uuid") or ""
        if not uuid:
            raise AuthError("DigitalOcean returned no account id")
        team = (acct.get("team") or {})
        return Identity(account_ref=team.get("uuid") or uuid, principal=acct.get("email") or uuid,
                        details={"team": team.get("name"), "status": acct.get("status")})

    def permission_template(self, module_ids: list[str]) -> dict:
        return {"token_scopes": SCOPES, "notes": ["Do not use a full-access token; choose Custom Scopes and read only.",
                                                  "Set an expiry and revoke the token when the assessment ends."]}

    def run_module(self, session: DoSession, module_id: str, ctx: ScanContext) -> None:
        if module_id == "network":
            return run_network(session, ctx)
        raise NotImplementedError(module_id)


PLUGIN = DigitalOceanPlugin()
