"""Analysis layer: correlation, attack paths, prioritisation, explanations.

Two strictly separated parts:

1. **Deterministic analysis** (always on). Every attack path is produced by a
   named rule from findings the scanner actually stored, and lists the finding
   references it was built from. A path is only drawn between findings on the
   same resource or the same account, or through a relationship the platform
   observed itself (a discovered website whose page referenced the bucket).
   Nothing here can create a finding or evidence.

2. **Optional language-model narrative** (off unless ``CLOUDSEC_AI_PROVIDER`` is
   set). It receives a minimised, redacted summary of findings: titles,
   severities, categories, descriptions and remediation text. It never
   receives credentials, tokens, evidence blobs, object names or contents,
   account ids or resource identifiers. Its output is stored as narrative text
   labelled as model-generated, tied to the finding references it was given,
   and any reference it mentions that it was not given is stripped.
"""
from __future__ import annotations

import re
from collections import defaultdict
from dataclasses import dataclass, field

import httpx
from sqlalchemy import select
from sqlalchemy.orm import Session

from ..config import get_settings
from ..core.findings import ACTIVE
from ..models import Asset, Discovery, Finding
from ..security.redact import redact_text

SEV_RANK = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}
RANK_SEV = {v: k for k, v in SEV_RANK.items()}
ANON_VERIFIED = {"AWS-S3-030", "AWS-S3-031", "AZ-STG-017", "AZ-STG-018", "GCP-GCS-013", "GCP-GCS-014",
                 "OCI-OS-009", "S3C-010"}
ADMIN = {"AWS-IAM-020", "AWS-IAM-022", "AWS-IAM-010", "AWS-IAM-002"}
NO_MFA = {"AWS-IAM-001", "AWS-IAM-003"}
NO_TRAIL = {"AWS-CT-001", "AWS-CT-002"}


def tags(f: Finding) -> set[str]:
    t: set[str] = set()
    cat, title = (f.category or "").lower(), (f.title or "").lower()
    if f.check_id in ANON_VERIFIED:
        t |= {"public", "public_verified"}
    if cat == "public-exposure" and SEV_RANK.get(f.severity, 0) >= 2:
        t.add("public")
    if "write" in title and cat in ("public-exposure", "access-control", "web", "cross-account"):
        t.add("public_write" if ("anonymous" in title or "public" in title or "any origin" in title or
                                 "allusers" in title or "everyone" in title) else "write_grant")
    if "static website" in title:
        t.add("website")
    if cat in ("logging", "monitoring") and f.resource_type not in ("AWS::Account",):
        t.add("no_logging")
    if cat == "sensitive-data":
        t.add("sensitive")
    if cat in ("resilience", "data-protection") and SEV_RANK.get(f.severity, 0) >= 1:
        t.add("no_recovery")
    if f.check_id in ADMIN:
        t.add("admin")
    if f.check_id in NO_MFA:
        t.add("no_mfa")
    if f.check_id in NO_TRAIL:
        t.add("no_trail")
    if cat in ("network", "network-exposure") or f.check_id in ("AWS-RDS-001", "AWS-RDS-005"):
        t.add("network_exposed")
    if cat.startswith("encryption"):
        t.add("weak_encryption")
    return t


@dataclass
class Path:
    rule: str
    title: str
    severity: str
    narrative: str
    steps: list[Finding]
    relationship: str
    extra: dict = field(default_factory=dict)

    def as_dict(self) -> dict:
        return {"rule": self.rule, "title": self.title, "severity": self.severity, "narrative": self.narrative,
                "relationship": self.relationship,
                "steps": [{"id": f.id, "ref": f.ref, "title": f.title, "severity": f.severity, "provider": f.provider,
                           "resource_id": f.resource_id, "validation": f.validation} for f in self.steps],
                "basis": f"Rule {self.rule}, built from {len(self.steps)} stored finding(s); no other evidence was used.",
                **self.extra}


def _pick(fs: list[Finding], tag: str) -> list[Finding]:
    return sorted([f for f in fs if tag in f._tags], key=lambda f: -SEV_RANK.get(f.severity, 0))


def _bump(sev: str, n: int = 1) -> str:
    return RANK_SEV[min(4, SEV_RANK.get(sev, 0) + n)]


def attack_paths(db: Session, tenant_id: str) -> list[dict]:
    fs = list(db.execute(select(Finding).where(Finding.tenant_id == tenant_id, Finding.status.in_(ACTIVE))).scalars())
    for f in fs:
        f._tags = tags(f)
    by_res: dict[tuple, list[Finding]] = defaultdict(list)
    by_acct: dict[tuple, list[Finding]] = defaultdict(list)
    for f in fs:
        by_res[(f.provider, f.account_ref, f.resource_id)].append(f)
        by_acct[(f.provider, f.account_ref)].append(f)
    paths: list[Path] = []

    for (prov, acct, rid), group in by_res.items():
        pub, sens, nolog = _pick(group, "public"), _pick(group, "sensitive"), _pick(group, "no_logging")
        pw, rec = _pick(group, "public_write"), _pick(group, "no_recovery")
        if pub and sens:
            paths.append(Path("AP-STORAGE-01", "Sensitive-looking files in publicly accessible storage", "critical",
                              "The storage resource is reachable without authentication and holds objects whose "
                              "names match sensitive-data patterns. Anyone who finds it can download them.",
                              [pub[0], sens[0]], "same resource"))
        if pub and nolog:
            paths.append(Path("AP-STORAGE-02", "Public storage without access logging", _bump(pub[0].severity, 0),
                              "The resource is publicly reachable and its access is not logged, so reads by "
                              "outsiders would leave no record to investigate.", [pub[0], nolog[0]], "same resource"))
        if pw and rec:
            paths.append(Path("AP-STORAGE-03", "Writable storage with no recovery copy", _bump(pw[0].severity, 0),
                              "Untrusted parties can write to the resource and there is no versioning or recovery "
                              "copy, so overwritten or deleted data cannot be restored.", [pw[0], rec[0]],
                              "same resource"))

    # website -> bucket relationship observed by discovery (page referenced the storage)
    refs: dict[tuple, list[str]] = defaultdict(list)
    for d in db.execute(select(Discovery).where(Discovery.tenant_id == tenant_id, Discovery.status == "completed")).scalars():
        for r in (d.result or {}).get("storage_references", []):
            refs[(r.get("provider"), str(r.get("name", "")).split("/")[0].lower())].append(d.raw_input)
    if refs:
        assets = {(a.provider, a.resource_id): a for a in db.execute(select(Asset).where(Asset.tenant_id == tenant_id)).scalars()}
        for (prov, acct, rid), group in by_res.items():
            a = assets.get((prov, rid))
            name = (a.name if a else rid.rsplit("/", 1)[-1].split(":")[-1]).lower()
            sites = refs.get((prov, name))
            risky = _pick(group, "public_write") or _pick(group, "write_grant")
            if sites and risky:
                paths.append(Path("AP-WEB-01", "Website loads content from storage that others can modify", "critical",
                                  f"A page of {sites[0]} references this storage, and the storage grants write access "
                                  "beyond its owner. Whoever can write there can change what the website serves "
                                  "(for example, replace a script).", risky[:1], "discovered page reference",
                                  {"websites": sorted(set(sites))[:5]}))

    for (prov, acct), group in by_acct.items():
        nomfa, admin, notrail = _pick(group, "no_mfa"), _pick(group, "admin"), _pick(group, "no_trail")
        steps = [x[0] for x in (nomfa, admin, notrail) if x]
        if nomfa and (admin or notrail):
            paths.append(Path("AP-ID-01", "Account takeover with little chance of detection",
                              "critical" if (admin and notrail) else "high",
                              "Sign-in is protected by a password alone" +
                              (", broad administrative permissions exist" if admin else "") +
                              (", and API activity is not fully logged" if notrail else "") +
                              ". A phished or reused password would give an attacker wide control"
                              + (" with no audit trail." if notrail else "."), steps, "same account"))
        exposed, enc = _pick(group, "network_exposed"), _pick(group, "weak_encryption")
        db_exposed = [f for f in exposed if "rds" in (f.resource_type or "").lower() or "database" in (f.category or "")]
        if db_exposed:
            same = [e for e in enc if e.resource_id == db_exposed[0].resource_id]
            if same:
                paths.append(Path("AP-DB-01", "Internet-reachable database without encryption at rest", "high",
                                  "The database accepts connections from the internet and its storage is not "
                                  "encrypted, raising the impact of any credential leak or snapshot exposure.",
                                  [db_exposed[0], same[0]], "same resource"))
    paths.sort(key=lambda p: (-SEV_RANK[p.severity], p.rule))
    return [p.as_dict() for p in paths]


def prioritise(db: Session, tenant_id: str, limit: int = 25) -> list[dict]:
    paths = attack_paths(db, tenant_id)
    in_path: dict[str, list[str]] = defaultdict(list)
    for p in paths:
        for s in p["steps"]:
            in_path[s["id"]].append(p["rule"])
    fs = list(db.execute(select(Finding).where(Finding.tenant_id == tenant_id, Finding.status.in_(ACTIVE))).scalars())
    out = []
    for f in fs:
        score = f.risk_score + (15 if f.id in in_path else 0) + (5 if f.validation == "confirmed" else 0)
        why = [f"{f.severity} severity, {f.validation}"]
        if f.id in in_path:
            why.append("part of attack path " + ", ".join(sorted(set(in_path[f.id]))))
        if f.status == "reopened":
            score += 5
            why.append("came back after being fixed")
        out.append({"id": f.id, "ref": f.ref, "title": f.title, "severity": f.severity, "provider": f.provider,
                    "resource_id": f.resource_id, "priority_score": round(min(score, 100.0), 1), "why": "; ".join(why)})
    out.sort(key=lambda x: -x["priority_score"])
    return out[:limit]


IMPACT = {
    "public-exposure": "Data or services can be reached by anyone on the internet.",
    "sensitive-data": "Files that look sensitive could be disclosed, with possible regulatory notification duties.",
    "access-control": "More people or systems can reach the resource than intended.",
    "cross-account": "Another organisation's account can reach the resource.",
    "encryption": "Data relies on weaker key control than the organisation may require.",
    "encryption-at-rest": "Stored data is not protected by encryption under your control.",
    "encryption-in-transit": "Data can travel unencrypted and be read or altered on the network.",
    "logging": "Activity is not recorded, which slows or prevents incident investigation.",
    "monitoring": "Threats may go unnoticed because alerts are not configured.",
    "resilience": "Deleted or overwritten data may be unrecoverable.",
    "data-protection": "Data has fewer safeguards against deletion or tampering.",
    "identity": "Accounts could be taken over or misused.",
    "network": "Services are reachable from networks that should not reach them.",
    "network-exposure": "Services are reachable from networks that should not reach them.",
}


def explain(f: Finding) -> dict:
    """Plain-language explanation built only from the stored finding."""
    return {"ref": f.ref, "what": f.description, "why_it_matters": f.impact or IMPACT.get(f.category, ""),
            "how_we_know": f"{f.validation.capitalize()} by check {f.check_id}. " +
                           ("Verified directly." if f.validation == "confirmed" else
                            "The configuration indicates the weakness; it was not exercised end to end."),
            "fix": f.remediation, "source": "deterministic", "sources": [f.ref]}


# ------------------------------------------------------------ optional LLM
SAFE_FIELDS = ("ref", "title", "severity", "validation", "category", "provider", "resource_type",
               "description", "remediation")
REF_RX = re.compile(r"\bCVF-\d{4,}\b")


def llm_payload(findings: list[Finding], paths: list[dict]) -> dict:
    """Minimised, redacted input for a language model: no evidence, configuration, resource IDs or
    secrets. Descriptions can still name a resource (for example a bucket name)."""
    items = [{k: redact_text(str(getattr(f, k) or ""))[:1200] for k in SAFE_FIELDS} for f in findings[:40]]
    p = [{"rule": x["rule"], "title": x["title"], "severity": x["severity"], "steps": [s["ref"] for s in x["steps"]]}
         for x in paths[:15]]
    return {"findings": items, "attack_paths": p}


def llm_summary(findings: list[Finding], paths: list[dict], *, client: httpx.Client | None = None) -> dict:
    s = get_settings()
    if s.ai_provider in ("", "none") or not s.ai_api_key:
        return {"enabled": False, "text": "", "note": "Language-model narrative is turned off (CLOUDSEC_AI_PROVIDER=none)."}
    if s.ai_provider != "anthropic":
        return {"enabled": False, "text": "", "note": f"Unsupported AI provider '{s.ai_provider}'."}
    payload = llm_payload(findings, paths)
    allowed = {f["ref"] for f in payload["findings"]}
    prompt = ("You are helping a penetration tester write a summary. Use ONLY the findings below; do not add "
              "vulnerabilities, evidence, scores or exploitation claims that are not present. Cite finding refs "
              "(CVF-...) for every statement. Write: 1) a short business-impact summary, 2) the order in which to "
              "fix things and why.\n\n" + __import__("json").dumps(payload))
    own = client is None
    client = client or httpx.Client(timeout=60)
    try:
        r = client.post("https://api.anthropic.com/v1/messages",
                        headers={"x-api-key": s.ai_api_key, "anthropic-version": "2023-06-01",
                                 "content-type": "application/json"},
                        json={"model": s.ai_model or "claude-sonnet-5-5", "max_tokens": 1500,
                              "messages": [{"role": "user", "content": prompt}]})
        r.raise_for_status()
        text = "".join(b.get("text", "") for b in r.json().get("content", []) if b.get("type") == "text")
    except (httpx.HTTPError, ValueError) as exc:
        return {"enabled": True, "text": "", "note": f"The model call failed ({type(exc).__name__})."}
    finally:
        if own:
            client.close()
    stripped = sorted({m for m in REF_RX.findall(text) if m not in allowed})
    text = REF_RX.sub(lambda m: m.group(0) if m.group(0) in allowed else "[unknown ref removed]", text)
    return {"enabled": True, "text": redact_text(text)[:8000], "sources": sorted(allowed),
            "label": "Model-generated narrative. Check every statement against the cited findings.",
            "removed_unknown_refs": stripped}
