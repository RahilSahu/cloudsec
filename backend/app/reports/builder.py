"""VAPT report generation (HTML and PDF).

Everything in a report comes from the database: findings observed by the
selected assessments, their stored evidence, check coverage and the scope
record. Nothing is invented; sections with no data say so. Credentials never
reach the template: accounts are described by name, provider, account id and
authentication *method* only, and evidence passes through the redactor once
more before rendering.

PDF rendering uses WeasyPrint with a URL fetcher that refuses every network
and file URL, so a report can never be used to make the server fetch
something (SSRF / local file read through <img src>).
"""
from __future__ import annotations

import base64
import json
import re
from collections import Counter
from datetime import datetime, timezone

from jinja2 import Environment, FileSystemLoader, select_autoescape
from sqlalchemy import or_, select
from sqlalchemy.orm import Session

from ..config import get_settings
from ..core.findings import SUPPRESSED
from ..core.registry import get_provider
from ..models import Assessment, Asset, CheckRun, CloudAccount, Finding, FindingHistory, Scope, User
from ..security.redact import redact_obj, redact_text
from pathlib import Path

SEVERITIES = ["critical", "high", "medium", "low", "info"]
SEV_LABEL = {"critical": "Critical", "high": "High", "medium": "Medium", "low": "Low", "info": "Informational"}
HEX = re.compile(r"^#[0-9a-fA-F]{6}$")
LOGO_RX = re.compile(r"^data:image/(png|jpeg);base64,([A-Za-z0-9+/=]+)$")
MAX_LOGO = 300_000

_env = Environment(loader=FileSystemLoader(str(Path(__file__).parent / "templates")),
                   autoescape=select_autoescape(["html", "j2"]), trim_blocks=True, lstrip_blocks=True)
_env.filters["dt"] = lambda d: d.strftime("%d %b %Y %H:%M UTC") if d else "-"
_env.filters["d"] = lambda d: d.strftime("%d %b %Y") if d else "-"
_env.filters["pretty"] = lambda o: json.dumps(o, indent=2, sort_keys=True, default=str)[:6000]


class ReportError(ValueError):
    pass


def clean_branding(b: dict | None) -> dict:
    b = dict(b or {})
    s = get_settings()
    out = {
        "company_name": str(b.get("company_name") or s.report_company_name or "")[:200],
        "client_name": str(b.get("client_name") or "")[:200],
        "assessor_name": str(b.get("assessor_name") or "")[:200],
        "assessor_title": str(b.get("assessor_title") or "Penetration Tester")[:200],
        "assessor_email": str(b.get("assessor_email") or "")[:320],
        "classification": str(b.get("classification") or "Confidential")[:60],
        "primary_color": b.get("primary_color") if HEX.match(str(b.get("primary_color") or "")) else "#3b6ef5",
        "logo": "",
    }
    logo = str(b.get("logo") or "")
    if logo:
        m = LOGO_RX.match(logo)
        if not m or len(logo) > MAX_LOGO:
            raise ReportError("The logo must be a PNG or JPEG data URI under 300 KB.")
        raw = base64.b64decode(m.group(2), validate=True)
        if not (raw.startswith(b"\x89PNG") or raw.startswith(b"\xff\xd8")):
            raise ReportError("The logo is not a PNG or JPEG image.")
        out["logo"] = logo
    return out


def _findings_for(db: Session, tenant_id: str, aids: list[str]) -> list[Finding]:
    hist = select(FindingHistory.finding_id).where(FindingHistory.assessment_id.in_(aids))
    q = select(Finding).where(Finding.tenant_id == tenant_id,
                              or_(Finding.id.in_(hist), Finding.last_assessment_id.in_(aids),
                                  Finding.first_assessment_id.in_(aids)))
    return list(db.execute(q).scalars())


def gather(db: Session, tenant_id: str, assessment_ids: list[str], include_suppressed: bool = False) -> dict:
    if not assessment_ids:
        raise ReportError("Select at least one assessment.")
    runs = []
    for aid in dict.fromkeys(assessment_ids):
        a = db.get(Assessment, aid)
        if a is None or a.tenant_id != tenant_id:
            raise ReportError("Assessment not found.")
        if a.status in ("queued", "running"):
            raise ReportError("An assessment in this report has not finished yet.")
        runs.append(a)
    aids = [a.id for a in runs]
    scopes = {s.id: s for s in db.execute(select(Scope).where(Scope.id.in_({a.scope_id for a in runs}))).scalars()}
    accts = {}
    for a in runs:
        if a.account_id and a.account_id not in accts:
            c = db.get(CloudAccount, a.account_id)
            if c is not None:
                accts[c.id] = c
    findings = _findings_for(db, tenant_id, aids)
    suppressed = [f for f in findings if f.status in SUPPRESSED]
    fixed = [f for f in findings if f.status == "fixed"]
    shown = [f for f in findings if f.status not in SUPPRESSED or include_suppressed]
    shown.sort(key=lambda f: (SEVERITIES.index(f.severity) if f.severity in SEVERITIES else 9, -f.risk_score, f.ref))
    for f in shown:
        f._ev = redact_obj(f.evidence or {})
        f._cfg = redact_obj(f.affected_config or {})
        f._repro = [redact_text(str(x)) for x in (f.reproduction or [])]
    cov = Counter()
    by_check = Counter()
    for r in db.execute(select(CheckRun.outcome, CheckRun.check_id).where(CheckRun.assessment_id.in_(aids))):
        cov[r[0]] += 1
        by_check[r[1]] += 1
    errors = list(db.execute(select(CheckRun).where(CheckRun.assessment_id.in_(aids), CheckRun.outcome == "error")
                             .limit(50)).scalars())
    pairs = set()
    for a in runs:
        if a.kind == "external":
            pairs |= {("external", h) for h in (a.options or {}).get("hosts", [])}
        elif a.account_id in accts:
            pairs.add((a.provider, accts[a.account_id].account_ref))
    assets: Counter = Counter()
    exposure: Counter = Counter()
    for row in db.execute(select(Asset).where(Asset.tenant_id == tenant_id,
                                              Asset.provider.in_({p for p, _ in pairs}))).scalars():
        if (row.provider, row.account_ref) in pairs:
            assets[(row.provider, row.resource_type)] += 1
            exposure[row.exposure] += 1
    open_sev = Counter(f.severity for f in shown if f.status not in SUPPRESSED and f.status != "fixed")
    modules = []
    for a in runs:
        try:
            pl = get_provider(a.provider)
            names = {m.id: m.name for m in pl.modules()}
            pname = pl.name
        except KeyError:
            names, pname = {}, "External web"
        modules.append({"assessment": a, "provider": pname, "modules": [names.get(m, m) for m in a.modules],
                        "account": accts.get(a.account_id)})
    starts = [a.started_at for a in runs if a.started_at]
    ends = [a.finished_at for a in runs if a.finished_at]
    uids = {s.authorized_by for s in scopes.values()}
    users = {u.id: (u.full_name or u.email) for u in db.execute(select(User).where(User.id.in_(uids))).scalars()}
    return {
        "users": users, "runs": runs, "modules": modules, "scopes": list(scopes.values()), "accounts": list(accts.values()),
        "findings": shown, "by_sev": {s: [f for f in shown if f.severity == s] for s in SEVERITIES},
        "counts": {s: sum(1 for f in shown if f.severity == s) for s in SEVERITIES}, "open_sev": open_sev,
        "suppressed": suppressed, "fixed": fixed, "coverage": cov, "checks": len(by_check), "errors": errors,
        "assets": sorted(assets.items()), "exposure": exposure, "start": min(starts) if starts else None,
        "end": max(ends) if ends else None, "incomplete": [a for a in runs if a.status != "completed"],
    }


def render_html(data: dict, *, title: str, version: str, branding: dict, generated_by: str) -> str:
    tpl = _env.get_template("report.html.j2")
    return tpl.render(d=data, title=title, version=version, b=branding, sev_label=SEV_LABEL, severities=SEVERITIES,
                      generated_at=datetime.now(timezone.utc), generated_by=generated_by)


def _deny_fetch(url: str) -> None:
    """Gate for every resource WeasyPrint asks for: only inline data: images pass."""
    if not url.startswith(("data:image/png", "data:image/jpeg")):
        raise ValueError("external resources are not allowed in reports")


def _fetcher():
    from weasyprint.urls import URLFetcher

    class DataOnly(URLFetcher):
        def fetch(self, url, headers=None):
            _deny_fetch(url)
            return super().fetch(url, headers)
    return DataOnly(allowed_protocols={"data"}, allow_redirects=False, timeout=2)


def render_pdf(html: str) -> bytes:
    from weasyprint import HTML
    return HTML(string=html, url_fetcher=_fetcher(), base_url=None).write_pdf()
