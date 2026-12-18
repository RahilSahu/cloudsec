"""Report generation and download."""
from __future__ import annotations

import re

from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.responses import Response
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.orm import Session

from ..core.audit import audit
from ..models import Report, as_dict
from ..reports.builder import ReportError, clean_branding, gather, render_html, render_pdf
from .deps import Principal, assessor, client_ip, get_db, owned, rate_limit, viewer

router = APIRouter(prefix="/api/reports", tags=["reports"])
REPORT_CSP = "default-src 'none'; img-src data:; style-src 'unsafe-inline'; sandbox"


class ReportIn(BaseModel):
    title: str = Field(min_length=3, max_length=300)
    assessment_ids: list[str] = Field(min_length=1, max_length=50)
    version: str | None = Field(default=None, max_length=20, pattern=r"^\d+(\.\d+){0,2}$")
    branding: dict = Field(default_factory=dict)
    include_suppressed: bool = False
    pdf: bool = True


def _out(r: Report) -> dict:
    return as_dict(r, exclude={"html", "pdf"}) | {"has_pdf": r.pdf is not None}


def _next_version(db: Session, tenant_id: str, title: str) -> str:
    vs = db.execute(select(Report.version).where(Report.tenant_id == tenant_id, Report.title == title)).scalars().all()
    if not vs:
        return "1.0"
    major = max(int(v.split(".")[0]) for v in vs if re.match(r"^\d+", v))
    minor = max((int(v.split(".")[1]) for v in vs if v.startswith(f"{major}.") and v.count(".") >= 1), default=0)
    return f"{major}.{minor + 1}"


def _safe_name(title: str, version: str, ext: str) -> str:
    base = re.sub(r"[^A-Za-z0-9._-]+", "_", title).strip("_")[:80] or "report"
    return f"{base}_v{version}.{ext}"


@router.post("", status_code=201)
def create_report(body: ReportIn, request: Request, p: Principal = Depends(assessor), db: Session = Depends(get_db)) -> dict:
    rate_limit(request, f"report:{p.id}", 20)
    try:
        branding = clean_branding(body.branding)
        if not branding["assessor_name"]:
            branding["assessor_name"] = p.user.full_name or p.user.email
        data = gather(db, p.tenant_id, body.assessment_ids, body.include_suppressed)
    except ReportError as exc:
        raise HTTPException(400, str(exc)) from None
    version = body.version or _next_version(db, p.tenant_id, body.title)
    html = render_html(data, title=body.title, version=version, branding=branding, generated_by=p.user.email)
    pdf = render_pdf(html) if body.pdf else None
    r = Report(tenant_id=p.tenant_id, title=body.title, version=version, assessment_ids=list(dict.fromkeys(body.assessment_ids)),
               branding={k: v for k, v in branding.items() if k != "logo"} | {"has_logo": bool(branding["logo"])},
               html=html, pdf=pdf, finding_count=len(data["findings"]), created_by=p.id)
    db.add(r)
    db.flush()
    audit(db, p.tenant_id, "report.created", user_id=p.id, target_type="report", target_id=r.id, ip=client_ip(request),
          detail={"assessments": r.assessment_ids, "version": version, "findings": r.finding_count})
    db.commit()
    return _out(r)


@router.get("")
def list_reports(p: Principal = Depends(viewer), db: Session = Depends(get_db)) -> list[dict]:
    rows = db.execute(select(Report).where(Report.tenant_id == p.tenant_id).order_by(Report.created_at.desc())).scalars()
    return [_out(r) for r in rows]


@router.get("/{rid}")
def get_report(rid: str, p: Principal = Depends(viewer), db: Session = Depends(get_db)) -> dict:
    return _out(owned(db, Report, rid, p.tenant_id))


@router.get("/{rid}/html")
def report_html(rid: str, request: Request, download: bool = False, p: Principal = Depends(viewer),
                db: Session = Depends(get_db)) -> Response:
    r = owned(db, Report, rid, p.tenant_id)
    audit(db, p.tenant_id, "report.downloaded", user_id=p.id, target_type="report", target_id=r.id,
          ip=client_ip(request), detail={"format": "html"})
    db.commit()
    disp = "attachment" if download else "inline"
    return Response(r.html, media_type="text/html; charset=utf-8",
                    headers={"Content-Security-Policy": REPORT_CSP,
                             "Content-Disposition": f'{disp}; filename="{_safe_name(r.title, r.version, "html")}"'})


@router.get("/{rid}/pdf")
def report_pdf(rid: str, request: Request, p: Principal = Depends(viewer), db: Session = Depends(get_db)) -> Response:
    r = owned(db, Report, rid, p.tenant_id)
    if r.pdf is None:
        raise HTTPException(404, "This report was generated without a PDF.")
    audit(db, p.tenant_id, "report.downloaded", user_id=p.id, target_type="report", target_id=r.id,
          ip=client_ip(request), detail={"format": "pdf"})
    db.commit()
    return Response(r.pdf, media_type="application/pdf",
                    headers={"Content-Disposition": f'attachment; filename="{_safe_name(r.title, r.version, "pdf")}"'})
