"""Analysis endpoints: attack paths, prioritisation, explanations, optional AI narrative."""
from __future__ import annotations

from fastapi import APIRouter, Depends, Request
from sqlalchemy import select
from sqlalchemy.orm import Session

from ..ai.analysis import attack_paths, explain, llm_summary, prioritise
from ..core.audit import audit
from ..core.findings import ACTIVE
from ..models import Finding
from .deps import Principal, assessor, client_ip, get_db, owned, rate_limit, viewer

router = APIRouter(prefix="/api/analysis", tags=["analysis"])


@router.get("/attack-paths")
def get_paths(p: Principal = Depends(viewer), db: Session = Depends(get_db)) -> list[dict]:
    return attack_paths(db, p.tenant_id)


@router.get("/priorities")
def get_priorities(limit: int = 25, p: Principal = Depends(viewer), db: Session = Depends(get_db)) -> list[dict]:
    return prioritise(db, p.tenant_id, max(1, min(limit, 200)))


@router.get("/findings/{fid}/explain")
def explain_finding(fid: str, p: Principal = Depends(viewer), db: Session = Depends(get_db)) -> dict:
    return explain(owned(db, Finding, fid, p.tenant_id))


@router.post("/summary")
def ai_summary(request: Request, p: Principal = Depends(assessor), db: Session = Depends(get_db)) -> dict:
    rate_limit(request, f"ai:{p.id}", 10)
    fs = list(db.execute(select(Finding).where(Finding.tenant_id == p.tenant_id, Finding.status.in_(ACTIVE))
                         .order_by(Finding.risk_score.desc()).limit(40)).scalars())
    out = llm_summary(fs, attack_paths(db, p.tenant_id))
    if out.get("enabled"):
        audit(db, p.tenant_id, "ai.summary", user_id=p.id, ip=client_ip(request),
              detail={"findings_sent": len(fs), "fields": "title,severity,category,description,remediation"})
        db.commit()
    return out
