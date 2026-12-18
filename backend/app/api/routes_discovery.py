"""Passive discovery jobs: enter a URL, domain, IP, storage endpoint or cloud resource."""
from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.orm import Session

from ..core.audit import audit
from ..discovery.targets import TargetError, parse
from ..models import Discovery, as_dict
from ..workers.tasks import dispatch
from .deps import Principal, assessor, client_ip, get_db, owned, rate_limit, viewer

router = APIRouter(prefix="/api/discovery", tags=["discovery"])


class DiscoveryIn(BaseModel):
    input: str = Field(min_length=1, max_length=2048)


def _out(d: Discovery, full: bool = True) -> dict:
    out = as_dict(d)
    if not full:
        res = out.pop("result", {}) or {}
        out["summary"] = [{"provider": p["provider"], "name": p["name"], "confidence": p["confidence"],
                           "role": p["role"]} for p in res.get("providers", [])][:8]
    return out


@router.post("", status_code=201)
def start(body: DiscoveryIn, request: Request, p: Principal = Depends(assessor), db: Session = Depends(get_db)) -> dict:
    rate_limit(request, f"discovery:{p.id}", 30)
    try:
        t = parse(body.input)
    except TargetError as exc:
        raise HTTPException(400, str(exc)) from None
    d = Discovery(tenant_id=p.tenant_id, created_by=p.id, raw_input=t.raw, target_kind=t.kind)
    db.add(d)
    db.flush()
    # Discovery is passive and grants nothing: it is logged, and every
    # assessment it suggests still needs a scope and credentials.
    audit(db, p.tenant_id, "discovery.started", user_id=p.id, target_type="discovery", target_id=d.id,
          ip=client_ip(request), detail={"input": t.raw[:300], "kind": t.kind})
    db.commit()
    dispatch("discovery", d.id)
    db.refresh(d)
    return _out(d)


@router.get("")
def list_discoveries(limit: int = 50, p: Principal = Depends(viewer), db: Session = Depends(get_db)) -> list[dict]:
    rows = db.execute(select(Discovery).where(Discovery.tenant_id == p.tenant_id)
                      .order_by(Discovery.created_at.desc()).limit(max(1, min(limit, 200)))).scalars().all()
    return [_out(d, full=False) for d in rows]


@router.get("/{did}")
def get_discovery(did: str, p: Principal = Depends(viewer), db: Session = Depends(get_db)) -> dict:
    return _out(owned(db, Discovery, did, p.tenant_id))
