"""Append-only audit trail. Details are redacted before they are stored."""
from __future__ import annotations

from sqlalchemy.orm import Session

from ..models import AuditEvent
from ..security.redact import redact_obj


def audit(db: Session, tenant_id: str, action: str, *, user_id: str | None = None, target_type: str = "",
          target_id: str = "", detail: dict | None = None, ip: str = "") -> AuditEvent:
    ev = AuditEvent(tenant_id=tenant_id, user_id=user_id, action=action, target_type=target_type,
                    target_id=target_id, detail=redact_obj(detail or {}), ip=ip)
    db.add(ev)
    return ev
