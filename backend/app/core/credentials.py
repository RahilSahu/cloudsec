"""Credential storage. The only module that calls the vault for cloud secrets.

* ``store_credentials`` seals the secret fields of an auth form and keeps only
  masked hints / non-secret identifiers in clear.
* ``open_credentials`` unseals for a worker and writes an audit event every
  time a secret is read. There is deliberately no API route that calls it.
* ``destroy_credentials`` crypto-shreds: ciphertext and wrapped key are
  overwritten, so the secret is unrecoverable even from backups taken later.
"""
from __future__ import annotations

from sqlalchemy.orm import Session

from ..models import CloudAccount, Secret, new_id, utcnow
from ..security import vault
from .audit import audit


def store_credentials(db: Session, tenant_id: str, values: dict) -> Secret:
    sid = new_id()
    sealed = vault.seal(tenant_id, sid, values)
    sec = Secret(id=sid, tenant_id=tenant_id, backend=sealed.backend, key_version=sealed.key_version,
                 wrapped_dek=sealed.wrapped_dek, nonce=sealed.nonce, ciphertext=sealed.ciphertext)
    db.add(sec)
    db.flush()   # the secret row must exist before an account row references it
    return sec


def open_credentials(db: Session, account: CloudAccount, *, purpose: str, actor: str = "system") -> dict:
    if account.status == "revoked" or not account.secret_id:
        raise PermissionError("credentials for this account have been revoked")
    sec = db.get(Secret, account.secret_id)
    if sec is None or sec.destroyed_at is not None or sec.tenant_id != account.tenant_id:
        raise PermissionError("credentials for this account are not available")
    audit(db, account.tenant_id, "credential.access", user_id=None if actor == "system" else actor,
          target_type="cloud_account", target_id=account.id, detail={"purpose": purpose, "secret_id": sec.id})
    db.flush()
    return vault.unseal(account.tenant_id, sec.id, vault.SealedSecret(
        sec.backend, sec.key_version, sec.wrapped_dek, sec.nonce, sec.ciphertext))


def destroy_credentials(db: Session, secret_id: str | None) -> None:
    if not secret_id:
        return
    sec = db.get(Secret, secret_id)
    if sec is None or sec.destroyed_at is not None:
        return
    sec.ciphertext = b"\x00"
    sec.wrapped_dek = b"\x00"
    sec.nonce = b"\x00" * 12
    sec.destroyed_at = utcnow()
