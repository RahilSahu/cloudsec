"""Envelope encryption for cloud credentials.

Design
------
* Each secret gets a fresh 256-bit data-encryption key (DEK).
* The secret JSON is sealed with AES-256-GCM under the DEK. The associated
  data (AAD) binds the ciphertext to ``tenant_id`` and ``secret_id`` so a row
  copied to another tenant or secret cannot be decrypted.
* The DEK is wrapped by a key-encryption key (KEK) held by a ``KeyBackend``:
  - ``LocalKeyBackend``: AES-256-GCM KEK from CLOUDSEC_MASTER_KEY(_FILE). Suitable
    for a single host with the key supplied by the orchestrator's secret store.
  - ``AwsKmsKeyBackend``: wraps DEKs with AWS KMS Encrypt/Decrypt, so the KEK
    never leaves KMS.
* Plaintext is only ever materialised inside a worker for the lifetime of an
  assessment (``open_secret``) and every decrypt writes an audit event.
* There is deliberately no API route that returns secret plaintext.
"""
from __future__ import annotations

import base64
import hashlib
import json
import os
from dataclasses import dataclass
from typing import Protocol

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from ..config import get_settings


class VaultError(RuntimeError):
    pass


class KeyBackend(Protocol):
    name: str

    @property
    def key_version(self) -> str: ...
    def wrap(self, dek: bytes, context: bytes) -> bytes: ...
    def unwrap(self, wrapped: bytes, context: bytes, key_version: str) -> bytes: ...


class LocalKeyBackend:
    name = "local"

    def __init__(self, master_key: bytes):
        if len(master_key) != 32:
            raise VaultError("master key must be exactly 32 bytes (base64 of 32 random bytes)")
        self._kek = AESGCM(master_key)
        # Key version = short hash of the KEK; lets us detect rotation mismatches
        self._version = hashlib.sha256(b"cloudsec-kek" + master_key).hexdigest()[:16]

    @property
    def key_version(self) -> str:
        return self._version

    def wrap(self, dek: bytes, context: bytes) -> bytes:
        nonce = os.urandom(12)
        return nonce + self._kek.encrypt(nonce, dek, context)

    def unwrap(self, wrapped: bytes, context: bytes, key_version: str) -> bytes:
        if key_version != self._version:
            raise VaultError("secret was wrapped with a different master key version")
        nonce, body = wrapped[:12], wrapped[12:]
        return self._kek.decrypt(nonce, body, context)


class AwsKmsKeyBackend:
    """Wraps each data key with AWS KMS. Tested with moto, not a live key."""
    name = "aws-kms"

    def __init__(self, key_id: str):
        import boto3
        # A key ARN carries its region; for a key ID or alias, boto3's own
        # region settings (AWS_REGION, profile) apply.
        parts = key_id.split(":")
        region = parts[3] if key_id.startswith("arn:") and len(parts) > 5 and parts[3] else None
        self._kms = boto3.client("kms", region_name=region) if region else boto3.client("kms")
        self._key_id = key_id

    @property
    def key_version(self) -> str:
        return self._key_id

    def wrap(self, dek: bytes, context: bytes) -> bytes:
        resp = self._kms.encrypt(KeyId=self._key_id, Plaintext=dek,
                                 EncryptionContext={"cloudsec": context.decode()})
        return resp["CiphertextBlob"]

    def unwrap(self, wrapped: bytes, context: bytes, key_version: str) -> bytes:
        resp = self._kms.decrypt(CiphertextBlob=wrapped, EncryptionContext={"cloudsec": context.decode()})
        return resp["Plaintext"]


def _load_master_key() -> bytes:
    s = get_settings()
    raw: str | None = s.master_key
    if not raw and s.master_key_file:
        with open(s.master_key_file, "r", encoding="utf-8") as fh:
            raw = fh.read().strip()
    if not raw:
        raise VaultError("No master key configured. Set CLOUDSEC_MASTER_KEY or CLOUDSEC_MASTER_KEY_FILE "
                         "(generate one with: python -m app.cli gen-master-key)")
    try:
        return base64.b64decode(raw, validate=True)
    except Exception as exc:  # noqa: BLE001
        raise VaultError("master key is not valid base64") from exc


_backend: KeyBackend | None = None


def get_backend() -> KeyBackend:
    global _backend
    if _backend is None:
        s = get_settings()
        if s.vault_backend == "aws-kms":
            if not s.vault_kms_key_id:
                raise VaultError("CLOUDSEC_VAULT_KMS_KEY_ID is required for the aws-kms vault backend")
            _backend = AwsKmsKeyBackend(s.vault_kms_key_id)
        else:
            _backend = LocalKeyBackend(_load_master_key())
    return _backend


def reset_backend() -> None:
    global _backend
    _backend = None


@dataclass
class SealedSecret:
    backend: str
    key_version: str
    wrapped_dek: bytes
    nonce: bytes
    ciphertext: bytes


def _aad(tenant_id: str, secret_id: str) -> bytes:
    return f"cloudsec:v1:{tenant_id}:{secret_id}".encode()


def seal(tenant_id: str, secret_id: str, payload: dict) -> SealedSecret:
    backend = get_backend()
    dek = AESGCM.generate_key(bit_length=256)
    nonce = os.urandom(12)
    aad = _aad(tenant_id, secret_id)
    ct = AESGCM(dek).encrypt(nonce, json.dumps(payload, separators=(",", ":")).encode(), aad)
    wrapped = backend.wrap(dek, aad)
    del dek
    return SealedSecret(backend.name, backend.key_version, wrapped, nonce, ct)


def unseal(tenant_id: str, secret_id: str, sealed: SealedSecret) -> dict:
    backend = get_backend()
    if sealed.backend != backend.name:
        raise VaultError(f"secret sealed by backend '{sealed.backend}', active backend is '{backend.name}'")
    aad = _aad(tenant_id, secret_id)
    try:
        dek = backend.unwrap(sealed.wrapped_dek, aad, sealed.key_version)
        pt = AESGCM(dek).decrypt(sealed.nonce, sealed.ciphertext, aad)
    except VaultError:
        raise
    except Exception as exc:  # InvalidTag etc. -- never echo material
        raise VaultError("secret integrity check failed") from exc
    return json.loads(pt)


def generate_master_key() -> str:
    return base64.b64encode(os.urandom(32)).decode()
