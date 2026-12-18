"""Test fixtures.

The sandbox this was built in exports real-looking cloud credentials for its
own tooling. Tests must never pick those up, so every test runs with the AWS /
Azure / GCP environment scrubbed and replaced by moto's fake values.
"""
from __future__ import annotations

import base64
import os

import pytest

_SCRUB_PREFIXES = ("AWS_", "AZURE_", "GOOGLE_", "GCLOUD_", "OCI_", "DIGITALOCEAN_", "CLOUDSEC_")


@pytest.fixture(autouse=True)
def _isolated_env(monkeypatch, tmp_path):
    for k in list(os.environ):
        if k.startswith(_SCRUB_PREFIXES):
            monkeypatch.delenv(k, raising=False)
    monkeypatch.setenv("AWS_ACCESS_KEY_ID", "testing")
    monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", "testing")
    monkeypatch.setenv("AWS_DEFAULT_REGION", "us-east-1")
    monkeypatch.setenv("AWS_CONFIG_FILE", str(tmp_path / "nonexistent-config"))
    monkeypatch.setenv("AWS_SHARED_CREDENTIALS_FILE", str(tmp_path / "nonexistent-creds"))
    monkeypatch.setenv("CLOUDSEC_MASTER_KEY", base64.b64encode(b"k" * 32).decode())
    pg = os.environ.get("CLOUDSEC_TEST_DATABASE_URL")   # optional: run the suite on PostgreSQL
    monkeypatch.setenv("CLOUDSEC_DATABASE_URL", pg or f"sqlite:///{tmp_path / 'test.db'}")
    if pg:
        from sqlalchemy import create_engine
        from app import models  # noqa: F401
        from app.db import Base
        eng = create_engine(pg)
        Base.metadata.drop_all(eng)
        eng.dispose()
    monkeypatch.setenv("CLOUDSEC_COOKIE_SECURE", "false")
    monkeypatch.setenv("CLOUDSEC_ENV", "test")
    from app.config import reset_settings_cache
    from app.security import vault
    reset_settings_cache()
    vault.reset_backend()
    yield
    reset_settings_cache()
    vault.reset_backend()


def make_ctx(**kw):
    from app.core.plugin import ScanContext
    events = []
    ctx = ScanContext(assessment_id="t", account_ref=kw.pop("account_ref", "123456789012"),
                      options=kw.pop("options", {}), scope_flags=kw.pop("scope_flags", {}),
                      resource_filter=kw.pop("resource_filter", lambda t, n: True), rate=1000,
                      max_concurrency=kw.pop("max_concurrency", 2),
                      emit=lambda lvl, msg: events.append((lvl, msg)))
    ctx.events = events
    return ctx
