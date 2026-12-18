"""Report generation: real data only, 16 sections, escaping, no credentials, no network fetches."""
from __future__ import annotations

import json

import boto3
import pytest
from moto import mock_aws
from sqlalchemy import select

from app import db as dbmod
from app.models import Finding
from app.reports.builder import ReportError, _deny_fetch, clean_branding

from .test_api import KEYS, app, scope_body, signed_in  # noqa: F401  (fixture reuse)

SECTIONS = ["Executive Summary", "Assessment Scope", "Cloud Infrastructure Overview", "Methodology",
            "Assessment Configuration", "Summary of Findings", "Critical Findings", "High Findings",
            "Medium Findings", "Low Findings", "Informational Findings", "Technical Evidence",
            "Reproduction Steps", "Business Impact", "Remediation Recommendations", "Conclusion"]


@pytest.fixture()
def finished(app):  # noqa: F811
    with mock_aws():
        c, t = signed_in(app, "rep@x.io")
        s3 = boto3.client("s3", region_name="us-east-1")
        s3.create_bucket(Bucket="open-bkt")
        s3.put_bucket_policy(Bucket="open-bkt", Policy=json.dumps({"Version": "2012-10-17", "Statement": [
            {"Effect": "Allow", "Principal": "*", "Action": "s3:GetObject", "Resource": "arn:aws:s3:::open-bkt/*"}]}))
        acct = c.post("/api/accounts", json={"provider": "aws", "name": "prod", "auth_method": "access_keys",
                                             "values": KEYS}).json()
        sid = c.post("/api/scopes", json=scope_body()).json()["id"]
        aid = c.post("/api/assessments", json={"scope_id": sid, "account_id": acct["id"], "modules": ["s3"]}).json()["id"]
        yield c, t, aid


def test_report_has_all_sections_real_evidence_and_no_secrets(finished):
    c, t, aid = finished
    with dbmod.session_scope() as db:   # hostile text in a stored finding must be escaped
        f = db.execute(select(Finding).where(Finding.tenant_id == t)).scalars().first()
        f.title = f.title + ' <script>alert(1)</script>'
    r = c.post("/api/reports", json={"title": "Q4 Cloud VAPT", "assessment_ids": [aid],
                                     "branding": {"client_name": "Acme", "primary_color": "red;}</style><script>"}})
    assert r.status_code == 201, r.text
    rep = r.json()
    assert rep["version"] == "1.0" and rep["has_pdf"] and rep["finding_count"] >= 1
    h = c.get(f"/api/reports/{rep['id']}/html")
    html = h.text
    for i, s in enumerate(SECTIONS, 1):
        assert f"{i}. {s}" in html, s
    assert "open-bkt" in html and "Penetration Tester" in html
    assert "<script>alert(1)</script>" not in html and "&lt;script&gt;" in html
    assert "SECRETVALUE-DO-NOT-LEAK" not in html and KEYS["access_key_id"] not in html
    assert "sandbox" in h.headers["content-security-policy"]
    pdf = c.get(f"/api/reports/{rep['id']}/pdf")
    assert pdf.content.startswith(b"%PDF") and b"SECRETVALUE" not in pdf.content
    r2 = c.post("/api/reports", json={"title": "Q4 Cloud VAPT", "assessment_ids": [aid], "pdf": False}).json()
    assert r2["version"] == "1.1" and not r2["has_pdf"]


def test_report_refuses_other_tenants_assessments(finished, app):  # noqa: F811
    c, t, aid = finished
    other, _ = signed_in(app, "other@x.io")
    assert other.post("/api/reports", json={"title": "steal", "assessment_ids": [aid]}).status_code == 400
    rid = c.post("/api/reports", json={"title": "Mine", "assessment_ids": [aid], "pdf": False}).json()["id"]
    assert other.get(f"/api/reports/{rid}/html").status_code == 404


def test_logo_must_be_real_png_or_jpeg():
    with pytest.raises(ReportError):
        clean_branding({"logo": "data:image/svg+xml;base64,PHN2Zz4="})
    with pytest.raises(ReportError):
        clean_branding({"logo": "data:image/png;base64,aGVsbG8="})       # not a PNG
    png = "data:image/png;base64," + __import__("base64").b64encode(b"\x89PNG\r\n\x1a\nxxxx").decode()
    assert clean_branding({"logo": png})["logo"] == png
    assert clean_branding({"primary_color": "url(http://x)"})["primary_color"] == "#3b6ef5"


@pytest.mark.parametrize("url", ["http://169.254.169.254/latest/meta-data/", "file:///etc/passwd",
                                 "https://example.com/logo.png"])
def test_pdf_renderer_never_fetches(url):
    with pytest.raises(ValueError):
        _deny_fetch(url)


def test_pdf_render_ignores_remote_images():
    from app.reports.builder import render_pdf
    pdf = render_pdf('<img src="http://169.254.169.254/x"><img src="file:///etc/passwd"><p>ok</p>')
    assert pdf.startswith(b"%PDF")
