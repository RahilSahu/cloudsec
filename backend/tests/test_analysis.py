"""Attack paths and the optional model narrative: traceable, minimised, never invents."""
from __future__ import annotations

import json

import httpx
import pytest

from app import db as dbmod
from app.ai.analysis import attack_paths, explain, llm_payload, llm_summary, prioritise
from app.models import Asset, Discovery, Finding, Tenant


@pytest.fixture()
def tenant():
    dbmod.init_engine()
    dbmod.create_all()
    with dbmod.session_scope() as db:
        t = Tenant(name="Acme")
        db.add(t)
        db.flush()
        return t.id


N = iter(range(1, 10_000))


def F(t, check, title, sev, cat, rid="arn:aws:s3:::data-bkt", acct="123456789012", **kw):
    i = next(N)
    return Finding(tenant_id=t, ref=f"CVF-{i:06d}", fingerprint=f"fp{i}", check_id=check, title=title, severity=sev,
                   category=cat, provider=kw.pop("provider", "aws"), account_ref=acct, resource_id=rid,
                   resource_type=kw.pop("rtype", "AWS::S3::Bucket"), validation=kw.pop("validation", "confirmed"),
                   description="desc", remediation="fix it", risk_score=kw.pop("risk", 50.0),
                   evidence=kw.pop("evidence", {"policy": {"Principal": "*"}, "secret_access_key": "AKIA-LEAK"}), **kw)


def test_public_bucket_with_sensitive_files_and_no_logging(tenant):
    with dbmod.session_scope() as db:
        db.add_all([F(tenant, "AWS-S3-031", "Anonymous users can read objects in S3 bucket (verified)", "high", "public-exposure"),
                    F(tenant, "AWS-S3-040", "Sensitive-looking object names found", "medium", "sensitive-data"),
                    F(tenant, "AWS-S3-017", "S3 server access logging is disabled", "low", "logging"),
                    F(tenant, "AWS-S3-017", "S3 server access logging is disabled", "low", "logging",
                      rid="arn:aws:s3:::other")])
    with dbmod.session_scope() as db:
        paths = attack_paths(db, tenant)
    rules = {p["rule"] for p in paths}
    assert {"AP-STORAGE-01", "AP-STORAGE-02"} <= rules
    for p in paths:   # every step is a stored finding on the same resource
        assert len({s["resource_id"] for s in p["steps"]}) == 1 and p["basis"].startswith("Rule")
    assert all("other" not in s["resource_id"] for p in paths for s in p["steps"])


def test_no_path_from_unrelated_resources(tenant):
    with dbmod.session_scope() as db:
        db.add_all([F(tenant, "AWS-S3-031", "Anonymous users can read objects", "high", "public-exposure", rid="a"),
                    F(tenant, "AWS-S3-017", "logging disabled", "low", "logging", rid="b")])
    with dbmod.session_scope() as db:
        assert attack_paths(db, tenant) == []


def test_identity_takeover_path_needs_same_account(tenant):
    with dbmod.session_scope() as db:
        db.add_all([F(tenant, "AWS-IAM-003", "IAM user with console password has no MFA", "high", "identity",
                      rid="arn:aws:iam::123456789012:user/bob", rtype="AWS::IAM::User"),
                    F(tenant, "AWS-CT-001", "No multi-region CloudTrail trail is logging", "high", "logging",
                      rid="arn:aws:::123456789012", rtype="AWS::Account"),
                    F(tenant, "AWS-IAM-020", "Customer-managed policy grants full administrator access", "high",
                      "identity", rid="arn:aws:iam::999999999999:policy/x", acct="999999999999")])
    with dbmod.session_scope() as db:
        paths = attack_paths(db, tenant)
    idp = [p for p in paths if p["rule"] == "AP-ID-01"]
    assert len(idp) == 1 and idp[0]["severity"] == "high"          # admin finding is in another account
    assert {s["ref"] for s in idp[0]["steps"]} and all(s["resource_id"].find("999999999999") < 0 for s in idp[0]["steps"])


def test_website_referencing_writable_bucket(tenant):
    with dbmod.session_scope() as db:
        db.add(Asset(tenant_id=tenant, provider="aws", account_ref="123456789012", resource_type="AWS::S3::Bucket",
                     resource_id="arn:aws:s3:::cdn-assets", name="cdn-assets"))
        db.add(F(tenant, "AWS-S3-005", "S3 bucket policy grants write access to external account 444455556666",
                 "high", "cross-account", rid="arn:aws:s3:::cdn-assets"))
        db.add(Discovery(tenant_id=tenant, created_by="u", raw_input="https://shop.example.com/", status="completed",
                         result={"storage_references": [{"provider": "aws", "name": "cdn-assets"}]}))
    with dbmod.session_scope() as db:
        paths = attack_paths(db, tenant)
        pri = prioritise(db, tenant)
    web = [p for p in paths if p["rule"] == "AP-WEB-01"]
    assert web and web[0]["websites"] == ["https://shop.example.com/"]
    assert "AP-WEB-01" in pri[0]["why"]


def test_explain_uses_only_stored_text(tenant):
    with dbmod.session_scope() as db:
        f = F(tenant, "AWS-S3-031", "t", "high", "public-exposure")
        db.add(f)
        db.flush()
        e = explain(f)
    assert e["source"] == "deterministic" and e["sources"] == [f.ref] and "verified" in e["how_we_know"].lower()


def test_llm_payload_is_minimised(tenant):
    with dbmod.session_scope() as db:
        f = F(tenant, "AWS-S3-031", "Public bucket", "high", "public-exposure")
        f.description = "Bucket allows reads. key AKIAIOSFODNN7EXAMPLE"
        db.add(f)
        db.flush()
        payload = json.dumps(llm_payload([f], []))
    for leak in ("AKIA-LEAK", "data-bkt", "123456789012", "Principal", "secret_access_key", "AKIAIOSFODNN7EXAMPLE"):
        assert leak not in payload, leak


def test_llm_disabled_by_default(tenant):
    assert llm_summary([], [])["enabled"] is False


def test_llm_output_unknown_refs_are_removed(tenant, monkeypatch):
    monkeypatch.setenv("CLOUDSEC_AI_PROVIDER", "anthropic")
    monkeypatch.setenv("CLOUDSEC_AI_API_KEY", "test-key")
    from app.config import reset_settings_cache
    reset_settings_cache()
    with dbmod.session_scope() as db:
        f = F(tenant, "AWS-S3-031", "Public bucket", "high", "public-exposure")
        db.add(f)
        db.flush()
        sent = {}

        def handler(req):
            sent["body"] = json.loads(req.content)
            return httpx.Response(200, json={"content": [{"type": "text",
                                                          "text": f"Fix {f.ref} first. Also CVF-999999 is bad."}]})
        with httpx.Client(transport=httpx.MockTransport(handler)) as c:
            out = llm_summary([f], [], client=c)
    assert out["enabled"] and f.ref in out["text"] and "CVF-999999" not in out["text"]
    assert out["removed_unknown_refs"] == ["CVF-999999"]
    assert "AKIA-LEAK" not in json.dumps(sent["body"]) and "data-bkt" not in json.dumps(sent["body"])
