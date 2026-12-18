"""Vault, redaction, SSRF guard, passwords/TOTP and CVSS."""
import base64

import httpx
import pytest

from app.core import scoring
from app.security import netguard, passwords, redact, vault


# ---- vault -----------------------------------------------------------------
def test_seal_roundtrip_and_no_plaintext():
    s = vault.seal("t1", "s1", {"secret_access_key": "SuperSecret123"})
    assert b"SuperSecret123" not in s.ciphertext and b"SuperSecret123" not in s.wrapped_dek
    assert vault.unseal("t1", "s1", s) == {"secret_access_key": "SuperSecret123"}


@pytest.mark.parametrize("tenant,secret", [("t2", "s1"), ("t1", "s2")])
def test_unseal_bound_to_tenant_and_secret(tenant, secret):
    s = vault.seal("t1", "s1", {"k": "v"})
    with pytest.raises(Exception):
        vault.unseal(tenant, secret, s)


def test_tampered_ciphertext_rejected():
    s = vault.seal("t1", "s1", {"k": "v"})
    s.ciphertext = bytes([s.ciphertext[0] ^ 1]) + s.ciphertext[1:]
    with pytest.raises(Exception):
        vault.unseal("t1", "s1", s)


def test_missing_master_key_refuses(monkeypatch):
    monkeypatch.delenv("CLOUDSEC_MASTER_KEY")
    from app.config import reset_settings_cache
    reset_settings_cache()
    vault.reset_backend()
    with pytest.raises(vault.VaultError):
        vault.seal("t", "s", {"a": 1})


def test_generate_master_key_is_32_bytes():
    assert len(base64.b64decode(vault.generate_master_key())) == 32


# ---- redaction ---------------------------------------------------------------
@pytest.mark.parametrize("text", [
    "key AKIAABCDEFGHIJKLMNOP here",
    "aws_secret_access_key=wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
    "-----BEGIN RSA PRIVATE KEY-----\nMIIabc\n-----END RSA PRIVATE KEY-----",
    "Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.abcdefghijk",
])
def test_redact_text_hides_secrets(text):
    out = redact.redact_text(text)
    for needle in ("AKIAABCDEFGHIJKLMNOP", "wJalrXUtnFEMI", "MIIabc", "eyJzdWIiOiIxIn0"):
        assert needle not in out


def test_redact_obj_by_key_and_mask():
    out = redact.redact_obj({"client_secret": "abc", "nested": [{"session_token": "x"}], "region": "us-east-1"})
    assert out["client_secret"] != "abc" and out["nested"][0]["session_token"] != "x"
    assert out["region"] == "us-east-1"
    assert redact.mask("abcdefghijklmnop").endswith("mnop") and "abcd" not in redact.mask("abcdefghijklmnop")


# ---- SSRF guard ----------------------------------------------------------------
@pytest.mark.parametrize("ip", ["127.0.0.1", "10.1.2.3", "172.16.0.1", "192.168.1.1", "169.254.169.254",
                                "100.64.0.1", "0.0.0.0", "::1", "fd00::1", "fe80::1", "::ffff:127.0.0.1",
                                "224.0.0.1", "255.255.255.255", "fd00:ec2::254"])
def test_blocked_ips(ip):
    with pytest.raises(netguard.BlockedDestination):
        netguard.check_ip(ip)


@pytest.mark.parametrize("ip", ["8.8.8.8", "1.1.1.1", "2606:4700:4700::1111"])
def test_public_ips_allowed(ip):
    netguard.check_ip(ip)


@pytest.mark.parametrize("host", ["localhost", "metadata.google.internal", "foo.internal", "printer.local"])
def test_blocked_hostnames(host):
    with pytest.raises(netguard.BlockedDestination):
        netguard.check_hostname(host)


@pytest.mark.parametrize("url", ["file:///etc/passwd", "gopher://x", "http://user:pw@example.com/", "ftp://example.com",
                                 "http://example.com:22/", "javascript:alert(1)"])
def test_validate_url_rejects(url):
    with pytest.raises((netguard.BlockedDestination, ValueError)):
        netguard.validate_url(url)


def test_resolution_to_private_blocked():
    with pytest.raises(netguard.BlockedDestination):
        netguard.resolve_and_check("rebind.example.com", resolver=lambda h: ["93.184.216.34", "10.0.0.5"])


def test_redirect_to_metadata_blocked_and_pinned():
    seen = []

    def handler(req: httpx.Request):
        seen.append((req.url.host, req.headers["host"]))
        return httpx.Response(302, headers={"location": "http://169.254.169.254/latest/meta-data/"})

    with pytest.raises(netguard.BlockedDestination):
        netguard.safe_fetch("http://example.com/", resolver=lambda h: ["93.184.216.34"],
                            transport=httpx.MockTransport(handler))
    assert seen == [("93.184.216.34", "example.com")]  # connected to the pinned IP, never the metadata address


def test_dns_rebinding_between_hops_blocked():
    answers = iter([["93.184.216.34"], ["127.0.0.1"]])

    def handler(req):
        return httpx.Response(301, headers={"location": "http://example.com/next"})

    with pytest.raises(netguard.BlockedDestination):
        netguard.safe_fetch("http://example.com/", resolver=lambda h: next(answers), transport=httpx.MockTransport(handler))


def test_body_cap():
    def handler(req):
        return httpx.Response(200, content=b"x" * 5000)
    r = netguard.safe_fetch("http://example.com/", resolver=lambda h: ["93.184.216.34"],
                            transport=httpx.MockTransport(handler), max_bytes=100)
    assert len(r.body) == 100 and r.truncated


# ---- passwords / TOTP -------------------------------------------------------------
def test_password_hash_verify():
    h = passwords.hash_password("correct horse battery staple")
    assert passwords.verify_password("correct horse battery staple", h)
    assert not passwords.verify_password("wrong", h)
    assert not passwords.verify_password("x", passwords.DUMMY_HASH)


def test_totp_window():
    s = passwords.new_totp_secret()
    code = passwords.totp_now(s, at=1_000_000)
    assert passwords.verify_totp(s, code, at=1_000_000)
    assert passwords.verify_totp(s, code, at=1_000_030)
    assert not passwords.verify_totp(s, code, at=1_000_300)
    assert not passwords.verify_totp(s, "abcdef", at=1_000_000)


def test_token_hash_stable_and_distinct():
    t = passwords.new_token()
    assert passwords.token_hash(t) == passwords.token_hash(t) and passwords.token_hash(t) != t


# ---- scoring --------------------------------------------------------------------
@pytest.mark.parametrize("vec,score", [
    ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", 9.8),
    ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H", 10.0),
    ("CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N", 6.1),
    ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N", 7.5),
    ("CVSS:3.1/AV:L/AC:H/PR:H/UI:R/S:U/C:N/I:N/A:N", 0.0),
])
def test_cvss31(vec, score):
    assert scoring.cvss31_base(vec) == score


def test_cvss_invalid():
    with pytest.raises(ValueError):
        scoring.cvss31_base("CVSS:3.1/AV:X")


def test_posture_none_without_data():
    assert scoring.posture_score({}, 0) is None
    assert 0 <= scoring.posture_score({"critical": 1}, 10) <= 100


def test_kms_vault_backend_round_trip_and_context_binding(monkeypatch):
    import boto3
    from moto import mock_aws
    from app.config import reset_settings_cache
    with mock_aws():
        monkeypatch.delenv("AWS_REGION", raising=False)
        monkeypatch.delenv("AWS_DEFAULT_REGION", raising=False)
        key_arn = boto3.client("kms", region_name="eu-west-1").create_key()["KeyMetadata"]["Arn"]
        monkeypatch.setenv("CLOUDSEC_VAULT_BACKEND", "aws-kms")
        monkeypatch.setenv("CLOUDSEC_VAULT_KMS_KEY_ID", key_arn)
        reset_settings_cache()
        vault.reset_backend()
        try:
            s = vault.seal("tenant-a", "sec-1", {"secret_access_key": "KmsWrapped123"})
            assert s.backend == "aws-kms" and b"KmsWrapped123" not in s.ciphertext + s.wrapped_dek
            assert vault.unseal("tenant-a", "sec-1", s) == {"secret_access_key": "KmsWrapped123"}
            # the wrapped key is bound to tenant and secret id
            with pytest.raises(Exception):
                vault.unseal("tenant-b", "sec-1", s)
        finally:
            vault.reset_backend()
            monkeypatch.delenv("CLOUDSEC_VAULT_BACKEND")
            reset_settings_cache()
