"""Runtime configuration.

All settings come from environment variables prefixed ``CLOUDSEC_``. Nothing secret
has a usable default: the master key must be supplied explicitly in production.
"""
from __future__ import annotations

import os
from functools import lru_cache

from urllib.parse import quote

from pydantic import model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


def _read_secret(path: str) -> str:
    """Read a password file and URL-quote it. Fails loudly if empty."""
    with open(path, encoding="utf-8") as fh:
        value = fh.read().strip()
    if not value:
        raise ValueError(f"password file {path} is empty")
    return quote(value, safe="")


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="CLOUDSEC_", env_file=".env", extra="ignore")

    env: str = "development"  # development | test | production
    database_url: str = "sqlite:///./cloudsec.db"
    # Docker: build the PostgreSQL URL from these and a password file, so the
    # password is not in an environment variable. An explicit
    # CLOUDSEC_DATABASE_URL wins.
    database_password_file: str | None = None
    database_host: str = "db"
    database_port: int = 5432
    database_user: str = "cloudsec"
    database_name: str = "cloudsec"

    # --- secrets vault -------------------------------------------------
    # Backend for wrapping data-encryption keys: "local" (AES-256-GCM key
    # from CLOUDSEC_MASTER_KEY / CLOUDSEC_MASTER_KEY_FILE) or "aws-kms".
    vault_backend: str = "local"
    master_key: str | None = None          # base64, 32 bytes
    master_key_file: str | None = None
    vault_kms_key_id: str | None = None    # for aws-kms backend

    # --- task execution ----------------------------------------------
    # "inline" runs assessments in a local thread pool (dev/test).
    # "celery" dispatches to Celery workers via Redis.
    task_backend: str = "inline"
    broker_url: str = "redis://localhost:6379/0"
    # Docker: same idea for the Redis broker. An explicit CLOUDSEC_BROKER_URL wins.
    broker_password_file: str | None = None
    broker_host: str = "redis"
    broker_port: int = 6379
    broker_db: int = 0
    worker_threads: int = 4

    # --- scanner safety controls ------------------------------------
    scan_max_concurrency: int = 4          # parallel API calls per assessment
    scan_api_rate_per_sec: float = 8.0     # token bucket per assessment
    discovery_http_timeout: float = 8.0
    discovery_max_body_bytes: int = 512_000
    discovery_allowed_ports: str = "80,443,8080,8443"
    allow_private_targets: bool = False    # SSRF guard; never enable in prod
    discovery_proxy: str | None = None     # optional egress proxy for discovery traffic
    # DNS for discovery: "system" (host resolver), "doh" (DNS over HTTPS to the
    # fixed resolver below) or "auto" (system, then DoH if the host has none).
    discovery_dns: str = "auto"
    discovery_doh_url: str = "https://cloudflare-dns.com/dns-query"
    ip_ranges_cache_dir: str = "./data/ip-ranges"
    ip_ranges_max_age_hours: int = 24

    # --- platform auth ------------------------------------------------
    session_ttl_minutes: int = 480
    cookie_secure: bool = True
    login_rate_per_minute: int = 10
    api_rate_per_minute: int = 600         # per session (or per IP when anonymous)
    max_body_bytes: int = 1_000_000
    lockout_threshold: int = 5             # failed logins before a temporary lock
    lockout_minutes: int = 15
    # MFA: None = required in production, optional elsewhere.
    require_mfa: bool | None = None
    trust_proxy_headers: bool = False      # honour X-Real-IP (only behind the bundled proxy)
    trusted_hosts: str = ""                # comma-separated Host header allow-list ("" = any)
    # Optional LLM for narrative analysis; off by default. Only redacted,
    # credential-free finding summaries are ever sent (see app/ai).
    ai_provider: str = "none"              # none | anthropic
    ai_api_key: str | None = None
    ai_model: str = ""
    bootstrap_admin_email: str | None = None
    bootstrap_admin_password: str | None = None

    # AWS base identity used for sts:AssumeRole into customer roles.
    # Empty = use the default boto3 chain of the worker host.
    aws_base_profile: str | None = None
    # Lab only: send every AWS call to this endpoint (a moto or LocalStack
    # server) so the scanner can be exercised end to end without a real
    # account. Refused in production.
    lab_aws_endpoint: str | None = None

    report_company_name: str = "CloudSec"

    @model_validator(mode="after")
    def _urls_from_password_files(self) -> "Settings":
        if "database_url" not in self.model_fields_set and self.database_password_file:
            pw = _read_secret(self.database_password_file)
            self.database_url = (f"postgresql+psycopg2://{quote(self.database_user, safe='')}:{pw}"
                                 f"@{self.database_host}:{self.database_port}/{self.database_name}")
        if "broker_url" not in self.model_fields_set and self.broker_password_file:
            pw = _read_secret(self.broker_password_file)
            self.broker_url = f"redis://:{pw}@{self.broker_host}:{self.broker_port}/{self.broker_db}"
        if self.env == "production" and self.lab_aws_endpoint:
            raise ValueError("CLOUDSEC_LAB_AWS_ENDPOINT is for lab use only and is refused in production")
        if self.env == "production" and self.database_url.startswith("sqlite"):
            # Never fall back silently to a throwaway local file in production.
            raise ValueError("production needs PostgreSQL: set CLOUDSEC_DATABASE_URL or CLOUDSEC_DATABASE_PASSWORD_FILE")
        return self

    @property
    def allowed_ports(self) -> set[int]:
        return {int(p) for p in self.discovery_allowed_ports.split(",") if p.strip()}

    @property
    def is_production(self) -> bool:
        return self.env == "production"

    @property
    def mfa_required(self) -> bool:
        return self.is_production if self.require_mfa is None else self.require_mfa


@lru_cache
def get_settings() -> Settings:
    return Settings()


def reset_settings_cache() -> None:
    get_settings.cache_clear()
    os.environ.setdefault("CLOUDSEC_ENV", "development")
