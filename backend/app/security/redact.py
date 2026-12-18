"""Secret redaction for logs, events, evidence and reports.

Applied as a ``logging.Filter`` on the root logger and explicitly to anything
that is persisted from scanner output (evidence, assessment events). Defence
in depth: credentials should never reach these paths in the first place.
"""
from __future__ import annotations

import logging
import re
from typing import Any

_PATTERNS: list[tuple[re.Pattern, str]] = [
    (re.compile(r"\b(AKIA|ASIA|AGPA|AIDA|AROA|ANPA|ANVA|AIPA)[A-Z0-9]{16}\b"), r"\1****************"),
    (re.compile(r"(?i)(aws_secret_access_key|secret_access_key|SecretAccessKey)(\W{1,4})[A-Za-z0-9/+=]{40}"), r"\1\2[REDACTED]"),
    (re.compile(r"(?i)(aws_session_token|SessionToken|x-amz-security-token)(\W{1,4})[A-Za-z0-9/+=]{80,}"), r"\1\2[REDACTED]"),
    (re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----.*?-----END [A-Z ]*PRIVATE KEY-----", re.S), "[REDACTED PRIVATE KEY]"),
    (re.compile(r"(?i)(client_secret|password|passwd|api[_-]?key|token|private_key|AccountKey)(\"?\s*[:=]\s*\"?)[^\s\",;&]{6,}"), r"\1\2[REDACTED]"),
    (re.compile(r"(?i)([?&](sig|X-Amz-Signature|X-Goog-Signature|X-Amz-Credential|X-Amz-Security-Token)=)[^&\s\"]+"), r"\1[REDACTED]"),
    (re.compile(r"\bdop_v1_[a-f0-9]{64}\b"), "dop_v1_[REDACTED]"),
    (re.compile(r"\bya29\.[0-9A-Za-z_\-]{20,}"), "ya29.[REDACTED]"),
    (re.compile(r"\beyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}"), "[REDACTED JWT]"),
]

SENSITIVE_KEYS = {"secret_access_key", "aws_secret_access_key", "session_token", "client_secret",
                  "private_key", "password", "token", "api_token", "certificate", "certificate_password",
                  "service_account_json", "key_content", "pass_phrase", "access_token", "refresh_token",
                  "sas_token", "account_key", "credential", "credentials"}


def redact_text(text: str) -> str:
    if not text:
        return text
    for pat, repl in _PATTERNS:
        text = pat.sub(repl, text)
    return text


def redact_obj(obj: Any, depth: int = 0) -> Any:
    """Recursively redact strings and drop values stored under sensitive keys."""
    if depth > 20:
        return "[TRUNCATED]"
    if isinstance(obj, dict):
        out = {}
        for k, v in obj.items():
            if isinstance(k, str) and k.lower() in SENSITIVE_KEYS:
                out[k] = "[REDACTED]"
            else:
                out[k] = redact_obj(v, depth + 1)
        return out
    if isinstance(obj, (list, tuple)):
        return [redact_obj(v, depth + 1) for v in obj]
    if isinstance(obj, str):
        return redact_text(obj)
    return obj


class RedactingFilter(logging.Filter):
    def filter(self, record: logging.LogRecord) -> bool:  # noqa: A003
        try:
            msg = record.getMessage()
        except Exception:  # noqa: BLE001
            return True
        record.msg = redact_text(msg)
        record.args = ()
        return True


def install_log_redaction() -> None:
    root = logging.getLogger()
    if not any(isinstance(f, RedactingFilter) for f in root.filters):
        root.addFilter(RedactingFilter())
    for h in root.handlers:
        if not any(isinstance(f, RedactingFilter) for f in h.filters):
            h.addFilter(RedactingFilter())
    # botocore debug logs can contain signed headers; never let them through
    logging.getLogger("botocore").setLevel(logging.WARNING)
    logging.getLogger("urllib3").setLevel(logging.WARNING)
    logging.getLogger("azure").setLevel(logging.WARNING)


def mask(value: str, show: int = 4) -> str:
    if not value:
        return ""
    if len(value) <= show:
        return "*" * len(value)
    return "*" * min(12, len(value) - show) + value[-show:]
