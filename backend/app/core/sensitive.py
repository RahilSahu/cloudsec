"""Opt-in sensitive-data inspection helpers shared by every storage engine.

Only object *names* are classified. Object contents are never read: the spec
requires data minimisation and the assessor's explicit opt-in per scope.
"""
from __future__ import annotations

import re

SENSITIVE_PATTERNS = {
    "credentials": re.compile(r"(^|/)(\.env(\.[\w-]+)?|credentials(\.json|\.csv)?|\.aws/credentials|\.npmrc|\.pypirc|\.netrc|"
                              r"\.git-credentials|secrets?\.(ya?ml|json|txt)|wp-config\.php|config\.php|\.htpasswd|"
                              r"service[-_]?account.*\.json|.*accesskeys?\.csv)$", re.I),
    "private-keys": re.compile(r"(^|/)(id_(rsa|dsa|ecdsa|ed25519)|.*\.(pem|key|ppk|p12|pfx|jks|keystore|asc))$", re.I),
    "infrastructure-state": re.compile(r"(^|/)(.*\.tfstate(\.backup)?|terraform\.tfvars|kubeconfig|\.kube/config|.*\.ovpn)$", re.I),
    "database-dumps": re.compile(r"\.(sql|sql\.gz|dump|bak|mdf|ldf|sqlite3?|db|bson|rdb)$", re.I),
    "backups-archives": re.compile(r"(^|/)(.*backup.*\.(zip|tar|tgz|gz|7z|rar)|.*\.(tar\.gz|tgz|zip|7z|rar))$", re.I),
    "source-control": re.compile(r"(^|/)\.(git|svn|hg)/", re.I),
    "logs": re.compile(r"\.(log|log\.gz)$", re.I),
}


def classify_keys(keys: list[dict]) -> dict[str, list[dict]]:
    hits: dict[str, list[dict]] = {}
    for k in keys:
        for cat, pat in SENSITIVE_PATTERNS.items():
            if pat.search(k["key"]):
                hits.setdefault(cat, []).append({"key": k["key"], "size": k.get("size"),
                                                 "last_modified": str(k.get("last_modified") or "")})
                break
    return hits


HIGH_RISK = {"credentials", "private-keys", "infrastructure-state"}
