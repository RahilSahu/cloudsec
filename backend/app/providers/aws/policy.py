"""AWS resource-policy analysis (S3 bucket / access point / KMS key policies).

This is a static analyser: it reads a policy document and reports *who* is
granted *what* under *which* conditions. It deliberately errs towards
"potential" -- the scanner combines it with AWS's own evaluation
(GetBucketPolicyStatus) and Block Public Access state before deciding whether
a bucket is actually public.
"""
from __future__ import annotations

import fnmatch
import json
import re
from dataclasses import dataclass, field

# Condition keys that, with a concrete (non-wildcard) value, prevent a
# wildcard principal from meaning "anyone on the internet". Mirrors the keys
# AWS treats as non-public in its policy-status evaluation.
RESTRICTING_KEYS = {
    "aws:sourcevpc", "aws:sourcevpce", "aws:sourceip", "aws:vpcsourceip", "aws:principalorgid",
    "aws:principalorgpaths", "aws:principalaccount", "aws:sourceaccount", "aws:sourcearn",
    "aws:sourceowner", "aws:sourceorgid", "aws:sourceorgpaths", "aws:userid", "aws:username",
    "aws:principalarn", "aws:principalservicename", "aws:principalservicenameslist",
    "s3:dataaccesspointaccount", "s3:dataaccesspointarn", "kms:calleraccount", "kms:viaservice",
}
NETWORK_KEYS = {"aws:sourcevpc", "aws:sourcevpce", "aws:sourceip", "aws:vpcsourceip"}
ORG_KEYS = {"aws:principalorgid", "aws:principalorgpaths", "aws:sourceorgid", "aws:sourceorgpaths"}

ACTION_CLASSES = {
    "read": ["s3:getobject", "s3:getobjectversion", "s3:getobjecttorrent", "s3:getobjectattributes",
             "s3:getobjectversionattributes"],
    "list": ["s3:listbucket", "s3:listbucketversions", "s3:listbucketmultipartuploads", "s3:listmultipartuploadparts"],
    "write": ["s3:putobject", "s3:restoreobject", "s3:replicateobject", "s3:putobjectretention",
              "s3:putobjectlegalhold", "s3:putobjecttagging"],
    "delete": ["s3:deleteobject", "s3:deleteobjectversion", "s3:deletebucket", "s3:abortmultipartupload"],
    "permissions": ["s3:putbucketpolicy", "s3:deletebucketpolicy", "s3:putbucketacl", "s3:putobjectacl",
                    "s3:putbucketpublicaccessblock", "s3:putbucketownershipcontrols", "s3:putencryptionconfiguration",
                    "s3:putbucketversioning", "s3:putlifecycleconfiguration"],
    "read_acp": ["s3:getbucketacl", "s3:getobjectacl", "s3:getbucketpolicy"],
}

ACCOUNT_RE = re.compile(r"^(?:arn:aws[a-z\-]*:iam::)?(\d{12})(?::|$)")


def _as_list(v) -> list:
    if v is None:
        return []
    return v if isinstance(v, list) else [v]


@dataclass
class Grant:
    sid: str
    effect: str
    principals: list[str]               # normalised principal strings
    principal_kind: str                 # public | account | service | federated | canonical | mixed
    actions: list[str]
    not_action: bool
    resources: list[str]
    not_resource: bool
    conditions: dict
    restricting_keys: list[str] = field(default_factory=list)
    classes: set[str] = field(default_factory=set)
    external_accounts: list[str] = field(default_factory=list)
    public: bool = False                # wildcard principal with no restricting condition
    raw: dict = field(default_factory=dict)


def _norm_principals(p) -> tuple[list[str], set[str]]:
    kinds: set[str] = set()
    out: list[str] = []
    if p == "*":
        return ["*"], {"public"}
    if isinstance(p, (str, list)):
        # Some services (Lambda, older SNS/SQS policies, emulators) store a
        # bare principal string: an account ID, an ARN or a service name.
        # Read it as the equivalent {"AWS": ...} or {"Service": ...} form
        # rather than ignoring it.
        aws, svc = [], []
        for item in _as_list(p):
            s = str(item)
            (svc if s.endswith(".amazonaws.com") or s.endswith(".amazonaws.com.cn") else aws).append(s)
        p = {k: v for k, v in (("AWS", aws), ("Service", svc)) if v}
    if isinstance(p, dict):
        for k, v in p.items():
            for item in _as_list(v):
                s = str(item)
                if k == "AWS":
                    if s == "*":
                        kinds.add("public")
                    else:
                        kinds.add("account")
                elif k == "Service":
                    kinds.add("service")
                elif k == "Federated":
                    kinds.add("federated")
                elif k == "CanonicalUser":
                    kinds.add("canonical")
                out.append(f"{k}:{s}")
    return out, kinds


def _cond_keys(cond: dict) -> list[tuple[str, str, list]]:
    """Flatten {Operator: {key: value}} into (operator, key, values)."""
    flat = []
    for op, body in (cond or {}).items():
        if isinstance(body, dict):
            for k, v in body.items():
                flat.append((op, k.lower(), [str(x) for x in _as_list(v)]))
    return flat


def _restricting(cond: dict) -> list[str]:
    found = []
    for op, key, vals in _cond_keys(cond):
        if key not in RESTRICTING_KEYS:
            continue
        if op.lower().startswith(("stringnot", "arnnot", "notipaddress")):
            continue  # negated conditions don't restrict who may call
        if any(v in ("*", "0.0.0.0/0", "::/0") for v in vals):
            continue
        if any(("*" in v or "?" in v) and op.lower().endswith("like") and v.strip("*?") == "" for v in vals):
            continue
        found.append(key)
    return sorted(set(found))


def action_classes(actions: list[str], not_action: bool) -> set[str]:
    classes: set[str] = set()
    acts = [a.lower() for a in actions]
    for cls, members in ACTION_CLASSES.items():
        for member in members:
            matched = any(fnmatch.fnmatchcase(member, pat) for pat in acts)
            if (matched and not not_action) or (not matched and not_action):
                classes.add(cls)
                break
    if not not_action and any(a in ("*", "s3:*") for a in acts):
        classes.add("all")
    if not_action:
        classes.add("not_action")
    return classes


def parse_policy(doc: str | dict | None, owner_account: str = "") -> list[Grant]:
    if not doc:
        return []
    pol = json.loads(doc) if isinstance(doc, str) else doc
    grants: list[Grant] = []
    for i, st in enumerate(_as_list(pol.get("Statement"))):
        if not isinstance(st, dict):
            continue
        effect = st.get("Effect", "")
        not_principal = "NotPrincipal" in st
        principals, kinds = _norm_principals(st.get("Principal", st.get("NotPrincipal")))
        if not_principal and effect == "Allow":
            kinds = {"public"}  # Allow + NotPrincipal = everyone except ...
        actions = [str(a) for a in _as_list(st.get("Action", st.get("NotAction")))]
        not_action = "NotAction" in st
        resources = [str(r) for r in _as_list(st.get("Resource", st.get("NotResource")))]
        cond = st.get("Condition") or {}
        rk = _restricting(cond)
        ext = []
        for p in principals:
            if p.startswith("AWS:"):
                m = ACCOUNT_RE.match(p[4:])
                if m and owner_account and m.group(1) != owner_account:
                    ext.append(m.group(1))
        kind = "mixed" if len(kinds) > 1 else (next(iter(kinds)) if kinds else "none")
        g = Grant(sid=str(st.get("Sid") or f"stmt{i}"), effect=effect, principals=principals,
                  principal_kind=kind, actions=actions, not_action=not_action, resources=resources,
                  not_resource="NotResource" in st, conditions=cond, restricting_keys=rk,
                  classes=action_classes(actions, not_action), external_accounts=sorted(set(ext)), raw=st)
        g.public = effect == "Allow" and "public" in kinds and not rk
        grants.append(g)
    return grants


def enforces_tls(grants: list[Grant]) -> bool:
    """True if a Deny statement rejects non-TLS requests (aws:SecureTransport=false) or old TLS."""
    for g in grants:
        if g.effect != "Deny":
            continue
        if not ("public" in g.principal_kind or g.principals == ["*"] or "AWS:*" in g.principals):
            continue
        acts = [a.lower() for a in g.actions]
        broad = g.not_action is False and any(a in ("*", "s3:*") for a in acts)
        for op, key, vals in _cond_keys(g.conditions):
            if key == "aws:securetransport" and op.lower() == "bool" and [v.lower() for v in vals] == ["false"] and broad:
                return True
            if key == "s3:tlsversion" and op.lower().startswith("numericlessthan") and broad:
                return True
    return False


def enforces_sse(grants: list[Grant]) -> bool:
    for g in grants:
        if g.effect != "Deny":
            continue
        for _op, key, _vals in _cond_keys(g.conditions):
            if key in ("s3:x-amz-server-side-encryption", "s3:x-amz-server-side-encryption-aws-kms-key-id"):
                if any(fnmatch.fnmatchcase("s3:putobject", a.lower()) for a in g.actions):
                    return True
    return False


def condition_summary(grants: list[Grant]) -> dict:
    keys: set[str] = set()
    for g in grants:
        for _op, k, _v in _cond_keys(g.conditions):
            keys.add(k)
    return {
        "network_restricted": bool(keys & NETWORK_KEYS),
        "org_restricted": bool(keys & ORG_KEYS),
        "signature_age_limited": "s3:signatureage" in keys,
        "auth_type_limited": "s3:authtype" in keys,
        "condition_keys": sorted(keys),
    }


def wildcard_resource(g: Grant) -> bool:
    return g.not_resource or any(r == "*" or r.endswith(":::*") for r in g.resources)
