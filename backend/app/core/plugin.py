"""Provider plugin contract.

A provider plugin knows four things about one cloud:
  1. how to authenticate (``auth_methods`` / ``connect`` / ``verify``),
  2. what it can assess (``modules``) and which read-only permissions each
     module needs (``permission_template``),
  3. how to enumerate and check resources (``run_module``), and
  4. how to recognise itself on the internet (``discovery`` signatures live in
     ``app.discovery.signatures`` and are keyed by provider id).

The core engine never imports provider SDKs. Adding a provider = adding a
package under ``app/providers`` (or an installed package exposing the
``cloudsec.providers`` entry point) whose ``PLUGIN`` object implements this
class. See docs/PROVIDERS.md.
"""
from __future__ import annotations

import threading
import time
from contextlib import contextmanager
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Callable, Iterable


class Severity(str, Enum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


SEVERITY_ORDER = {s.value: i for i, s in enumerate(Severity)}


class Validation(str, Enum):
    CONFIRMED = "confirmed"          # verified by an authorised, non-destructive test
    POTENTIAL = "potential"          # configuration indicates a weakness; not exploited
    INFORMATIONAL = "informational"  # hardening recommendation


@dataclass
class FindingDraft:
    check_id: str
    title: str
    severity: Severity
    validation: Validation
    resource_id: str
    resource_type: str
    region: str = ""
    category: str = ""
    description: str = ""
    technical_details: str = ""
    impact: str = ""
    remediation: str = ""
    references: list[str] = field(default_factory=list)
    cwe: str = ""
    evidence: dict = field(default_factory=dict)          # raw API excerpts that prove the finding
    affected_config: dict = field(default_factory=dict)
    reproduction: list[str] = field(default_factory=list)  # verification steps (CLI / API)
    cvss_vector: str = ""                                   # assessor-assigned CVSS:3.1 vector, if applicable
    dedup_extra: str = ""                                   # extra discriminator (e.g. statement sid)


@dataclass
class AssetRecord:
    resource_type: str
    resource_id: str
    name: str
    region: str = ""
    exposure: str = "unknown"   # public | restricted | private | unknown
    attributes: dict = field(default_factory=dict)


@dataclass
class FieldSpec:
    name: str
    label: str
    secret: bool = False
    required: bool = True
    multiline: bool = False
    help: str = ""
    placeholder: str = ""


@dataclass
class AuthMethod:
    id: str
    label: str
    fields: list[FieldSpec]
    preferred: bool = False
    short_lived: bool = False
    notes: str = ""
    available: bool = True        # False when the method needs host-side setup (e.g. managed identity)


@dataclass
class ModuleSpec:
    id: str
    name: str
    description: str
    permissions: list[str]
    status: str = "implemented"   # implemented | planned
    opt_in: str = ""              # "" | anonymous_verification | data_inspection | active_external
    opt_in_reason: str = ""


@dataclass
class Identity:
    account_ref: str                 # canonical account / subscription / project / tenancy id
    principal: str                   # caller ARN / object id / service account
    details: dict = field(default_factory=dict)
    warnings: list[str] = field(default_factory=list)


class AuthError(Exception):
    """Credentials rejected or unusable. Message must never contain secret material."""


class PermissionDenied(Exception):
    pass


class CancelledError(Exception):
    pass


class TokenBucket:
    def __init__(self, rate: float, burst: int | None = None):
        self.rate = max(rate, 0.1)
        self.capacity = burst or max(1, int(rate))
        self.tokens = float(self.capacity)
        self.ts = time.monotonic()
        self.lock = threading.Lock()

    def take(self) -> None:
        while True:
            with self.lock:
                now = time.monotonic()
                self.tokens = min(self.capacity, self.tokens + (now - self.ts) * self.rate)
                self.ts = now
                if self.tokens >= 1:
                    self.tokens -= 1
                    return
                wait = (1 - self.tokens) / self.rate
            time.sleep(wait)


class ScanContext:
    """Everything a module needs from the engine; thread-safe."""

    def __init__(self, *, assessment_id: str, account_ref: str, options: dict, scope_flags: dict,
                 resource_filter: Callable[[str, str], bool], rate: float, max_concurrency: int,
                 emit: Callable[[str, str], None] | None = None,
                 is_cancelled: Callable[[], bool] | None = None):
        self.assessment_id = assessment_id
        self.account_ref = account_ref
        self.options = options
        self.scope_flags = scope_flags
        self._filter = resource_filter
        self.bucket = TokenBucket(rate)
        self.max_concurrency = max(1, max_concurrency)
        self._emit = emit or (lambda lvl, msg: None)
        self._cancelled = is_cancelled or (lambda: False)
        self.lock = threading.Lock()
        self.assets: list[AssetRecord] = []
        self.findings: list[FindingDraft] = []
        self.coverage: list[tuple[str, str, str, str]] = []
        self.counters = {"resources": 0, "checks": 0, "errors": 0}
        self.current: str = ""
        self._tl = threading.local()   # per-thread stack of open evaluate() blocks

    # --- engine hooks
    def in_scope(self, resource_type: str, name: str) -> bool:
        return self._filter(resource_type, name)

    def event(self, level: str, msg: str) -> None:
        self._emit(level, msg)

    def check_cancel(self) -> None:
        if self._cancelled():
            raise CancelledError()

    def throttle(self) -> None:
        self.bucket.take()

    def add_asset(self, a: AssetRecord) -> None:
        with self.lock:
            self.assets.append(a)
            self.counters["resources"] += 1

    def add_finding(self, f: FindingDraft) -> None:
        with self.lock:
            self.findings.append(f)
        for ev in getattr(self._tl, "stack", ()):
            if f.resource_id == ev["rid"]:
                ev["fired"].add(f.check_id)

    def record(self, check_id: str, resource_id: str, outcome: str, message: str = "") -> None:
        with self.lock:
            self.coverage.append((check_id, resource_id, outcome, message))
            self.counters["checks"] += 1
            if outcome == "error":
                self.counters["errors"] += 1
        for ev in getattr(self._tl, "stack", ()):
            if outcome in ("error", "skipped"):
                ev["tainted"] = True       # something this block needed could not be read
            elif resource_id == ev["rid"]:
                ev["fired"].add(check_id)  # the check reported for itself

    @contextmanager
    def evaluate(self, resource_id: str, *check_ids: str):
        """Mark a block that runs ``check_ids`` against one resource.

        When the block ends normally, every listed check that neither raised a
        finding nor recorded its own outcome for the resource is recorded as a
        pass, so a finding fixed since the last run is closed instead of
        staying open forever. If anything in the block (on this thread) could
        not be read, no pass is recorded: an unreadable resource is never
        reported as fixed.
        """
        stack = getattr(self._tl, "stack", None)
        if stack is None:
            stack = self._tl.stack = []
        ev = {"rid": resource_id, "fired": set(), "tainted": False}
        stack.append(ev)
        try:
            yield
        finally:
            stack.pop()
        if not ev["tainted"]:
            for c in check_ids:
                if c not in ev["fired"]:
                    self.record(c, resource_id, "pass")
        elif stack:
            stack[-1]["tainted"] = True

    def set_current(self, resource: str) -> None:
        self.current = resource

    def drain(self) -> tuple[list[AssetRecord], list[FindingDraft], list[tuple[str, str, str, str]]]:
        with self.lock:
            a, f, c = self.assets, self.findings, self.coverage
            self.assets, self.findings, self.coverage = [], [], []
        return a, f, c


class ProviderSession(ABC):
    """Authenticated handle; holds SDK clients. Lives only inside a worker."""

    @abstractmethod
    def close(self) -> None: ...


class ProviderPlugin(ABC):
    id: str = ""
    name: str = ""
    tier: int = 1
    status: str = "implemented"     # implemented | partial | planned
    summary: str = ""

    @abstractmethod
    def auth_methods(self) -> list[AuthMethod]: ...

    @abstractmethod
    def modules(self) -> list[ModuleSpec]: ...

    def module(self, module_id: str) -> ModuleSpec:
        for m in self.modules():
            if m.id == module_id:
                return m
        raise KeyError(module_id)

    def public_fields(self, auth_method: str) -> list[str]:
        """Non-secret fields that may be stored in clear (ids, regions)."""
        for m in self.auth_methods():
            if m.id == auth_method:
                return [f.name for f in m.fields if not f.secret]
        raise KeyError(auth_method)

    def mask_hints(self, auth_method: str, values: dict) -> dict:
        from ..security.redact import mask
        hints = {}
        for m in self.auth_methods():
            if m.id != auth_method:
                continue
            for f in m.fields:
                v = values.get(f.name)
                if not v:
                    continue
                hints[f.name] = mask(str(v)) if f.secret else str(v)
        return hints

    @abstractmethod
    def connect(self, auth_method: str, values: dict) -> ProviderSession:
        """Build an authenticated session. Must not log or persist ``values``."""

    @abstractmethod
    def verify(self, session: ProviderSession) -> Identity:
        """Prove the credentials work (identity call). Raise AuthError if not."""

    def check_permissions(self, session: ProviderSession, module_ids: list[str]) -> dict:
        """Best-effort probe of required read permissions per module."""
        return {mid: {"status": "unknown", "detail": "not probed"} for mid in module_ids}

    @abstractmethod
    def permission_template(self, module_ids: list[str]) -> dict:
        """Least-privilege, read-only policy document(s) for the selected modules."""

    @abstractmethod
    def run_module(self, session: ProviderSession, module_id: str, ctx: ScanContext) -> None:
        """Enumerate + assess; report through ctx.add_asset / add_finding / record."""

    def describe(self) -> dict[str, Any]:
        return {
            "id": self.id, "name": self.name, "tier": self.tier, "status": self.status, "summary": self.summary,
            "auth_methods": [
                {"id": a.id, "label": a.label, "preferred": a.preferred, "short_lived": a.short_lived,
                 "notes": a.notes, "available": a.available,
                 "fields": [f.__dict__ for f in a.fields]} for a in self.auth_methods()],
            "modules": [m.__dict__ for m in self.modules()],
        }


def run_parallel(ctx: ScanContext, items: Iterable[Any], fn: Callable[[Any], None]) -> None:
    """Run fn over items with the context's concurrency cap; errors are recorded, not raised."""
    from concurrent.futures import ThreadPoolExecutor, as_completed
    items = list(items)
    with ThreadPoolExecutor(max_workers=min(ctx.max_concurrency, max(1, len(items)))) as ex:
        futs = {ex.submit(fn, it): it for it in items}
        for fut in as_completed(futs):
            exc = fut.exception()
            if isinstance(exc, CancelledError):
                raise exc
            if exc is not None:
                ctx.event("error", f"unexpected error processing {futs[fut]!r}: {type(exc).__name__}")
