"""Table-driven finding helper shared by the configuration-check modules.

Each provider module keeps a ``CHECKS`` table (check ID -> CheckSpec) with the
fixed text of a check, so the per-resource code only supplies what it saw.
The table is also what the documentation generator reads, so a check's title,
severity and remediation are written once.
"""
from __future__ import annotations

from dataclasses import dataclass, field

from .plugin import FindingDraft, ScanContext, Severity, Validation


@dataclass(frozen=True)
class CheckSpec:
    title: str
    severity: Severity
    validation: Validation
    category: str
    cwe: str
    impact: str
    remediation: str
    references: tuple[str, ...] = field(default_factory=tuple)


def emit(ctx: ScanContext, table: dict[str, CheckSpec], check_id: str, resource_id: str, resource_type: str,
         region: str, description: str, details: str = "", evidence: dict | None = None, *,
         severity: Severity | None = None, title: str | None = None, validation: Validation | None = None,
         dedup: str = "", reproduction: list[str] | None = None) -> None:
    spec = table[check_id]
    ctx.add_finding(FindingDraft(
        check_id=check_id, title=title or spec.title, severity=severity or spec.severity,
        validation=validation or spec.validation, resource_id=resource_id, resource_type=resource_type,
        region=region, category=spec.category, cwe=spec.cwe, description=description,
        technical_details=details, impact=spec.impact, remediation=spec.remediation,
        references=list(spec.references), evidence=evidence or {}, dedup_extra=dedup,
        reproduction=reproduction or []))


def passed(ctx: ScanContext, check_id: str, resource_id: str) -> None:
    ctx.record(check_id, resource_id, "pass")
