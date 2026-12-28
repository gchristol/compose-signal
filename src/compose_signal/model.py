"""Stable report model. All diagnostic prose comes from fixed rule text."""
from __future__ import annotations
from dataclasses import asdict, dataclass, field
from typing import Any

MAX_FINDINGS = 1000
SEVERITIES = ("error", "warning", "info")


@dataclass(frozen=True)
class Finding:
    rule_id: str
    severity: str
    service_index: int | None
    line: int | None
    title: str
    detail: str
    suggestion: str
    reference: str
    related_service_index: int | None = None
    related_line: int | None = None


@dataclass
class Report:
    complete: bool = True
    service_count: int = 0
    findings: list[Finding] = field(default_factory=list)

    def summary(self) -> dict[str, int]:
        return {level: sum(f.severity == level for f in self.findings) for level in SEVERITIES}

    def ordered_findings(self) -> list[Finding]:
        return sorted(
            self.findings,
            key=lambda f: (SEVERITIES.index(f.severity), f.service_index or 0, f.line or 0, f.rule_id, f.related_service_index or 0),
        )

    def as_dict(self) -> dict[str, Any]:
        return {
            "schema_version": 1,
            "scope": "explicit-file-only",
            "complete": self.complete,
            "service_count": self.service_count,
            "summary": self.summary(),
            "findings": [asdict(f) for f in self.ordered_findings()],
        }

    def exit_code(self, fail_on: str = "error") -> int:
        if not self.complete:
            return 2
        if fail_on == "none":
            return 0
        threshold = SEVERITIES.index(fail_on)
        return int(any(SEVERITIES.index(f.severity) <= threshold for f in self.findings))
