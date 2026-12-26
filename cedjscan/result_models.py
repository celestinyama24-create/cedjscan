"""Modèles de résultats partagés par le moteur CEDJSCAN."""
from __future__ import annotations

from dataclasses import dataclass, field


@dataclass
class Finding:
    file: str
    line: int
    rule: str
    severity: str
    message: str
    fix: str


@dataclass
class ScanResult:
    findings: list = field(default_factory=list)

    def add(self, file: str, line: int, rule: str, severity: str, message: str, fix: str) -> None:
        self.findings.append(Finding(file, line, rule, severity, message, fix))

    @property
    def counts_by_severity(self) -> dict:
        counts: dict = {}
        for finding in self.findings:
            counts[finding.severity] = counts.get(finding.severity, 0) + 1
        return counts
