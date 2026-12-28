"""Modèles de résultats partagés par le moteur CEDJSCAN."""
from __future__ import annotations

from dataclasses import dataclass, field


DataflowStep = dict[str, str | int]


@dataclass
class Finding:
    file: str
    line: int
    rule: str
    severity: str
    message: str
    fix: str
    dataflow: list[DataflowStep] = field(default_factory=list)


@dataclass
class ScanResult:
    findings: list[Finding] = field(default_factory=list)

    def add(
        self,
        file: str,
        line: int,
        rule: str,
        severity: str,
        message: str,
        fix: str,
        dataflow: list[DataflowStep] | None = None,
    ) -> None:
        flow = dataflow or [
            {
                "kind": "source",
                "label": "Valeur ou configuration analysée dans le fichier.",
                "file": file,
                "line": max(line, 1),
            },
            {
                "kind": "sink",
                "label": rule,
                "file": file,
                "line": line,
            },
        ]
        self.findings.append(Finding(file, line, rule, severity, message, fix, flow))

    @property
    def counts_by_severity(self) -> dict[str, int]:
        counts: dict[str, int] = {}
        for finding in self.findings:
            counts[finding.severity] = counts.get(finding.severity, 0) + 1
        return counts
