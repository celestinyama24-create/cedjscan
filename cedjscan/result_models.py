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
    confidence: str = "medium"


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
        confidence: str | None = None,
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
        from .rule_metadata import EXPERIMENTAL_RULES, confidence_for

        selected_confidence = confidence or confidence_for(rule, flow)
        if rule in EXPERIMENTAL_RULES and selected_confidence == "high":
            selected_confidence = "low"
        if selected_confidence not in {"low", "medium", "high"}:
            raise ValueError(f"Invalid confidence level: {selected_confidence}")
        self.findings.append(
            Finding(file, line, rule, severity, message, fix, flow, selected_confidence)
        )

    def filter_confidence(self, minimum: str) -> None:
        from .rule_metadata import meets_min_confidence

        if minimum not in {"low", "medium", "high"}:
            raise ValueError(f"Invalid minimum confidence: {minimum}")
        self.findings = [
            finding for finding in self.findings
            if meets_min_confidence(finding.confidence, minimum)
        ]

    @property
    def counts_by_severity(self) -> dict[str, int]:
        counts: dict[str, int] = {}
        for finding in self.findings:
            counts[finding.severity] = counts.get(finding.severity, 0) + 1
        return counts
