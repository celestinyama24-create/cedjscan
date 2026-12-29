"""Confidence policy for CEDJSCAN findings.

Confidence describes certainty in the static evidence, not severity or business impact.
Experimental rules are forcibly capped at low confidence.
"""
from __future__ import annotations

from collections.abc import Mapping, Sequence

EXPERIMENTAL_RULES = frozenset({"IDOR-001", "DATA-001", "DB-001", "DB-002", "DB-003", "DB-004", "DB-005", "ANDROID-001", "ANDROID-002", "ANDROID-003", "ANDROID-004", "ANDROID-005"})

KNOWN_RULE_IDS = frozenset({
    "ANDROID-001", "ANDROID-002", "ANDROID-003", "ANDROID-004", "ANDROID-005",
    "ARCHIVE-001", "CFG-001", "CFG-002", "CFG-003",
    "CMD-001", "CMD-002", "CMD-003",
    "COOKIE-001", "COOKIE-002", "COOKIE-003", "COOKIE-004",
    "CRYPTO-001", "CRYPTO-002", "CSRF-001", "DATA-001", "DEP-001",
    "DESER-001", "DESER-002", "EVAL-001", "EVAL-002", "IDOR-001",
    "JWT-001", "JWT-002", "PARSE-001", "PATH-001", "REDIR-001",
    "SEC-001", "SEC-002", "SQLI-001", "SQLI-002", "SSRF-001",
    "TLS-001", "TLS-002", "TLS-003", "TMP-001",
    "UPLOAD-001", "UPLOAD-002", "UPLOAD-003",
    "XSS-001", "XSS-002", "XSS-003", "XSS-010", "XXE-001",
})

LOW_CONFIDENCE_RULES = frozenset({
    "IDOR-001",
    "DATA-001",
    "DB-001",
    "DB-002",
    "DB-003",
    "DB-004",
    "DB-005",
    "ANDROID-001",
    "ANDROID-002",
    "ANDROID-003",
    "ANDROID-004",
    "ANDROID-005",
    "CSRF-001",
    "PARSE-001",
    "UPLOAD-002",
    "UPLOAD-003",
})

ALWAYS_HIGH_CONFIDENCE_RULES = frozenset({
    "ARCHIVE-001",
    "DEP-001",
    "JWT-001",
    "JWT-002",
    "TLS-001",
    "TLS-002",
    "TLS-003",
    "XXE-001",
})

TAINT_HIGH_CONFIDENCE_RULES = frozenset({
    "CMD-001",
    "CMD-002",
    "CMD-003",
    "EVAL-001",
    "EVAL-002",
    "PATH-001",
    "SQLI-001",
    "SQLI-002",
    "SSRF-001",
    "XSS-001",
    "XSS-002",
    "XSS-003",
})

CONFIDENCE_ORDER = {"low": 0, "medium": 1, "high": 2}


def confidence_for(
    rule: str, dataflow: Sequence[Mapping[str, str | int]] | None = None
) -> str:
    """Return a conservative confidence label for one static finding."""
    if rule in EXPERIMENTAL_RULES or rule in LOW_CONFIDENCE_RULES:
        return "low"
    if rule in ALWAYS_HIGH_CONFIDENCE_RULES:
        return "high"
    if rule in TAINT_HIGH_CONFIDENCE_RULES and dataflow:
        source = str(dataflow[0].get("label", "")).lower()
        if any(token in source for token in ("request", "args", "form", "post", "body", "query", "param", "header")):
            return "high"
    return "medium"


def meets_min_confidence(confidence: str, minimum: str) -> bool:
    """Return whether a finding meets a low/medium/high output threshold."""
    return CONFIDENCE_ORDER.get(confidence, 0) >= CONFIDENCE_ORDER[minimum]
