"""Détection textuelle conservatrice des jetons et secrets à forte entropie."""
from __future__ import annotations

import math
import re
from pathlib import Path

from .result_models import ScanResult
from .rule_constants import SEV_CRITICAL

PROVIDER_PATTERNS = (
    re.compile(r"(?<![A-Za-z0-9_])\d{8,12}:[A-Za-z0-9_-]{30,}(?![A-Za-z0-9_-])"),
    re.compile(r"(?<![A-Za-z0-9_])(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{20,}(?![A-Za-z0-9_])"),
    re.compile(r"(?<![A-Za-z0-9_])gh[pousr]_[A-Za-z0-9]{30,}(?![A-Za-z0-9_])"),
    re.compile(r"(?<![A-Za-z0-9_])github_pat_[A-Za-z0-9_]{40,}(?![A-Za-z0-9_])"),
    re.compile(r"(?<![A-Za-z0-9_-])eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}(?![A-Za-z0-9_-])"),
)
ASSIGNMENT = re.compile(
    r"(?i)[A-Za-z0-9_-]*(?:secret|token|credential|password|passwd|api[_-]?key|private[_-]?key|signing[_-]?key)[A-Za-z0-9_-]*"
    r"[A-Za-z0-9_-]*\s*[:=]\s*['\"](?P<value>[^'\"]{32,})['\"]"
)
PLACEHOLDER = re.compile(
    r"(?i)^(?:your[_ -].*|change[_ -]?me|changeme|replace[_ -].*|placeholder|example|"
    r"dummy(?:[_ -].*)?|fake(?:[_ -].*)?|sample(?:[_ -].*)?|example(?:[_ -].*)?|test(?:[_ -].*)?|<.*>|\$\{[^}]+\}|\$[A-Za-z_][A-Za-z0-9_]*)$"
)
SUPPORTED_SUFFIXES = {
    ".py", ".dart", ".sql", ".json", ".yaml", ".yml", ".toml", ".ini",
    ".cfg", ".conf", ".properties", ".sh", ".env",
}


def shannon_entropy(value: str) -> float:
    """Calculate Shannon entropy in bits per character."""
    if not value:
        return 0.0
    length = len(value)
    return -sum(
        (count / length) * math.log2(count / length)
        for count in (value.count(char) for char in set(value))
    )


def _usable_candidate(value: str) -> bool:
    candidate = value.strip()
    if len(candidate) < 32 or PLACEHOLDER.fullmatch(candidate):
        return False
    if candidate.lower().startswith(("http://", "https://", "file://")):
        return False
    if len(set(candidate)) < 8:
        return False
    return shannon_entropy(candidate) >= 3.5


def scan_secret_line(
    file_name: str, line_number: int, line: str, result: ScanResult,
    existing: set[tuple[str, int, str]] | None = None,
) -> None:
    """Inspect one line without retaining or displaying a candidate value."""
    provider_match = any(pattern.search(line) for pattern in PROVIDER_PATTERNS)
    assignment = ASSIGNMENT.search(line)
    entropy_match = bool(assignment and _usable_candidate(assignment.group("value")))
    if not provider_match and not entropy_match:
        return
    key = (file_name, line_number, "SEC-001")
    known = existing if existing is not None else {
        (finding.file, finding.line, finding.rule) for finding in result.findings
    }
    if key in known:
        return
    result.add(
        file_name, line_number, "SEC-001", SEV_CRITICAL,
        "Jeton de fournisseur ou valeur à forte entropie potentiellement codé en dur ; la valeur n'est pas reproduite.",
        "Révoquer le jeton s'il a été exposé, le retirer du dépôt et le charger depuis un gestionnaire de secrets ou une variable d'environnement.",
        confidence="medium",
    )
    known.add(key)


def scan_secret_text_file(path: Path, result: ScanResult) -> None:
    """Detect recognizable provider tokens and high-entropy secret assignments."""
    if path.suffix.lower() not in SUPPORTED_SUFFIXES and not path.name.startswith(".env"):
        return
    try:
        lines = path.read_text(encoding="utf-8-sig", errors="replace").splitlines()
    except (OSError, UnicodeError, RecursionError, MemoryError):
        return
    existing = {
        (finding.file, finding.line, finding.rule) for finding in result.findings
    }
    for line_number, line in enumerate(lines, start=1):
        scan_secret_line(str(path), line_number, line, result, existing)
