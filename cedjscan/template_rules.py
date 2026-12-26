"""Règles statiques appliquées aux fichiers de templates."""
from __future__ import annotations

import re
from pathlib import Path
from typing import TYPE_CHECKING

from .rule_constants import SEV_INFO, SEV_MEDIUM

if TYPE_CHECKING:
    from .scanner import ScanResult


def scan_template_file(path: Path, result: ScanResult) -> None:
    """Détecte quelques motifs XSS simples dans les templates HTML."""
    finding_start = len(result.findings)
    try:
        content = path.read_text(encoding="utf-8-sig", errors="replace")
    except (OSError, UnicodeError, RecursionError, MemoryError):
        del result.findings[finding_start:]
        result.add(
            str(path), 0, "PARSE-001", SEV_INFO,
            "Template inaccessible ou impossible à analyser ; son contenu n'a pas été contrôlé.",
            "Vérifier les droits de lecture, l'encodage et la structure du fichier.",
        )
        return
    unsafe_template_patterns = (
        re.compile(r"\{\{.*\|\s*safe\b", re.IGNORECASE),
        re.compile(r"\{%[-+]?\s*filter\s+safe\s*[-+]?%\}", re.IGNORECASE),
        re.compile(r"\{%[-+]?\s*autoescape\s+false\s*[-+]?%\}", re.IGNORECASE),
    )
    for line_number, line in enumerate(content.splitlines(), start=1):
        if any(pattern.search(line) for pattern in unsafe_template_patterns):
            result.add(
                str(path), line_number, "XSS-010", SEV_MEDIUM,
                "Le template désactive l'échappement HTML ou marque explicitement un contenu comme sûr (XSS possible).",
                "Conserver l'auto-échappement et retirer |safe / le filtre safe, sauf pour du HTML de confiance assaini avec une bibliothèque adaptée.",
            )
