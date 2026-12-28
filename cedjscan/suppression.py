"""Line-level suppression comments with mandatory reasons."""
from __future__ import annotations

import io
import re
import tokenize
from dataclasses import dataclass

from .result_models import ScanResult
from .rule_metadata import KNOWN_RULE_IDS

_DIRECTIVE = re.compile(
    r"^#\s*cedjscan\s*:\s*ignore\[([A-Z]{2,8}-\d{3})\](?:\s+(.*?))?\s*$",
    re.IGNORECASE,
)


class SuppressionError(ValueError):
    """Raised for malformed, unknown or stale suppression directives."""


@dataclass(frozen=True)
class SuppressionDirective:
    rule: str
    target_line: int
    comment_line: int
    reason: str


def _next_code_line(lines: list[str], comment_line: int) -> int | None:
    for index in range(comment_line, len(lines)):
        candidate = lines[index].strip()
        if candidate and not candidate.startswith("#"):
            return index + 1
    return None


def parse_suppression_directives(source: str, filename: str) -> list[SuppressionDirective]:
    """Parse inline and immediately-preceding ignore comments."""
    lines = source.splitlines()
    directives: list[SuppressionDirective] = []
    try:
        tokens = tokenize.generate_tokens(io.StringIO(source).readline)
        for token in tokens:
            if token.type != tokenize.COMMENT:
                continue
            comment = token.string.strip()
            match = _DIRECTIVE.match(comment)
            if not match:
                if comment.lower().startswith("# cedjscan:") and "ignore" in comment.lower():
                    raise SuppressionError(
                        f"{filename}:{token.start[0]}: directive cedjscan ignore mal formée."
                    )
                continue
            rule, reason = match.group(1).upper(), (match.group(2) or "").strip()
            if not reason:
                raise SuppressionError(
                    f"{filename}:{token.start[0]}: une raison est obligatoire pour ignore[{rule}]."
                )
            if rule not in KNOWN_RULE_IDS:
                raise SuppressionError(
                    f"{filename}:{token.start[0]}: identifiant de règle inconnu : {rule}."
                )
            comment_line, column = token.start
            has_code_before = bool(lines[comment_line - 1][:column].strip())
            target_line = comment_line if has_code_before else _next_code_line(lines, comment_line)
            if target_line is None:
                raise SuppressionError(
                    f"{filename}:{comment_line}: la directive ignore[{rule}] ne cible aucune ligne."
                )
            directives.append(SuppressionDirective(rule, target_line, comment_line, reason))
    except (tokenize.TokenError, IndentationError):
        # Le parseur Python signalera séparément PARSE-001 ; ne pas laisser
        # une directive dans un fichier mal formé interrompre les autres scans.
        return []
    return directives


def apply_suppressions(
    source: str, filename: str, result: ScanResult, finding_start: int = 0
) -> None:
    """Suppress exactly one matching finding for each valid directive."""
    for directive in parse_suppression_directives(source, filename):
        candidates = [
            index
            for index in range(finding_start, len(result.findings))
            if result.findings[index].file == filename
            and result.findings[index].rule == directive.rule
            and result.findings[index].line == directive.target_line
        ]
        if not candidates:
            raise SuppressionError(
                f"{filename}:{directive.comment_line}: ignore[{directive.rule}] ne correspond "
                f"à aucune alerte à la ligne {directive.target_line}."
            )
        del result.findings[candidates[0]]
