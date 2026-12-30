"""Optional, bounded scanning of added lines in local Git history."""
from __future__ import annotations

import re
import subprocess
from pathlib import Path

from .result_models import ScanResult
from .secret_detection import scan_secret_line


class GitHistoryScanError(RuntimeError):
    """Raised when the requested local Git history cannot be scanned safely."""


HUNK_START = re.compile(r"^@@ -\d+(?:,\d+)? \+(\d+)(?:,\d+)? @@")


def scan_git_history(root: Path, result: ScanResult) -> int:
    """Scan up to 500 commits and 8 MiB of added diff text without exposing values."""
    root = Path(root)
    try:
        completed = subprocess.run(
            [
                "git", "-C", str(root), "log", "--all", "--patch", "--max-count=500",
                "--format=", "--no-ext-diff", "--no-color", "--unified=0", "--",
            ],
            check=False,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=30,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise GitHistoryScanError(
            "Impossible de lire l'historique Git (commande absente ou délai dépassé)."
        ) from exc
    if completed.returncode != 0:
        raise GitHistoryScanError("Le chemin indiqué n'est pas un dépôt Git accessible.")
    if len(completed.stdout.encode("utf-8", errors="replace")) > 8 * 1024 * 1024:
        raise GitHistoryScanError("Historique trop volumineux : limite de 8 Mio dépassée.")

    current_file = ""
    new_line = 0
    existing = {
        (finding.file, finding.line, finding.rule) for finding in result.findings
    }
    initial_count = len(result.findings)
    for line in completed.stdout.splitlines():
        if line.startswith("+++ b/"):
            current_file = line[6:]
            continue
        hunk = HUNK_START.match(line)
        if hunk:
            new_line = int(hunk.group(1))
            continue
        if line.startswith("+") and not line.startswith("+++"):
            if current_file:
                scan_secret_line(
                    f"git-history:{current_file}", new_line, line[1:], result, existing
                )
            new_line += 1
        elif line.startswith(" ") and new_line:
            new_line += 1
    return len(result.findings) - initial_count
