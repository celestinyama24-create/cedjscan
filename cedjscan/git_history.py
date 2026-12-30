"""Optional, bounded scanning of added lines in local Git history."""
from __future__ import annotations

import re
import subprocess
import threading
from pathlib import Path

from .result_models import ScanResult
from .secret_detection import scan_secret_line


class GitHistoryScanError(RuntimeError):
    """Raised when the requested local Git history cannot be scanned safely."""


HUNK_START = re.compile(r"^@@ -\d+(?:,\d+)? \+(\d+)(?:,\d+)? @@")


def scan_git_history(root: Path, result: ScanResult) -> int:
    """Scan up to 500 commits and 8 MiB of added diff text without exposing values."""
    root = Path(root)
    command = [
        "git", "-C", str(root), "log", "--all", "--patch", "--max-count=500",
        "--format=", "--no-ext-diff", "--no-color", "--unified=0", "--",
    ]
    chunks: list[bytes] = []
    output_size = 0
    exceeded_limit = threading.Event()
    try:
        process = subprocess.Popen(
            command, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL
        )
    except OSError as exc:
        raise GitHistoryScanError(
            "Impossible de lire l'historique Git (commande absente ou dépôt inaccessible)."
        ) from exc

    def collect_output() -> None:
        nonlocal output_size
        assert process.stdout is not None
        while True:
            chunk = process.stdout.read(64 * 1024)
            if not chunk:
                return
            output_size += len(chunk)
            if output_size > 8 * 1024 * 1024:
                exceeded_limit.set()
                process.kill()
                return
            chunks.append(chunk)

    reader = threading.Thread(target=collect_output, daemon=True)
    reader.start()
    try:
        process.wait(timeout=30)
    except subprocess.TimeoutExpired as exc:
        process.kill()
        process.wait()
        reader.join()
        raise GitHistoryScanError(
            "Analyse de l'historique Git interrompue après 30 secondes."
        ) from exc
    reader.join()
    if process.stdout is not None:
        process.stdout.close()
    if exceeded_limit.is_set():
        raise GitHistoryScanError("Historique trop volumineux : limite de 8 Mio dépassée.")
    if process.returncode != 0:
        raise GitHistoryScanError("Le chemin indiqué n'est pas un dépôt Git accessible.")
    output = b"".join(chunks).decode("utf-8", errors="replace")
    current_file = ""
    new_line = 0
    existing = {
        (finding.file, finding.line, finding.rule) for finding in result.findings
    }
    initial_count = len(result.findings)
    for line in output.splitlines():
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
