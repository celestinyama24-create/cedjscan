"""CI gate for the deterministic 10,000-entry scanner fuzz corpus."""
from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path


def test_ten_thousand_random_and_pathological_entries_finish_under_five_seconds():
    script = Path(__file__).with_name("fuzz_smoke.py")
    completed = subprocess.run(
        [sys.executable, str(script), "--run"],
        check=False,
        capture_output=True,
        text=True,
        timeout=30,
    )
    assert completed.returncode == 0, completed.stdout + completed.stderr
    report = json.loads(completed.stdout.strip().splitlines()[-1])
    assert report["entries"] == 10_000
    assert report["files"] == 101
    assert report["parse_errors"] == 1
    assert report["max_file_seconds"] < 5
