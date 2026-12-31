"""Deterministic generator and runner for 10,000 valid/pathological Python snippets."""
from __future__ import annotations

import json
import random
import sys
import tempfile
import time
from pathlib import Path

from cedjscan.result_models import ScanResult
from cedjscan.scanner import scan_python_file

FUZZ_CASES = 10_000
SEED = 20261231


def _snippet(index: int, rng: random.Random) -> str:
    name = f"entry_{index}"
    kind = index % 12
    if kind == 0:
        return f"{name} = ({index}, {index + 1}, {index + 2})"
    if kind == 1:
        return f"{name} = [value * {index % 7} for value in range({index % 13})]"
    if kind == 2:
        return f"{name} = f'entry-{index}-{{{index} % 11}}'"
    if kind == 3:
        depth = 1 + (index % 24)
        expression = "value"
        for _ in range(depth):
            expression = f"wrap({expression})"
        return f"{name} = {expression}"
    if kind == 4:
        depth = 1 + (index % 36)
        return f"{name} = {'[' * depth}{index}{']' * depth}"
    if kind == 5:
        depth = 1 + (index % 36)
        return f"{name} = {'(' * depth}{index}{')' * depth}"
    if kind == 6:
        payload = "x" * (2048 if index % 120 == 6 else 32)
        return f"{name} = {payload!r}"
    if kind == 7:
        payload = rng.choice(("é漢字🙂", chr(0), chr(10), chr(9), "quote'"))
        return f"{name} = {payload!r}"
    if kind == 8:
        literal = rng.choice(("None", "True", "False", str(index), repr(f"v-{index}")))
        return f"{name} = dict(key={literal}, value=[{index}, {index + 1}])"
    if kind == 9:
        return f"{name} = lambda item: (item or {index})"
    if kind == 10:
        return f"{name} = {{'key': [{index}, {{'nested': ({index + 1},)}}]}}"
    return f"{name} = str(({index} ** 2) % 97)  # fuzz seed {SEED}"


def generate_corpus(root: Path) -> int:
    rng = random.Random(SEED)
    entries_per_file = 100
    files_count = FUZZ_CASES // entries_per_file
    for file_index in range(files_count):
        lines = [
            "from flask import request, Response",
            "import html",
            "import requests",
            "cursor = None",
        ]
        for offset in range(entries_per_file):
            index = file_index * entries_per_file + offset
            lines.append(_snippet(index, rng))
        if file_index == 0:
            lines.extend(
                [
                    "ssrf_probe = requests.get(request.args.get('url'))",
                    "sql_probe = cursor.execute('SELECT * FROM t WHERE id=' + request.args.get('id'))",
                    "xss_probe = Response(request.args.get('html'))",
                    "safe_probe = Response(html.escape(request.args.get('safe')))",
                ]
            )
        (root / f"module_{file_index:03d}.py").write_text(
            "\n".join(lines) + "\n", encoding="utf-8"
        )

    (root / "malformed_input.py").write_text(
        "def deliberately_broken(:\n    return 1\n", encoding="utf-8"
    )
    return files_count * entries_per_file


def run_fuzz() -> dict[str, int | float]:
    started = time.perf_counter()
    with tempfile.TemporaryDirectory(prefix="cedjscan-fuzz-") as temporary:
        root = Path(temporary)
        entries = generate_corpus(root)
        result = ScanResult()
        max_file_seconds = 0.0
        files = sorted(root.glob("*.py"))
        for path in files:
            file_started = time.perf_counter()
            scan_python_file(path, result)
            max_file_seconds = max(max_file_seconds, time.perf_counter() - file_started)
        elapsed = time.perf_counter() - started
        parse_errors = sum(finding.rule == "PARSE-001" for finding in result.findings)
        report: dict[str, int | float] = {
            "seed": SEED,
            "entries": entries,
            "files": len(files),
            "parse_errors": parse_errors,
            "max_file_seconds": round(max_file_seconds, 4),
            "elapsed_seconds": round(elapsed, 4),
            "findings": len(result.findings),
        }
        if entries != FUZZ_CASES or parse_errors != 1 or max_file_seconds >= 5:
            raise RuntimeError(f"Échec du fuzzing déterministe : {report}")
        return report


def main() -> int:
    if len(sys.argv) != 2 or sys.argv[1] != "--run":
        print("Usage: python tests/fuzz_smoke.py --run", file=sys.stderr)
        return 2
    print(json.dumps(run_fuzz(), ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
