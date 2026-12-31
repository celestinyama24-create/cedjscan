"""CI performance gate for a reproducible 100,000-line source project."""
from __future__ import annotations

import argparse
import json
import tempfile
import time
from statistics import median
from pathlib import Path

from cedjscan.scanner import scan_directory

EXPECTED_LINES = 100_000
ABSOLUTE_LIMIT_SECONDS = 30.0
FILES = 100
LINES_PER_FILE = EXPECTED_LINES // FILES


def generate_project(root: Path) -> int:
    root.mkdir(parents=True, exist_ok=True)
    written = 0
    for file_index in range(FILES):
        path = root / f"module_{file_index:03}.py"
        with path.open("w", encoding="utf-8", newline="\n") as stream:
            for line_index in range(LINES_PER_FILE):
                stream.write(f"value_{file_index:03}_{line_index:04} = 1\n")
                written += 1
    return written


def run_benchmark(baseline_path: Path | None, output_path: Path) -> dict[str, object]:
    with tempfile.TemporaryDirectory(prefix="cedjscan-scale-") as temporary:
        project = Path(temporary) / "project"
        line_count = generate_project(project)
        samples: list[float] = []
        result = None
        for _ in range(3):
            started = time.perf_counter()
            result = scan_directory(project, use_cache=False, workers=4)
            samples.append(time.perf_counter() - started)
        elapsed = median(samples)

    baseline_seconds: float | None = None
    if baseline_path is not None and baseline_path.is_file():
        baseline_data = json.loads(baseline_path.read_text(encoding="utf-8"))
        recorded_baseline = baseline_data.get("baseline_seconds")
        if recorded_baseline is not None:
            baseline_seconds = float(recorded_baseline)

    regression_limit = (
        round(baseline_seconds * 1.20, 3)
        if baseline_seconds is not None
        else None
    )
    report: dict[str, object] = {
        "lines": line_count,
        "files": FILES,
        "workers": 4,
        "elapsed_seconds": round(elapsed, 3),
        "sample_seconds": [round(sample, 3) for sample in samples],
        "sample_count": len(samples),
        "lines_per_second": round(line_count / elapsed, 1) if elapsed else 0,
        "findings": len(result.findings) if result is not None else 0,
        "absolute_limit_seconds": ABSOLUTE_LIMIT_SECONDS,
        "baseline_seconds": baseline_seconds,
        "regression_limit_seconds": regression_limit,
        "passed": (
            line_count == EXPECTED_LINES
            and elapsed < ABSOLUTE_LIMIT_SECONDS
            and (
                regression_limit is None
                or elapsed <= regression_limit
            )
        ),
    }
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(
        json.dumps(report, indent=2, ensure_ascii=False) + "\n",
        encoding="utf-8",
    )
    print(json.dumps(report, indent=2, ensure_ascii=False))
    return report


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument(
        "--baseline",
        type=Path,
        default=Path("tests/fixtures/performance_baseline.json"),
    )
    parser.add_argument(
        "--output",
        type=Path,
        default=Path("artifacts/scale-benchmark.json"),
    )
    args = parser.parse_args()
    report = run_benchmark(args.baseline, args.output)
    return 0 if report["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
