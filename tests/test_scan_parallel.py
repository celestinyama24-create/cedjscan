"""Deterministic process-parallel scan tests and four-worker benchmark."""
from __future__ import annotations

import time
from dataclasses import asdict

import pytest

from cedjscan.scanner import scan_directory


def _project_with_python_templates(tmp_path, files=24, lines=120):
    project = tmp_path / "project"
    project.mkdir()
    python_source = (
        "from flask import request\n"
        "def endpoint():\n"
        "    value = request.args.get('q')\n"
        "    return value\n\n"
    )
    template_line = "<section><p>{{ user.profile.display_name }}</p></section>\n"
    for index in range(files):
        (project / f"module_{index:03}.py").write_text(
            python_source * max(1, lines // 5), encoding="utf-8"
        )
        (project / f"page_{index:03}.html").write_text(
            template_line * lines, encoding="utf-8"
        )
    (project / "migrations").mkdir()
    (project / "migrations" / "001.sql").write_text(
        "CREATE TABLE users (id INTEGER PRIMARY KEY);\n", encoding="utf-8"
    )
    (project / "migrations" / "002.sql").write_text(
        "ALTER TABLE users ADD COLUMN display_name TEXT;\n", encoding="utf-8"
    )
    return project


def _serialized(result):
    return [asdict(item) for item in result.findings]


def test_parallel_and_sequential_scans_return_identical_ordered_findings(tmp_path):
    project = _project_with_python_templates(tmp_path, files=20, lines=80)
    sequential = scan_directory(
        project, cache_dir=tmp_path / "seq-cache", use_cache=False, workers=1
    )
    parallel = scan_directory(
        project, cache_dir=tmp_path / "parallel-cache", use_cache=False, workers=4
    )
    assert _serialized(parallel) == _serialized(sequential)


def test_parallel_scan_rejects_zero_workers(tmp_path):
    project = tmp_path / "project"
    project.mkdir()
    with pytest.raises(ValueError, match="workers"):
        scan_directory(project, workers=0)
    with pytest.raises(ValueError, match="workers"):
        scan_directory(project, workers=5)


def test_four_worker_scan_is_at_least_twice_as_fast_for_large_independent_files(tmp_path):
    project = tmp_path / "large-project"
    project.mkdir()
    # Python AST/taint analysis is CPU-bound; use many independent modules so
    # process startup is amortized and the benchmark exercises the real engine.
    safe_function_template = (
        "def endpoint_{index}(request, cursor):\n"
        "    user_value = request.args.get('name')\n"
        "    query = 'SELECT * FROM users WHERE name = %s'\n"
        "    cursor.execute(query, (user_value,))\n"
        "    return query\n\n"
    )
    vulnerable_function_template = (
        "def endpoint_vulnerable_{index}(request, cursor):\n"
        "    user_value = request.args.get('name')\n"
        "    query = 'SELECT * FROM users WHERE name = ' + user_value\n"
        "    cursor.execute(query)\n"
        "    return query\n\n"
    )
    for file_index in range(64):
        source = "".join(
            safe_function_template.format(index=file_index * 250 + item)
            for item in range(249)
        )
        source += vulnerable_function_template.format(index=file_index)
        (project / f"module_{file_index:03}.py").write_text(
            source, encoding="utf-8"
        )

    started = time.perf_counter()
    sequential = scan_directory(
        project, cache_dir=tmp_path / "seq-cache", use_cache=False, workers=1
    )
    sequential_duration = time.perf_counter() - started

    started = time.perf_counter()
    parallel = scan_directory(
        project, cache_dir=tmp_path / "parallel-cache", use_cache=False, workers=4
    )
    parallel_duration = time.perf_counter() - started

    assert _serialized(parallel) == _serialized(sequential)
    assert parallel_duration <= sequential_duration / 2, (
        f"four-worker scan took {parallel_duration:.2f}s; "
        f"sequential scan took {sequential_duration:.2f}s"
    )
