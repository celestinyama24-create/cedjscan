"""Tests for deterministic per-file scan caching and summary invalidation."""
from __future__ import annotations

import ast
import time
from dataclasses import asdict
from pathlib import Path

from cedjscan import scan_pipeline
from cedjscan.result_models import Finding
from cedjscan.scan_cache import (
    ScanCache,
    default_scan_cache_dir,
    file_fingerprint,
    findings_from_cache,
    findings_to_cache,
)
from cedjscan.scanner import scan_directory


class _SummaryVisitor(ast.NodeVisitor):
    def __init__(self, filename, result, external=None):
        self.filename = filename
        self.result = result
        self.external = external or {}
        self.function_taint_summaries = {}

    def visit_FunctionDef(self, node):
        self.function_taint_summaries[node.name] = [{
            "index": len(node.args.args),
            "name": "input",
            "path_findings": [
                Finding(self.filename, node.lineno, "CACHE-TEST", "High", "summary finding", "safe fix")
            ],
            "sql_findings": [],
        }]
        self.generic_visit(node)

    def visit_Call(self, node):
        if self.filename.endswith("consumer.py") and self.external.get(("provider", "run")):
            summary_finding = self.external[("provider", "run")][0]["path_findings"][0]
            self.result.add(
                self.filename, node.lineno, summary_finding.rule,
                summary_finding.severity, summary_finding.message, summary_finding.fix,
            )
        self.generic_visit(node)


def _finding_data(result):
    return [asdict(item) for item in result.findings]


def test_unchanged_project_reuses_python_findings_and_nested_summaries(tmp_path, monkeypatch):
    project = tmp_path / "project"
    project.mkdir()
    provider = project / "provider.py"
    consumer = project / "consumer.py"
    provider.write_text("def run(value):\n    return value\n", encoding="utf-8")
    consumer.write_text("from provider import run\n\ndef view():\n    return run('x')\n", encoding="utf-8")
    cache_dir = tmp_path / "cache"

    first = scan_pipeline.scan_directory(project, _SummaryVisitor, cache_dir=cache_dir)
    assert any(item.rule == "CACHE-TEST" for item in first.findings)

    original = scan_pipeline.scan_python_file
    calls = []

    def spy(*args, **kwargs):
        calls.append(Path(args[0]).name)
        return original(*args, **kwargs)

    monkeypatch.setattr(scan_pipeline, "scan_python_file", spy)
    second = scan_pipeline.scan_directory(project, _SummaryVisitor, cache_dir=cache_dir)

    assert calls == []
    assert _finding_data(second) == _finding_data(first)


def test_changed_imported_summary_invalidates_only_dependent_file(tmp_path, monkeypatch):
    project = tmp_path / "project"
    project.mkdir()
    provider = project / "provider.py"
    consumer = project / "consumer.py"
    provider.write_text("def run(value):\n    return value\n", encoding="utf-8")
    consumer.write_text("from provider import run\n\ndef view():\n    return run('x')\n", encoding="utf-8")
    cache_dir = tmp_path / "cache"

    scan_pipeline.scan_directory(project, _SummaryVisitor, cache_dir=cache_dir)
    original = scan_pipeline.scan_python_file
    calls = []

    def spy(*args, **kwargs):
        calls.append(Path(args[0]).name)
        return original(*args, **kwargs)

    monkeypatch.setattr(scan_pipeline, "scan_python_file", spy)
    provider.write_text(
        "def run(value, context):\n    return value + context\n",
        encoding="utf-8",
    )
    scan_pipeline.scan_directory(project, _SummaryVisitor, cache_dir=cache_dir)

    assert set(calls) == {"provider.py", "consumer.py"}


def test_non_python_file_findings_are_cached_too(tmp_path, monkeypatch):
    project = tmp_path / "project"
    project.mkdir()
    env_file = project / ".env"
    env_file.write_text("API_KEY=Z9x7W5v3U1q8R6t4Y2p0A9b7C5d3E1f8\n", encoding="utf-8")
    cache_dir = tmp_path / "cache"
    first = scan_directory(project, cache_dir=cache_dir)
    assert any(item.rule == "SEC-001" for item in first.findings)

    def unexpected(*args, **kwargs):
        raise AssertionError("a warm per-file cache hit should skip file scanners")

    monkeypatch.setattr("cedjscan.scan_pipeline.scan_config_file", unexpected)
    monkeypatch.setattr("cedjscan.scan_pipeline.scan_secret_text_file", unexpected)
    second = scan_directory(project, cache_dir=cache_dir)
    assert _finding_data(second) == _finding_data(first)


def test_corrupt_cache_entry_is_recomputed(tmp_path, monkeypatch):
    project = tmp_path / "project"
    project.mkdir()
    source = project / "app.py"
    source.write_text("def view():\n    return 1\n", encoding="utf-8")
    cache_dir = tmp_path / "cache"
    scan_directory(project, cache_dir=cache_dir)
    cache = ScanCache(project, cache_dir)
    entry = cache.directory / next(cache.directory.glob("*.json")).name
    entry.write_text("not-json", encoding="utf-8")

    calls = []
    original = scan_pipeline.scan_python_file

    def spy(*args, **kwargs):
        calls.append(Path(args[0]).name)
        return original(*args, **kwargs)

    monkeypatch.setattr(scan_pipeline, "scan_python_file", spy)
    scan_directory(project, cache_dir=cache_dir)
    assert calls == ["app.py"]


def test_cache_fingerprint_changes_when_file_bytes_change(tmp_path):
    source = tmp_path / "app.py"
    source.write_text("value = 1\n", encoding="utf-8")
    first = file_fingerprint(source)
    source.write_text("value = 2\n", encoding="utf-8")
    assert first != file_fingerprint(source)


def test_finding_cache_round_trip_preserves_dataflow_and_confidence():
    finding = Finding(
        "app.py", 12, "SQLI-001", "High", "unsafe query", "use parameters",
        dataflow=[{"kind": "source", "label": "request", "file": "app.py", "line": 2}],
        confidence="high",
    )
    restored = findings_from_cache(findings_to_cache([finding]))
    assert restored == [finding]


def test_warm_scan_is_less_than_ten_percent_of_cold_scan_time(tmp_path):
    project = tmp_path / "large-project"
    project.mkdir()
    source = (
        "from flask import request\n"
        "def endpoint():\n"
        "    value = request.args.get('value')\n"
        "    result = value\n"
        "    return result\n\n"
    )
    for index in range(100):
        (project / f"module_{index:03}.py").write_text(source * 30, encoding="utf-8")
    cache_dir = tmp_path / "cache"

    started = time.perf_counter()
    scan_directory(project, cache_dir=cache_dir)
    cold_duration = time.perf_counter() - started

    started = time.perf_counter()
    scan_directory(project, cache_dir=cache_dir)
    warm_duration = time.perf_counter() - started

    assert warm_duration < cold_duration * 0.10, (
        f"warm scan took {warm_duration:.4f}s vs cold scan {cold_duration:.4f}s"
    )


def test_scan_cache_default_directories_and_project_path_fallback(monkeypatch, tmp_path):
    monkeypatch.setenv("CEDJSCAN_SCAN_CACHE_DIR", str(tmp_path / "override"))
    assert default_scan_cache_dir() == tmp_path / "override"
    project = tmp_path / "project-default"
    project.mkdir()
    assert ScanCache(project).directory.parent == tmp_path / "override"
    monkeypatch.delenv("CEDJSCAN_SCAN_CACHE_DIR", raising=False)
    monkeypatch.setenv("LOCALAPPDATA", str(tmp_path / "local"))
    assert default_scan_cache_dir(system="nt") == tmp_path / "local" / "CEDJSCAN" / "cache" / "scans"
    monkeypatch.setenv("XDG_CACHE_HOME", str(tmp_path / "xdg"))
    assert default_scan_cache_dir(system="posix") == tmp_path / "xdg" / "cedjscan" / "scans"

    project = tmp_path / "project"
    project.mkdir()
    cache = ScanCache(project, tmp_path / "cache")
    assert cache.key_for(tmp_path.parent / "outside.py", project) == "outside.py"
    assert cache.contains_path(cache.directory / "entry.json")
    assert not cache.contains_path(tmp_path / "outside.json")


def test_scan_cache_rejects_invalid_findings_and_wrong_fingerprints(tmp_path):
    assert file_fingerprint(tmp_path / "missing.py") is None
    assert findings_from_cache("not-a-list") is None
    assert findings_from_cache([{}]) is None

    finding = Finding("app.py", 1, "SQLI-001", "High", "message", "fix")
    invalid_confidence = findings_to_cache([finding])
    invalid_confidence[0]["confidence"] = "unknown"
    assert findings_from_cache(invalid_confidence) is None

    invalid_flow = findings_to_cache([finding])
    invalid_flow[0]["dataflow"] = [{"kind": "source"}]
    assert findings_from_cache(invalid_flow) is None

    cache = ScanCache(tmp_path, tmp_path / "cache")
    cache.store("app.py", "abc", {"findings": []})
    assert cache.load("app.py", "different-fingerprint") is None


def test_scan_cache_store_failure_is_non_fatal_and_cleans_temporary_file(tmp_path, monkeypatch):
    cache = ScanCache(tmp_path / "project", tmp_path / "cache")

    def fail_replace(self, target):
        raise OSError("disk is read-only")

    monkeypatch.setattr(Path, "replace", fail_replace)
    cache.store("app.py", "abc", {"findings": []})
    assert list(cache.directory.glob("*.tmp")) == []
