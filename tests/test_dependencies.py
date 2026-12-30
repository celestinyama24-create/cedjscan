"""Tests de l'audit OSV intégré et de son cache hors ligne."""
import json
import subprocess
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from secuscan.dependency_audit import (
    DependencyAuditBatchError,
    DependencyAuditError,
    _cache_path,
    _fetch_osv_vulnerabilities,
    _write_cache,
    default_cache_dir,
    find_locked_project_dirs,
    find_locked_project_files,
    find_requirement_files,
    scan_dependencies,
)

FLASK_0122 = {
    "id": "PYSEC-2018-66",
    "aliases": ["CVE-2018-1000656", "GHSA-562c-5r94-xh97"],
    "summary": "Flask before 0.12.3 can consume excessive memory when parsing incorrectly encoded JSON.",
    "affected": [{
        "package": {"name": "flask", "ecosystem": "PyPI"},
        "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "0.12.3"}]}],
    }],
}


def test_finds_requirements_files_and_skips_virtualenvs_and_caches(tmp_path):
    (tmp_path / "requirements.txt").write_text("flask==0.12.2\n", encoding="utf-8")
    nested = tmp_path / "api"
    nested.mkdir()
    (nested / "requirements-dev.txt").write_text("pytest==8.0.0\n", encoding="utf-8")
    for name in (".venv", ".cache", "node_modules"):
        hidden = tmp_path / name
        hidden.mkdir()
        (hidden / "requirements-hidden.txt").write_text("ignored==1.0\n", encoding="utf-8")

    found = find_requirement_files(tmp_path)
    assert {path.name for path in found} == {"requirements.txt", "requirements-dev.txt"}


def test_finds_pep751_lockfiles_with_standard_and_named_filenames(tmp_path):
    first = tmp_path / "standard"
    second = tmp_path / "named"
    first.mkdir()
    second.mkdir()
    (first / "pylock.toml").write_text('[[packages]]\nname = "flask"\nversion = "0.12.2"\n', encoding="utf-8")
    (second / "pylock.ci.toml").write_text('[[packages]]\nname = "requests"\nversion = "2.31.0"\n', encoding="utf-8")
    (tmp_path / ".venv").mkdir()
    (tmp_path / ".venv" / "pylock.toml").write_text("", encoding="utf-8")

    assert find_locked_project_dirs(tmp_path) == [first, second]
    assert find_locked_project_files(tmp_path) == [first / "pylock.toml", second / "pylock.ci.toml"]


def test_audits_flask_0122_and_reports_osv_advisory_and_fixed_version(tmp_path, monkeypatch):
    requirements = tmp_path / "requirements.txt"
    requirements.write_text("flask==0.12.2\n", encoding="utf-8")
    calls = []

    def fake_fetch(name, version, timeout=20):
        calls.append((name, version))
        return [FLASK_0122]

    monkeypatch.setattr("secuscan.dependency_audit._fetch_osv_vulnerabilities", fake_fetch)
    result = scan_dependencies(tmp_path, cache_dir=tmp_path / "cache")

    assert calls == [("flask", "0.12.2")]
    assert result.files_checked == result.files_total == 1
    assert result.packages_checked == result.packages_total == 1
    assert len(result.findings) == 1
    finding = result.findings[0]
    assert finding.rule == "DEP-001"
    assert "PYSEC-2018-66" in finding.message
    assert "CVE-2018-1000656" in finding.message
    assert "0.12.3" in finding.fix


def test_online_audit_populates_cache_then_offline_audit_reuses_it(tmp_path, monkeypatch):
    requirements = tmp_path / "requirements.txt"
    requirements.write_text("flask==0.12.2\n", encoding="utf-8")
    cache = tmp_path / "cache"
    calls = []

    def fake_fetch(name, version, timeout=20):
        calls.append((name, version))
        return [FLASK_0122]

    monkeypatch.setattr("secuscan.dependency_audit._fetch_osv_vulnerabilities", fake_fetch)
    first = scan_dependencies(tmp_path, cache_dir=cache)
    second = scan_dependencies(tmp_path, cache_dir=cache, offline=True)

    assert len(first.findings) == len(second.findings) == 1
    assert calls == [("flask", "0.12.2")]
    assert second.warnings == []


def test_offline_mode_uses_stale_cache_and_warns_clearly(tmp_path, monkeypatch):
    requirements = tmp_path / "requirements.txt"
    requirements.write_text("flask==0.12.2\n", encoding="utf-8")
    cache = tmp_path / "cache"
    path = _cache_path(cache / "osv", "flask", "0.12.2")
    _write_cache(path, [FLASK_0122])
    data = json.loads(path.read_text(encoding="utf-8"))
    data["fetched_at"] = (datetime.now(timezone.utc) - timedelta(days=9)).isoformat()
    path.write_text(json.dumps(data), encoding="utf-8")

    def unexpected_fetch(*args, **kwargs):
        raise AssertionError("offline mode must not access the network")

    monkeypatch.setattr("secuscan.dependency_audit._fetch_osv_vulnerabilities", unexpected_fetch)
    result = scan_dependencies(tmp_path, cache_dir=cache, offline=True)

    assert len(result.findings) == 1
    assert any("Cache OSV périmé" in warning for warning in result.warnings)


def test_offline_mode_without_cache_fails_instead_of_claiming_clean(tmp_path, monkeypatch):
    (tmp_path / "requirements.txt").write_text("flask==0.12.2\n", encoding="utf-8")
    with pytest.raises(DependencyAuditBatchError) as captured:
        scan_dependencies(tmp_path, cache_dir=tmp_path / "empty-cache", offline=True)

    assert captured.value.checked_count == 0
    assert captured.value.total_count == 1
    assert "osv-cache-miss" in captured.value.errors[0]


def test_stale_cache_is_used_with_warning_if_osv_is_unavailable(tmp_path, monkeypatch):
    (tmp_path / "requirements.txt").write_text("flask==0.12.2\n", encoding="utf-8")
    cache = tmp_path / "cache"
    path = _cache_path(cache / "osv", "flask", "0.12.2")
    _write_cache(path, [FLASK_0122])
    data = json.loads(path.read_text(encoding="utf-8"))
    data["fetched_at"] = (datetime.now(timezone.utc) - timedelta(days=9)).isoformat()
    path.write_text(json.dumps(data), encoding="utf-8")

    def unavailable(*args, **kwargs):
        raise DependencyAuditError("OSV indisponible")

    monkeypatch.setattr("secuscan.dependency_audit._fetch_osv_vulnerabilities", unavailable)
    result = scan_dependencies(tmp_path, cache_dir=cache)

    assert len(result.findings) == 1
    assert any("Base OSV inaccessible" in warning for warning in result.warnings)


def test_unpinned_requirements_are_reported_as_skipped(tmp_path, monkeypatch):
    (tmp_path / "requirements.txt").write_text(
        "flask>=0.12\nrequests~=2.0\nurllib3\n", encoding="utf-8"
    )

    def unexpected_fetch(*args, **kwargs):
        raise AssertionError("there are no exact versions to query")

    monkeypatch.setattr("secuscan.dependency_audit._fetch_osv_vulnerabilities", unexpected_fetch)
    result = scan_dependencies(tmp_path, cache_dir=tmp_path / "cache")

    assert result.findings == []
    assert any("3 dépendance(s) non épinglée(s)" in warning for warning in result.warnings)


def test_batch_error_preserves_successful_package_findings(tmp_path, monkeypatch):
    (tmp_path / "requirements-a.txt").write_text("flask==0.12.2\n", encoding="utf-8")
    (tmp_path / "requirements-b.txt").write_text("requests==2.0.0\n", encoding="utf-8")

    def fake_fetch(name, version, timeout=20):
        if name == "requests":
            raise DependencyAuditError("OSV indisponible")
        return [FLASK_0122]

    monkeypatch.setattr("secuscan.dependency_audit._fetch_osv_vulnerabilities", fake_fetch)
    with pytest.raises(DependencyAuditBatchError) as captured:
        scan_dependencies(tmp_path, cache_dir=tmp_path / "cache")

    error = captured.value
    assert error.checked_count == 1
    assert error.total_count == 2
    assert len(error.partial_result.findings) == 1
    assert "requests==2.0.0" in error.errors[0]


def test_audits_named_pylock_file(tmp_path, monkeypatch):
    lock = tmp_path / "pylock.ci.toml"
    lock.write_text('[[packages]]\nname = "flask"\nversion = "0.12.2"\n', encoding="utf-8")
    monkeypatch.setattr(
        "secuscan.dependency_audit._fetch_osv_vulnerabilities",
        lambda name, version, timeout=20: [FLASK_0122],
    )
    result = scan_dependencies(tmp_path, cache_dir=tmp_path / "cache")
    assert len(result.findings) == 1
    assert result.findings[0].file == str(lock)


def test_osv_query_uses_pypi_ecosystem_and_parses_response(monkeypatch):
    class FakeResponse:
        def __enter__(self):
            return self

        def __exit__(self, *args):
            return None

        def read(self):
            return json.dumps({"vulns": [FLASK_0122]}).encode("utf-8")

    captured = {}

    def fake_urlopen(request, timeout):
        captured["url"] = request.full_url
        captured["body"] = json.loads(request.data.decode("utf-8"))
        captured["timeout"] = timeout
        return FakeResponse()

    monkeypatch.setattr("secuscan.dependency_audit.urlopen", fake_urlopen)
    result = _fetch_osv_vulnerabilities("Flask", "0.12.2")

    assert result == [FLASK_0122]
    assert captured["url"] == "https://api.osv.dev/v1/query"
    assert captured["body"] == {
        "package": {"name": "flask", "ecosystem": "PyPI"},
        "version": "0.12.2",
    }


def test_default_cache_directory_can_be_overridden(monkeypatch, tmp_path):
    monkeypatch.setenv("CEDJSCAN_CACHE_DIR", str(tmp_path))
    assert default_cache_dir() == tmp_path / "osv"


def test_requirement_discovery_rejects_symlinks_to_external_files(tmp_path):
    project = tmp_path / "project"
    external = tmp_path / "external"
    project.mkdir()
    external.mkdir()
    target = external / "requirements-secret.txt"
    target.write_text("private-package==9.9\n", encoding="utf-8")
    try:
        (project / "requirements-link.txt").symlink_to(target)
    except OSError:
        pytest.skip("symlinks are not supported in this environment")
    assert find_requirement_files(project) == []


def test_empty_or_unreadable_osv_cache_is_not_treated_as_a_clean_database(tmp_path):
    requirements = tmp_path / "requirements.txt"
    requirements.write_text("flask==0.12.2\n", encoding="utf-8")
    cache = tmp_path / "cache"
    path = _cache_path(cache / "osv", "flask", "0.12.2")
    path.parent.mkdir(parents=True)
    path.write_text("not-json", encoding="utf-8")

    with pytest.raises(DependencyAuditBatchError) as captured:
        scan_dependencies(tmp_path, cache_dir=cache, offline=True)
    assert "osv-cache-miss" in captured.value.errors[0]
