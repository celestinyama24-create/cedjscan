"""Tests de l'audit OSV intégré et de son cache hors ligne."""
import json
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from secuscan.dependency_audit import (
    DependencyAuditBatchError,
    DependencyAuditError,
    _cache_path,
    _fetch_osv_vulnerabilities,
    _fixed_versions,
    _is_safe_dependency_file,
    _parse_pylock_file,
    _parse_requirements_file,
    _read_cache,
    DependencySpec,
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
    "details": "The Pallets Project flask version Before 0.12.3 contains a CWE-20: Improper Input Validation vulnerability in flask that can result in Large amount of memory usage possibly leading to denial of service. This attack appear to be exploitable via Attacker provides JSON data in incorrect encoding. This vulnerability appears to have been fixed in 0.12.3.",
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

    assert set(find_locked_project_dirs(tmp_path)) == {first, second}
    assert set(find_locked_project_files(tmp_path)) == {first / "pylock.toml", second / "pylock.ci.toml"}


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
    path = _cache_path(cache, "flask", "0.12.2")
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
    path = _cache_path(cache, "flask", "0.12.2")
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
        "flask>=0.12\nrequests~=2.0\nurllib3\n-r child.txt\n-c constraints.txt\n-e .\nlegacy==1.*\n", encoding="utf-8"
    )

    def unexpected_fetch(*args, **kwargs):
        raise AssertionError("there are no exact versions to query")

    monkeypatch.setattr("secuscan.dependency_audit._fetch_osv_vulnerabilities", unexpected_fetch)
    result = scan_dependencies(tmp_path, cache_dir=tmp_path / "cache")

    assert result.findings == []
    assert any("6 dépendance(s) non épinglée(s)" in warning for warning in result.warnings)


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
    path = _cache_path(cache, "flask", "0.12.2")
    path.parent.mkdir(parents=True)
    path.write_text("not-json", encoding="utf-8")

    with pytest.raises(DependencyAuditBatchError) as captured:
        scan_dependencies(tmp_path, cache_dir=cache, offline=True)
    assert "osv-cache-miss" in captured.value.errors[0]


def test_default_cache_dir_supports_xdg_and_windows_locations(monkeypatch, tmp_path):
    monkeypatch.delenv("CEDJSCAN_CACHE_DIR", raising=False)
    monkeypatch.setenv("XDG_CACHE_HOME", str(tmp_path / "xdg"))
    assert default_cache_dir(system="posix") == tmp_path / "xdg" / "cedjscan" / "osv"

    monkeypatch.setenv("LOCALAPPDATA", str(tmp_path / "local"))
    assert default_cache_dir(system="nt") == tmp_path / "local" / "CEDJSCAN" / "cache" / "osv"


def test_dependency_discovery_handles_missing_paths_and_outside_files(tmp_path):
    missing = tmp_path / "missing"
    outside = tmp_path / "outside.txt"
    outside.write_text("flask==0.12.2\n", encoding="utf-8")
    assert find_requirement_files(missing) == []
    assert find_locked_project_dirs(missing) == []
    assert not _is_safe_dependency_file(outside, tmp_path / "project")


def test_requirements_read_errors_are_reported_as_audit_errors(tmp_path, monkeypatch):
    target = tmp_path / "requirements.txt"
    target.write_text("flask==0.12.2\n", encoding="utf-8")
    original = Path.read_text

    def fail_read(path, *args, **kwargs):
        if path == target:
            raise OSError("permission denied")
        return original(path, *args, **kwargs)

    monkeypatch.setattr(Path, "read_text", fail_read)
    with pytest.raises(DependencyAuditError, match="Impossible de lire"):
        _parse_requirements_file(target)


@pytest.mark.parametrize(
    "content, message",
    [
        ('packages = "not-a-list"\n', "packages doit être une liste"),
        ('[[packages]]\nversion = "1.0"\n', "Nom ou version absent"),
        ('packages = [1]\n', "Entrée package invalide"),
    ],
)
def test_invalid_pylock_structures_are_rejected(tmp_path, content, message):
    target = tmp_path / "pylock.toml"
    target.write_text(content, encoding="utf-8")
    with pytest.raises(DependencyAuditError, match=message):
        _parse_pylock_file(target)


@pytest.mark.parametrize(
    "payload",
    [
        {"fetched_at": "2026-12-30T00:00:00Z", "vulnerabilities": "bad"},
        {"fetched_at": "2026-12-30T00:00:00", "vulnerabilities": []},
        {"fetched_at": "2026-12-30T00:00:00Z", "vulnerabilities": [{"summary": "missing id"}]},
    ],
)
def test_invalid_cache_metadata_is_rejected(tmp_path, payload):
    path = tmp_path / "bad-cache.json"
    path.write_text(json.dumps(payload), encoding="utf-8")
    assert _read_cache(path) is None


def test_osv_query_handles_http_and_invalid_response_errors(monkeypatch):
    from urllib.error import URLError

    def unavailable(*args, **kwargs):
        raise URLError("offline")

    monkeypatch.setattr("secuscan.dependency_audit.urlopen", unavailable)
    with pytest.raises(DependencyAuditError, match="OSV indisponible"):
        _fetch_osv_vulnerabilities("flask", "0.12.2")

    class BadResponse:
        def __enter__(self):
            return self

        def __exit__(self, *args):
            return None

        def read(self):
            return b"[]"

    monkeypatch.setattr("secuscan.dependency_audit.urlopen", lambda *args, **kwargs: BadResponse())
    with pytest.raises(DependencyAuditError, match="Réponse OSV invalide"):
        _fetch_osv_vulnerabilities("flask", "0.12.2")


def test_osv_query_rejects_bad_vulnerability_entries_and_handles_pagination(monkeypatch):
    class FakeResponse:
        def __init__(self, payload):
            self.payload = payload

        def __enter__(self):
            return self

        def __exit__(self, *args):
            return None

        def read(self):
            return json.dumps(self.payload).encode("utf-8")

    requests = []
    pages = [
        {"vulns": [], "next_page_token": "page-two"},
        {"vulns": [FLASK_0122]},
    ]

    def fake_urlopen(request, timeout):
        requests.append(json.loads(request.data.decode("utf-8")))
        return FakeResponse(pages.pop(0))

    monkeypatch.setattr("secuscan.dependency_audit.urlopen", fake_urlopen)
    result = _fetch_osv_vulnerabilities("flask", "0.12.2")
    assert result == [FLASK_0122]
    assert requests[1]["page_token"] == "page-two"

    monkeypatch.setattr(
        "secuscan.dependency_audit.urlopen",
        lambda *args, **kwargs: FakeResponse({"vulns": ["bad-entry"]}),
    )
    with pytest.raises(DependencyAuditError, match="Entrée de vulnérabilité"):
        _fetch_osv_vulnerabilities("flask", "0.12.2")


def test_cache_write_failure_keeps_online_results_and_warns(tmp_path, monkeypatch):
    (tmp_path / "requirements.txt").write_text("flask==0.12.2\n", encoding="utf-8")
    monkeypatch.setattr(
        "secuscan.dependency_audit._fetch_osv_vulnerabilities",
        lambda *args, **kwargs: [FLASK_0122],
    )
    monkeypatch.setattr(
        "secuscan.dependency_audit._write_cache",
        lambda *args, **kwargs: (_ for _ in ()).throw(OSError("read-only cache")),
    )
    result = scan_dependencies(tmp_path, cache_dir=tmp_path / "cache")
    assert len(result.findings) == 1
    assert any("Impossible d'enregistrer le cache OSV" in warning for warning in result.warnings)


def test_dependency_audit_deduplicates_queries_but_reports_each_manifest(tmp_path, monkeypatch):
    first = tmp_path / "requirements-a.txt"
    second = tmp_path / "requirements-b.txt"
    first.write_text("flask==0.12.2\n", encoding="utf-8")
    second.write_text("Flask==0.12.2\n", encoding="utf-8")
    calls = []

    def fake_fetch(name, version, timeout=20):
        calls.append((name, version))
        return [FLASK_0122]

    monkeypatch.setattr("secuscan.dependency_audit._fetch_osv_vulnerabilities", fake_fetch)
    result = scan_dependencies(tmp_path, cache_dir=tmp_path / "cache")
    assert calls == [("flask", "0.12.2")]
    assert len(result.findings) == 2
    assert result.packages_checked == result.packages_total == 1


def test_fixed_versions_and_vulnerability_message_handle_sparse_osv_record(tmp_path):
    from secuscan.dependency_audit import _add_vulnerabilities
    from cedjscan.result_models import ScanResult

    record = {
        "id": "PYSEC-TEST-0002",
        "details": "D" * 300,
        "affected": ["invalid", {"ranges": [None, {"events": [None, {"introduced": "0"}, {"fixed": "2.0"}]}]}],
    }
    assert _fixed_versions(record) == ["2.0"]
    result = ScanResult()
    _add_vulnerabilities(
        DependencySpec("demo", "1.0", tmp_path / "requirements.txt", 1),
        [{"id": "PYSEC-TEST-0003", "details": "D" * 300, "aliases": [], "affected": []}],
        result,
    )
    assert "..." in result.findings[0].message
    assert "Aucune version corrigée" in result.findings[0].fix


def test_dependency_audit_rejects_negative_cache_ttl(tmp_path):
    with pytest.raises(ValueError, match="cache_ttl_days"):
        scan_dependencies(tmp_path, cache_ttl_days=-1)
