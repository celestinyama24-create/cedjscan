"""Tests for Git-aware incremental scan selection and execution."""
from __future__ import annotations

import subprocess
from pathlib import Path

import pytest

from cedjscan.incremental_scan import IncrementalScanError, changed_files_and_dependents
from cedjscan.scanner import scan_directory


def _git(root: Path, *args: str) -> None:
    subprocess.run(["git", "-C", str(root), *args], check=True, capture_output=True)


def _repository(tmp_path: Path) -> Path:
    root = tmp_path / "repo"
    root.mkdir()
    _git(root, "init", "-q")
    _git(root, "config", "user.email", "tests@example.invalid")
    _git(root, "config", "user.name", "CEDJSCAN tests")
    vulnerable = "def endpoint(request, cursor):\n    value = request.args.get('q')\n    query = 'SELECT * FROM users WHERE name = ' + value\n    cursor.execute(query)\n"
    (root / "shared.py").write_text(vulnerable + "def helper(value):\n    return value\n", encoding="utf-8")
    (root / "middle.py").write_text("from shared import helper\n" + vulnerable + "\ndef run(value):\n    return helper(value)\n", encoding="utf-8")
    (root / "app.py").write_text("from middle import run\n" + vulnerable + "\ndef call(value):\n    return run(value)\n", encoding="utf-8")
    (root / "untouched.py").write_text(vulnerable + "def clean():\n    return 'safe'\n", encoding="utf-8")
    _git(root, "add", ".")
    _git(root, "commit", "-qm", "baseline")
    return root


def test_changed_file_includes_direct_and_transitive_python_dependents(tmp_path):
    root = _repository(tmp_path)
    baseline = subprocess.run(
        ["git", "-C", str(root), "rev-parse", "HEAD"],
        check=True, capture_output=True, text=True,
    ).stdout.strip()
    shared_file = root / "shared.py"
    shared_file.write_text(
        shared_file.read_text(encoding="utf-8").replace("return value", "return str(value)"),
        encoding="utf-8",
    )
    selected = changed_files_and_dependents(root, baseline)
    assert selected == {root / "shared.py", root / "middle.py", root / "app.py"}


def test_incremental_scan_excludes_unaffected_python_files(tmp_path):
    root = _repository(tmp_path)
    baseline = subprocess.run(
        ["git", "-C", str(root), "rev-parse", "HEAD"],
        check=True, capture_output=True, text=True,
    ).stdout.strip()
    shared_file = root / "shared.py"
    shared_file.write_text(
        shared_file.read_text(encoding="utf-8").replace("return value", "return str(value)"),
        encoding="utf-8",
    )
    selected = changed_files_and_dependents(root, baseline)
    result = scan_directory(root, included_paths=selected, use_cache=False, workers=1)
    finding_files = {Path(item.file).name for item in result.findings}
    assert finding_files == {"shared.py", "middle.py", "app.py"}
    assert [item.file for item in result.findings] == sorted(
        item.file for item in result.findings
    )


def test_deleted_file_is_not_scanned_and_rename_uses_new_path(tmp_path):
    root = _repository(tmp_path)
    baseline = subprocess.run(
        ["git", "-C", str(root), "rev-parse", "HEAD"],
        check=True, capture_output=True, text=True,
    ).stdout.strip()
    _git(root, "rm", "untouched.py")
    _git(root, "mv", "shared.py", "renamed.py")
    selected = changed_files_and_dependents(root, baseline)
    assert root / "renamed.py" in selected
    assert root / "untouched.py" not in selected
    assert root / "middle.py" in selected
    assert root / "app.py" in selected


def test_invalid_git_reference_is_rejected(tmp_path):
    root = _repository(tmp_path)
    with pytest.raises(IncrementalScanError, match="Référence Git invalide"):
        changed_files_and_dependents(root, "missing-ref")


def test_non_git_directory_is_rejected(tmp_path):
    root = tmp_path / "not-a-repository"
    root.mkdir()
    with pytest.raises(IncrementalScanError, match="dépôt Git"):
        changed_files_and_dependents(root, "HEAD")


def test_cli_changed_since_limits_findings_to_changed_dependency_closure(tmp_path, capsys):
    from secuscan.cli import main

    root = _repository(tmp_path)
    baseline = subprocess.run(
        ["git", "-C", str(root), "rev-parse", "HEAD"],
        check=True, capture_output=True, text=True,
    ).stdout.strip()
    shared_file = root / "shared.py"
    shared_file.write_text(
        shared_file.read_text(encoding="utf-8").replace("return value", "return str(value)"),
        encoding="utf-8",
    )

    code = main([str(root), "--changed-since", baseline, "--json", "--no-history"])
    import json
    report = json.loads(capsys.readouterr().out)

    assert code == 1
    assert {Path(item["file"]).name for item in report["findings"]} == {
        "shared.py", "middle.py", "app.py"
    }


def test_cli_changed_since_returns_error_for_unknown_ref(tmp_path, capsys):
    from secuscan.cli import main

    root = _repository(tmp_path)
    assert main([str(root), "--changed-since", "missing-ref", "--no-history"]) == 2
    assert "Référence Git invalide" in capsys.readouterr().err


def test_deleted_python_module_still_selects_its_dependents(tmp_path):
    root = _repository(tmp_path)
    baseline = subprocess.run(
        ["git", "-C", str(root), "rev-parse", "HEAD"],
        check=True, capture_output=True, text=True,
    ).stdout.strip()
    _git(root, "rm", "shared.py")

    selected = changed_files_and_dependents(root, baseline)

    assert root / "shared.py" not in selected
    assert root / "middle.py" in selected
    assert root / "app.py" in selected


def test_untracked_python_files_are_included(tmp_path):
    root = _repository(tmp_path)
    (root / "new_module.py").write_text("def helper():\n    return 'safe'\n", encoding="utf-8")
    (root / "new_caller.py").write_text(
        "from new_module import helper\n\ndef call():\n    return helper()\n",
        encoding="utf-8",
    )

    selected = changed_files_and_dependents(root, "HEAD")

    assert root / "new_module.py" in selected
    assert root / "new_caller.py" in selected


def test_incremental_scan_respects_existing_cache(tmp_path):
    root = _repository(tmp_path)
    cache_dir = tmp_path / "scan-cache"
    scan_directory(root, cache_dir=cache_dir, use_cache=True, workers=1)
    baseline = subprocess.run(
        ["git", "-C", str(root), "rev-parse", "HEAD"],
        check=True, capture_output=True, text=True,
    ).stdout.strip()
    shared_file = root / "shared.py"
    shared_file.write_text(
        shared_file.read_text(encoding="utf-8").replace("return value", "return str(value)"),
        encoding="utf-8",
    )
    selected = changed_files_and_dependents(root, baseline)

    result = scan_directory(
        root, included_paths=selected, cache_dir=cache_dir, use_cache=True, workers=1
    )

    assert {Path(item.file).name for item in result.findings} == {
        "shared.py", "middle.py", "app.py"
    }


def test_git_inspection_errors_are_wrapped(tmp_path, monkeypatch):
    import cedjscan.incremental_scan as incremental

    def fail(*args, **kwargs):
        raise OSError("git unavailable")

    monkeypatch.setattr(incremental.subprocess, "run", fail)
    with pytest.raises(IncrementalScanError, match="Impossible d'inspecter"):
        incremental._git(tmp_path, "status")


def test_module_resolution_supports_package_initializers(tmp_path):
    from cedjscan.incremental_scan import _resolve_module

    initializer = tmp_path / "pkg" / "__init__.py"
    assert _resolve_module("pkg", {"pkg.__init__": initializer}) == initializer
    assert _resolve_module("missing", {}) is None


def test_import_graph_handles_packages_relative_imports_and_invalid_python(tmp_path):
    from cedjscan.incremental_scan import _imports

    package = tmp_path / "pkg"
    package.mkdir()
    initializer = package / "__init__.py"
    module = package / "module.py"
    dependency = package / "dependency.py"
    initializer.write_text("from . import module\n", encoding="utf-8")
    module.write_text("from .dependency import value\n", encoding="utf-8")
    dependency.write_text("value = 1\n", encoding="utf-8")
    modules = {
        "pkg": initializer,
        "pkg.module": module,
        "pkg.dependency": dependency,
    }

    assert module in _imports(initializer, tmp_path, modules)
    assert dependency in _imports(module, tmp_path, modules)

    broken = package / "broken.py"
    broken.write_text("def broken(:\n", encoding="utf-8")
    assert _imports(broken, tmp_path, modules) == set()


def test_incremental_selection_ignores_symlink_escape_and_tracks_non_python_changes(tmp_path):
    root = _repository(tmp_path)
    baseline = subprocess.run(
        ["git", "-C", str(root), "rev-parse", "HEAD"],
        check=True, capture_output=True, text=True,
    ).stdout.strip()
    outside = tmp_path / "outside.py"
    outside.write_text("value = 1\n", encoding="utf-8")
    (root / "escape.py").symlink_to(outside)
    (root / "settings.yaml").write_text("enabled: true\n", encoding="utf-8")

    selected = changed_files_and_dependents(root, baseline)

    assert root / "settings.yaml" in selected
    assert root / "escape.py" not in selected


def test_incremental_git_edge_cases_are_ignored_safely(tmp_path, monkeypatch):
    import cedjscan.incremental_scan as incremental

    root = _repository(tmp_path)
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "renamed.py").write_text("value = 1\n", encoding="utf-8")
    (root / "linked").symlink_to(outside, target_is_directory=True)

    def fake_git(_root, *args):
        if args[0] == "rev-parse":
            return "commit\n"
        if args[0] == "diff":
            return (
                "malformed\n"
                f"M\t{outside / 'renamed.py'}\n"
                "M\tmissing.py\n"
                "R100\told.py\tlinked/renamed.py\n"
            )
        if args[0] == "ls-files":
            return f"{outside / 'renamed.py'}\n../outside/renamed.py\n"
        raise AssertionError(args)

    monkeypatch.setattr(incremental, "_git", fake_git)
    selected = changed_files_and_dependents(root, "HEAD")
    assert root / "missing.py" not in selected
    assert outside / "renamed.py" not in selected


def test_incremental_rejects_option_like_git_reference(tmp_path):
    root = _repository(tmp_path)
    with pytest.raises(IncrementalScanError, match="Référence Git invalide"):
        changed_files_and_dependents(root, "--all")


def test_import_graph_handles_plain_import_statements(tmp_path):
    from cedjscan.incremental_scan import _imports

    module = tmp_path / "caller.py"
    dependency = tmp_path / "pkg" / "module.py"
    module.write_text("import pkg.module\n", encoding="utf-8")
    assert _imports(module, tmp_path, {"pkg.module": dependency}) == {dependency}
