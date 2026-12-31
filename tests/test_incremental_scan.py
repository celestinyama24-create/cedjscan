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
