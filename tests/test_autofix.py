from __future__ import annotations

from pathlib import Path

from cedjscan.autofix import apply_fix_plan, build_fix_plan
from cedjscan.scanner import scan_directory


FIXTURES = Path(__file__).parent / "fixtures" / "autofix"


def _rules(path: Path) -> set[str]:
    return {finding.rule for finding in scan_directory(path).findings}


def test_labelled_vulnerable_fixtures_expose_only_expected_fixable_families():
    first = _rules(FIXTURES / "vulnerable_a.py")
    second = _rules(FIXTURES / "vulnerable_b.py")
    assert "DESER-001" in first
    assert {"TLS-001", "COOKIE-001", "SQLI-001"} <= second


def test_labelled_safe_fixtures_have_no_auto_fix_findings():
    assert not _rules(FIXTURES / "safe_a.py")
    assert not _rules(FIXTURES / "safe_b.py")


def test_yaml_unsafe_load_is_rewritten_to_safe_load_and_rescanned(tmp_path):
    target = tmp_path / "yaml_app.py"
    target.write_text("import yaml\npayload = yaml.load(stream)\n", encoding="utf-8")
    findings = scan_directory(target).findings
    assert any(item.rule == "DESER-001" for item in findings)

    patches = build_fix_plan(findings)
    assert len(patches) == 1
    assert "yaml.safe_load(stream)" in patches[0].updated
    apply_fix_plan(patches)
    assert "DESER-001" not in _rules(target)


def test_yaml_unsafe_loader_argument_is_replaced_with_safe_loader(tmp_path):
    target = tmp_path / "yaml_app.py"
    target.write_text(
        "import yaml\npayload = yaml.load(stream, Loader=yaml.UnsafeLoader)\n",
        encoding="utf-8",
    )
    patches = build_fix_plan(scan_directory(target).findings)
    assert len(patches) == 1
    assert "Loader=yaml.SafeLoader" in patches[0].updated
    apply_fix_plan(patches)
    assert "DESER-001" not in _rules(target)


def test_tls_verify_false_is_changed_to_true(tmp_path):
    target = tmp_path / "network.py"
    target.write_text(
        "import requests\nrequests.get(url, verify=False)\n",
        encoding="utf-8",
    )
    patches = build_fix_plan(scan_directory(target).findings)
    assert len(patches) == 1
    assert "verify=True" in patches[0].updated
    apply_fix_plan(patches)
    assert "TLS-001" not in _rules(target)


def test_cookie_fix_adds_missing_secure_and_httponly_flags(tmp_path):
    target = tmp_path / "cookies.py"
    target.write_text(
        'response.set_cookie("session_id", token)\n',
        encoding="utf-8",
    )
    patches = build_fix_plan(scan_directory(target).findings)
    assert len(patches) == 1
    assert "secure=True" in patches[0].updated
    assert "httponly=True" in patches[0].updated
    apply_fix_plan(patches)
    assert "COOKIE-001" not in _rules(target)


def test_cookie_fix_replaces_explicit_false_flags(tmp_path):
    target = tmp_path / "cookies.py"
    target.write_text(
        'response.set_cookie("auth_token", token, secure=False, httponly=False)\n',
        encoding="utf-8",
    )
    patches = build_fix_plan(scan_directory(target).findings)
    assert len(patches) == 1
    assert "secure=True" in patches[0].updated
    assert "httponly=True" in patches[0].updated
    apply_fix_plan(patches)
    assert "COOKIE-001" not in _rules(target)


def test_sqlite_fstring_query_is_parameterized_and_rescanned(tmp_path):
    target = tmp_path / "database.py"
    target.write_text(
        "import sqlite3\n"
        'connection = sqlite3.connect(":memory:")\n'
        "cursor = connection.cursor()\n"
        'cursor.execute(f"SELECT * FROM users WHERE id = {user_id}")\n',
        encoding="utf-8",
    )
    findings = scan_directory(target).findings
    assert any(item.rule == "SQLI-001" for item in findings)

    patches = build_fix_plan(findings)
    assert len(patches) == 1
    assert "WHERE id = ?" in patches[0].updated
    assert "(user_id,)" in patches[0].updated
    apply_fix_plan(patches)
    assert "SQLI-001" not in _rules(target)


def test_sql_injection_on_unknown_driver_is_previewed_never_guessed(tmp_path):
    target = tmp_path / "database.py"
    target.write_text(
        'cursor.execute(f"SELECT * FROM users WHERE id = {user_id}")\n',
        encoding="utf-8",
    )
    findings = scan_directory(target).findings
    assert any(item.rule == "SQLI-001" for item in findings)
    assert build_fix_plan(findings) == []


def test_safe_code_and_dynamic_cookie_options_are_never_rewritten(tmp_path):
    target = tmp_path / "safe.py"
    target.write_text(
        "import yaml\n"
        "import requests\n"
        "yaml.safe_load(stream)\n"
        "requests.get(url, verify=True)\n"
        'response.set_cookie("session_id", token, secure=is_production, httponly=True)\n',
        encoding="utf-8",
    )
    assert build_fix_plan(scan_directory(target).findings) == []


def test_fix_plan_is_deterministic_and_does_not_write_in_preview(tmp_path):
    target = tmp_path / "network.py"
    original = "import requests\nrequests.get(url, verify=False)\n"
    target.write_text(original, encoding="utf-8")
    findings = scan_directory(target).findings

    first = build_fix_plan(findings)
    second = build_fix_plan(findings)
    assert first[0].diff == second[0].diff
    assert target.read_text(encoding="utf-8") == original
