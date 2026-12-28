from __future__ import annotations

import ast
from pathlib import Path

import pytest

import cedjscan.autofix as autofix
from cedjscan.result_models import Finding, ScanResult


def _call(source: str) -> tuple[ast.Call, str]:
    tree = ast.parse(source)
    call = next(item for item in ast.walk(tree) if isinstance(item, ast.Call))
    return call, source


def _finding(path: Path, rule: str = "TLS-001", line: int = 2) -> Finding:
    return Finding(str(path), line, rule, "haute", "test", "test")


def test_sqlite_cursor_detection_supports_direct_connection_chain_and_empty_annotation():
    tree = ast.parse(
        "import sqlite3\n"
        'cursor = sqlite3.connect(":memory:").cursor()\n'
        "connection: object\n"
    )
    assert autofix._sqlite_cursor_names(tree, {"sqlite3"}) == {"cursor"}


def test_sqlite_cursor_detection_rejects_reassigned_connection_or_cursor():
    tree = ast.parse(
        "import sqlite3\n"
        'connection = sqlite3.connect(":memory:")\n'
        "cursor = connection.cursor()\n"
        "connection = other_connection\n"
    )
    assert autofix._sqlite_cursor_names(tree, {"sqlite3"}) == set()


def test_sensitive_cookie_key_recognition_supports_keyword_attribute_and_name():
    keyword, _ = _call('response.set_cookie(key="session_id", value=token)')
    attribute, _ = _call("response.set_cookie(settings.SESSION_COOKIE_NAME, token)")
    name, _ = _call("response.set_cookie(session_cookie_name, token)")
    assert autofix._is_sensitive_cookie_key(keyword)
    assert autofix._is_sensitive_cookie_key(attribute)
    assert autofix._is_sensitive_cookie_key(name)


def test_call_method_supports_name_and_attribute_targets():
    named, _ = _call('set_cookie("session_id", token)')
    attributed, _ = _call('response.set_cookie("session_id", token)')
    assert autofix._call_method(named) == "set_cookie"
    assert autofix._call_method(attributed) == "set_cookie"


@pytest.mark.parametrize(
    "source,aliases",
    [
        ("load(stream)", {"yaml"}),
        ("other.load(stream)", {"yaml"}),
        ("yaml.safe_load(stream)", {"yaml"}),
        ("import yaml\nyaml.load(stream, Loader=loader)", {"yaml"}),
    ],
)
def test_yaml_fixer_refuses_unknown_or_already_safe_calls(source, aliases):
    call, complete = _call(source)
    assert autofix._yaml_fix(call, aliases, autofix._line_offsets(complete)) == []


def test_tls_fixer_ignores_verify_true():
    call, source = _call("requests.get(url, verify=True)")
    assert autofix._tls_fix(call, autofix._line_offsets(source)) == []


def test_cookie_fixer_refuses_non_sensitive_dynamic_and_unpack_options():
    safe, source = _call('response.set_cookie("theme", "dark")')
    dynamic, dynamic_source = _call(
        'response.set_cookie("session_id", token, secure=is_production)'
    )
    unpacked, unpacked_source = _call(
        'response.set_cookie("session_id", token, **cookie_options)'
    )
    too_many, too_many_source = _call(
        'response.set_cookie("session_id", token, 3600, "/")'
    )
    assert autofix._cookie_fix(safe, autofix._line_offsets(source), source.encode()) == []
    assert autofix._cookie_fix(
        dynamic, autofix._line_offsets(dynamic_source), dynamic_source.encode()
    ) == []
    assert autofix._cookie_fix(
        unpacked, autofix._line_offsets(unpacked_source), unpacked_source.encode()
    ) == []
    assert autofix._cookie_fix(
        too_many, autofix._line_offsets(too_many_source), too_many_source.encode()
    ) == []


def test_cookie_fixer_rejects_unavailable_or_invalid_closing_position():
    call, source = _call('response.set_cookie("session_id", token)')
    offsets = autofix._line_offsets(source)
    call.end_lineno = None
    assert autofix._cookie_fix(call, offsets, source.encode()) == []

    call, source = _call('response.set_cookie("session_id", token)')
    call.end_col_offset = 0
    assert autofix._cookie_fix(call, autofix._line_offsets(source), source.encode()) == []


@pytest.mark.parametrize(
    "source",
    [
        'cursor.execute(f"SELECT * FROM users WHERE id = {user_id} AND role = {role}")',
        'cursor.execute(f"SELECT * FROM users WHERE id = {get_user_id()}")',
        'cursor.execute(f"SELECT * FROM users WHERE id = {user_id!r}")',
        'cursor.execute(f"SELECT * FROM users WHERE name LIKE %{name}%")',
        'cursor.execute(f"SELECT * FROM users WHERE name = \'{name}")',
    ],
)
def test_sqlite_fixer_refuses_complex_or_non_value_interpolations(source):
    call, complete = _call(source)
    assert autofix._sqlite_fstring_fix(
        call, {"cursor"}, complete, autofix._line_offsets(complete)
    ) == []


def test_sqlite_fixer_refuses_call_without_end_positions_and_negative_close():
    call, source = _call('cursor.execute(f"SELECT * FROM users WHERE id = {user_id}")')
    offsets = autofix._line_offsets(source)
    call.end_lineno = None
    assert autofix._sqlite_fstring_fix(call, {"cursor"}, source, offsets) == []

    call, source = _call('cursor.execute(f"SELECT * FROM users WHERE id = {user_id}")')
    call.end_col_offset = 0
    assert autofix._sqlite_fstring_fix(
        call, {"cursor"}, source, autofix._line_offsets(source)
    ) == []


def test_apply_edits_rejects_out_of_range_and_overlapping_edits():
    source = b"abcdef"
    assert autofix._apply_edits(source, [autofix._Edit(9, 10, b"x")]) is None
    assert autofix._apply_edits(
        source,
        [autofix._Edit(1, 4, b"x"), autofix._Edit(2, 5, b"y")],
    ) is None


def test_build_fix_plan_skips_missing_invalid_and_symlink_targets(tmp_path):
    missing = tmp_path / "missing.py"
    assert autofix.build_fix_plan([_finding(missing)]) == []

    invalid = tmp_path / "invalid.py"
    invalid.write_text("def broken(:\n", encoding="utf-8")
    assert autofix.build_fix_plan([_finding(invalid, line=1)]) == []

    target = tmp_path / "real.py"
    target.write_text("import requests\nrequests.get(url, verify=False)\n", encoding="utf-8")
    link = tmp_path / "linked.py"
    try:
        link.symlink_to(target)
    except OSError:
        pytest.skip("symlinks are not available in this environment")
    assert autofix.build_fix_plan([_finding(link)]) == []


def test_build_fix_plan_rejects_a_patch_that_does_not_clear_the_finding(tmp_path, monkeypatch):
    target = tmp_path / "network.py"
    target.write_text("import requests\nrequests.get(url, verify=False)\n", encoding="utf-8")
    remaining = ScanResult()
    remaining.add(str(target), 2, "TLS-001", "haute", "still unsafe", "set verify=True")
    monkeypatch.setattr("cedjscan.scanner.scan_directory", lambda _path: remaining)
    assert autofix.build_fix_plan([_finding(target)]) == []


def test_build_fix_plan_handles_verification_errors(tmp_path, monkeypatch):
    target = tmp_path / "network.py"
    target.write_text("import requests\nrequests.get(url, verify=False)\n", encoding="utf-8")

    def fail(_path):
        raise OSError("temporary scan failure")

    monkeypatch.setattr("cedjscan.scanner.scan_directory", fail)
    assert autofix.build_fix_plan([_finding(target)]) == []


def test_build_fix_plan_preserves_utf8_bom(tmp_path):
    target = tmp_path / "network.py"
    target.write_bytes(
        b"\xef\xbb\xbf" + b"import requests\nrequests.get(url, verify=False)\n"
    )
    patches = autofix.build_fix_plan([_finding(target)])
    assert len(patches) == 1
    assert patches[0].updated_bytes.startswith(b"\xef\xbb\xbf")
    autofix.apply_fix_plan(patches)
    assert target.read_bytes().startswith(b"\xef\xbb\xbf")


def test_apply_fix_plan_cleans_temporary_file_after_replace_error(tmp_path, monkeypatch):
    target = tmp_path / "network.py"
    target.write_text("import requests\nrequests.get(url, verify=False)\n", encoding="utf-8")
    patches = autofix.build_fix_plan([_finding(target)])
    assert len(patches) == 1

    def fail_replace(_source, _target):
        raise OSError("simulated replace failure")

    monkeypatch.setattr(autofix.os, "replace", fail_replace)
    with pytest.raises(OSError, match="simulated replace failure"):
        autofix.apply_fix_plan(patches)
    assert target.read_text(encoding="utf-8").endswith("verify=False)\n")
    assert not list(tmp_path.glob("*.cedjscan-*"))
