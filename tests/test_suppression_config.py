from __future__ import annotations

import json
from pathlib import Path

import pytest

from cedjscan.cli import main
from cedjscan.config import ConfigError, DEFAULT_EXCLUDED_DIRS, load_scan_config
from cedjscan.scanner import scan_directory
from cedjscan.suppression import SuppressionError


SSRF_SOURCE = (
    "from flask import request\n"
    "import requests\n"
    "def run():\n"
    "    return requests.get(request.args.get('url'))\n"
)


def test_standalone_ignore_suppresses_exactly_one_matching_alert(tmp_path):
    target = tmp_path / "app.py"
    target.write_text(
        "from flask import request\n"
        "import requests\n"
        "def run():\n"
        "    # cedjscan: ignore[SSRF-001] reviewed false positive\n"
        "    requests.get(request.args.get('url'))\n"
        "    requests.get(request.args.get('url'))\n",
        encoding="utf-8",
    )
    result = scan_directory(target)
    remaining = [finding for finding in result.findings if finding.rule == "SSRF-001"]
    assert len(remaining) == 1
    assert remaining[0].line == 6


def test_inline_ignore_suppresses_one_alert(tmp_path):
    target = tmp_path / "app.py"
    target.write_text(
        "from flask import request\n"
        "import requests\n"
        "def run():\n"
        "    requests.get(request.args.get('url'))  # cedjscan: ignore[SSRF-001] reviewed\n",
        encoding="utf-8",
    )
    result = scan_directory(target)
    assert not [finding for finding in result.findings if finding.rule == "SSRF-001"]


def test_ignore_without_reason_is_rejected(tmp_path):
    target = tmp_path / "app.py"
    target.write_text(
        "from flask import request\nimport requests\n"
        "# cedjscan: ignore[SSRF-001]\n"
        "def run():\n    requests.get(request.args.get('url'))\n",
        encoding="utf-8",
    )
    with pytest.raises(SuppressionError, match="raison est obligatoire"):
        scan_directory(target)


def test_unknown_or_stale_ignore_directive_is_rejected(tmp_path):
    unknown = tmp_path / "unknown.py"
    unknown.write_text("# cedjscan: ignore[FAKE-001] typo\nvalue = 1\n", encoding="utf-8")
    with pytest.raises(SuppressionError, match="identifiant de règle inconnu"):
        scan_directory(unknown)

    stale = tmp_path / "stale.py"
    stale.write_text("# cedjscan: ignore[SQLI-001] no SQL here\nvalue = 1\n", encoding="utf-8")
    with pytest.raises(SuppressionError, match="ne correspond à aucune alerte"):
        scan_directory(stale)


def test_default_excludes_test_directories_but_explicit_tests_root_is_scanned(tmp_path):
    assert {"tests", "test", "fixtures"} <= DEFAULT_EXCLUDED_DIRS
    (tmp_path / "app.py").write_text(SSRF_SOURCE, encoding="utf-8")
    tests_dir = tmp_path / "tests"
    tests_dir.mkdir()
    (tests_dir / "test_app.py").write_text(SSRF_SOURCE, encoding="utf-8")

    project_result = scan_directory(tmp_path)
    assert len([item for item in project_result.findings if item.rule == "SSRF-001"]) == 1
    assert all("tests" not in Path(item.file).parts for item in project_result.findings)

    explicit_result = scan_directory(tests_dir)
    assert len([item for item in explicit_result.findings if item.rule == "SSRF-001"]) == 1


def test_config_loads_excludes_rules_and_thresholds(tmp_path):
    (tmp_path / "cedjscan.toml").write_text(
        '[scan]\nexclude_dirs = ["generated"]\ninclude_tests = false\n'
        '[rules]\n"SSRF-001" = false\n'
        '[thresholds]\nmin_confidence = "high"\nfail_on = "none"\n',
        encoding="utf-8",
    )
    config = load_scan_config(tmp_path)
    assert "tests" in config.exclude_dirs
    assert "generated" in config.exclude_dirs
    assert config.enabled_rules == {"SSRF-001": False}
    assert config.min_confidence == "high"
    assert config.fail_on == "none"


def test_config_rejects_unknown_rules_and_invalid_thresholds(tmp_path):
    config_path = tmp_path / "cedjscan.toml"
    config_path.write_text('[rules]\n"FAKE-001" = false\n', encoding="utf-8")
    with pytest.raises(ConfigError, match="Identifiant de règle inconnu"):
        load_scan_config(tmp_path)

    config_path.write_text('[thresholds]\nmin_confidence = "urgent"\n', encoding="utf-8")
    with pytest.raises(ConfigError, match="min_confidence"):
        load_scan_config(tmp_path)


def test_cli_uses_config_thresholds_and_explicit_options_override(tmp_path, capsys):
    (tmp_path / "cedjscan.toml").write_text(
        '[rules]\n"SSRF-001" = false\n'
        '[thresholds]\nmin_confidence = "high"\nfail_on = "none"\n',
        encoding="utf-8",
    )
    (tmp_path / "app.py").write_text(
        "from flask import request\nimport requests\n"
        "def run(cursor):\n"
        "    user_id = request.args.get('id')\n"
        '    cursor.execute(f"SELECT * FROM users WHERE id = {user_id}")\n'
        "    requests.get(request.args.get('url'))\n"
        "    Document.query.filter_by(id=user_id).delete()\n",
        encoding="utf-8",
    )

    status = main([str(tmp_path), "--json", "--no-history"])
    assert status == 0
    default_payload = json.loads(capsys.readouterr().out)
    assert default_payload["filters"]["min_confidence"] == "high"
    assert default_payload["findings"]
    assert all(item["confidence"] == "high" for item in default_payload["findings"])
    assert all(item["rule"] != "SSRF-001" for item in default_payload["findings"])
    assert all(item["rule"] != "IDOR-001" for item in default_payload["findings"])

    status = main([
        str(tmp_path), "--json", "--no-history",
        "--min-confidence", "low", "--fail-on", "high",
    ])
    assert status == 1
    override_payload = json.loads(capsys.readouterr().out)
    assert override_payload["filters"]["min_confidence"] == "low"
    assert any(item["rule"] == "IDOR-001" for item in override_payload["findings"])


def test_missing_explicit_config_is_rejected(tmp_path):
    with pytest.raises(ConfigError, match="introuvable"):
        load_scan_config(tmp_path, tmp_path / "missing.toml")


def test_rule_can_be_disabled_and_tests_can_be_included(tmp_path):
    (tmp_path / "cedjscan.toml").write_text(
        '[scan]\\ninclude_tests = true\\n'
        '[rules]\\n"SSRF-001" = false\\n',
        encoding="utf-8",
    )
    tests_dir = tmp_path / "tests"
    tests_dir.mkdir()
    (tests_dir / "test_app.py").write_text(SSRF_SOURCE, encoding="utf-8")
    result = scan_directory(tmp_path, config=load_scan_config(tmp_path))
    assert len([item for item in result.findings if item.rule == "SSRF-001"]) == 1
    config_path = tmp_path / "cedjscan.toml"
    config_path.write_text('[rules]\n"SSRF-001" = false\n', encoding="utf-8")
    disabled = scan_directory(tmp_path, config=load_scan_config(tmp_path))
    assert not [item for item in disabled.findings if item.rule == "SSRF-001"]


def test_config_rejects_non_string_thresholds_and_unknown_keys(tmp_path):
    config_path = tmp_path / "cedjscan.toml"
    config_path.write_text('[thresholds]\\nmin_confidence = []\\n', encoding="utf-8")
    with pytest.raises(ConfigError, match="min_confidence"):
        load_scan_config(tmp_path)
    config_path.write_text('[scan]\\nunknown_option = true\\n', encoding="utf-8")
    with pytest.raises(ConfigError, match="Clés"):
        load_scan_config(tmp_path)


def test_malformed_ignore_directive_is_rejected(tmp_path):
    target = tmp_path / "malformed.py"
    target.write_text(
        "# cedjscan: ignore[SSRF-001]\\nvalue = 1\\n",
        encoding="utf-8",
    )
    with pytest.raises(SuppressionError, match="mal formée"):
        scan_directory(target)
