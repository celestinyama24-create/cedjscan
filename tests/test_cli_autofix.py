from __future__ import annotations

import pytest

from cedjscan.cli import main


def test_fix_preview_shows_diff_without_modifying_source(tmp_path, capsys):
    target = tmp_path / "network.py"
    original = "import requests\nrequests.get(url, verify=False)\n"
    target.write_text(original, encoding="utf-8")

    assert main([str(target), "--fix", "--no-history"]) == 1
    assert target.read_text(encoding="utf-8") == original
    captured = capsys.readouterr()
    assert "Aperçu des corrections sûres" in captured.err
    assert "-requests.get(url, verify=False)" in captured.err
    assert "+requests.get(url, verify=True)" in captured.err


def test_apply_requires_fix_flag(tmp_path):
    target = tmp_path / "clean.py"
    target.write_text("print('safe')\n", encoding="utf-8")
    with pytest.raises(SystemExit) as exc:
        main([str(target), "--apply", "--no-history"])
    assert exc.value.code == 2


def test_apply_writes_fix_then_reports_rescan_result(tmp_path, capsys):
    target = tmp_path / "network.py"
    target.write_text(
        "import requests\nrequests.get(url, verify=False)\n",
        encoding="utf-8",
    )

    assert main([str(target), "--fix", "--apply", "--no-history"]) == 0
    assert "verify=True" in target.read_text(encoding="utf-8")
    assert "TLS-001" not in capsys.readouterr().out


def test_fix_preview_keeps_json_output_valid(tmp_path, capsys):
    target = tmp_path / "network.py"
    target.write_text(
        "import requests\nrequests.get(url, verify=False)\n",
        encoding="utf-8",
    )
    assert main([str(target), "--fix", "--json", "--no-history"]) == 1
    captured = capsys.readouterr()
    import json

    payload = json.loads(captured.out)
    assert payload["findings"][0]["rule"] == "TLS-001"
    assert "verify=True" in captured.err
