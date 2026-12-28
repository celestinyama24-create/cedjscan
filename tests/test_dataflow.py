from __future__ import annotations

import json

import pytest

from cedjscan.cli import _print_text
from cedjscan.report import build_report
from cedjscan.sarif import build_sarif
from cedjscan.scanner import scan_directory


DATAFLOW_CASES = [
    (
        "from flask import request\nimport requests\ndef run():\n    return requests.get(request.args.get('url'))\n",
        "SSRF-001",
    ),
    (
        "from flask import request\nimport requests\ndef run():\n    url = request.args.get('url')\n    return requests.get(url)\n",
        "SSRF-001",
    ),
    (
        "from flask import request\ndef run(cursor):\n    cursor.execute(f\"SELECT * FROM users WHERE id = {request.args.get('id')}\")\n",
        "SQLI-001",
    ),
    (
        "from flask import request\ndef run(cursor):\n    user_id = request.args.get('id')\n    query = 'SELECT * FROM users WHERE id = ' + user_id\n    cursor.execute(query)\n",
        "SQLI-002",
    ),
    (
        "from flask import request\ndef run():\n    path = request.args.get('file')\n    return open(path).read()\n",
        "PATH-001",
    ),
    (
        "from flask import request, redirect\ndef run():\n    target = request.args.get('next')\n    return redirect(target)\n",
        "REDIR-001",
    ),
    (
        "from flask import request\nfrom markupsafe import Markup\ndef run():\n    value = request.args.get('name')\n    return Markup(value)\n",
        "XSS-001",
    ),
    (
        "from flask import request\ndef run():\n    document_id = request.args.get('id')\n    Document.query.filter_by(id=document_id).delete()\n",
        "IDOR-001",
    ),
    (
        "from django.views.decorators.csrf import csrf_exempt\n@csrf_exempt\ndef update(request):\n    return save(request.POST)\n",
        "CSRF-001",
    ),
    (
        "DEBUG = True\n",
        "CFG-001",
    ),
]


@pytest.mark.parametrize(("source", "rule"), DATAFLOW_CASES)
def test_findings_have_source_to_sink_dataflow(tmp_path, source, rule):
    path = tmp_path / "target.py"
    path.write_text(source, encoding="utf-8")
    result = scan_directory(path)
    finding = next(item for item in result.findings if item.rule == rule)

    assert len(finding.dataflow) >= 2
    assert finding.dataflow[0]["kind"] == "source"
    assert finding.dataflow[-1]["kind"] == "sink"
    assert all(step.get("label") for step in finding.dataflow)
    assert all(step.get("file") == str(path) for step in finding.dataflow)


def test_json_text_and_sarif_exports_preserve_dataflow(tmp_path, capsys):
    path = tmp_path / "target.py"
    path.write_text(
        "from flask import request\nimport requests\n"
        "def run():\n    url = request.args.get('url')\n    return requests.get(url)\n",
        encoding="utf-8",
    )
    result = scan_directory(path)
    payload = build_report(result, target=str(path), language="fr")
    serialized = json.loads(json.dumps(payload, ensure_ascii=False))
    finding = serialized["findings"][0]
    assert finding["dataflow"][0]["kind"] == "source"
    assert finding["dataflow"][-1]["kind"] == "sink"

    _print_text(result, "fr")
    assert "Flux de données" in capsys.readouterr().out

    sarif = build_sarif(payload)
    sarif_result = sarif["runs"][0]["results"][0]
    assert sarif_result["codeFlows"][0]["threadFlows"][0]["locations"]
    assert len(sarif_result["codeFlows"][0]["threadFlows"][0]["locations"]) >= 2


def test_json_report_schema_is_bumped_for_dataflow():
    payload = build_report(type("Result", (), {"findings": []})())
    assert payload["schema_version"] == "1.3"
