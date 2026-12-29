from __future__ import annotations

import json

from cedjscan.cli import main
from cedjscan.report import build_report
from cedjscan.sarif import build_sarif
from cedjscan.result_models import ScanResult
from cedjscan.rule_metadata import confidence_for


def test_experimental_rules_are_never_high_confidence():
    result = ScanResult()
    result.add("app.py", 10, "IDOR-001", "moyenne", "candidate", "review", confidence="high")
    result.add("app.py", 20, "DATA-001", "moyenne", "candidate", "review", confidence="high")
    for index, rule in enumerate(("DB-001", "DB-002", "DB-003", "DB-004", "DB-005"), 30):
        result.add("schema.sql", index, rule, "haute", "candidate", "review", confidence="high")
    assert [finding.confidence for finding in result.findings] == ["low"] * 7
    sarif = build_sarif(build_report(result))
    properties = {item["ruleId"]: item["properties"] for item in sarif["runs"][0]["results"]}
    assert properties["IDOR-001"]["experimental"] is True
    assert properties["DATA-001"]["confidence"] == "low"
    assert all(properties[f"DB-00{index}"]["confidence"] == "low" for index in range(1, 6))
    assert all(properties[f"DB-00{index}"]["experimental"] is True for index in range(1, 6))


def test_confidence_uses_evidence_not_severity():
    direct_flow = [
        {"kind": "source", "label": "request.args.get('url')", "file": "app.py", "line": 2},
        {"kind": "sink", "label": "requests.get(url)", "file": "app.py", "line": 3},
    ]
    assert confidence_for("SSRF-001", direct_flow) == "high"
    assert confidence_for("SQLI-002", []) == "medium"
    assert confidence_for("UPLOAD-003", direct_flow) == "low"


def test_minimum_confidence_filter_keeps_only_matching_levels():
    result = ScanResult()
    result.add("app.py", 1, "TLS-001", "haute", "TLS", "verify=True")
    result.add("app.py", 2, "SQLI-002", "critique", "SQL", "parameterize")
    result.add("app.py", 3, "IDOR-001", "moyenne", "IDOR", "review")
    assert [item.confidence for item in result.findings] == ["high", "medium", "low"]

    result.filter_confidence("medium")
    assert [item.rule for item in result.findings] == ["TLS-001", "SQLI-002"]


def test_cli_min_confidence_filters_json_report(tmp_path, capsys):
    target = tmp_path / "mixed.py"
    target.write_text(
        "from flask import request\n"
        "def run(cursor):\n"
        "    user_id = request.args.get('id')\n"
        '    cursor.execute(f"SELECT * FROM users WHERE id = {user_id}")\n'
        "    Document.query.filter_by(id=user_id).delete()\n",
        encoding="utf-8",
    )
    status = main([
        str(target), "--json", "--no-history", "--min-confidence", "high",
    ])
    assert status in {0, 1}
    payload = json.loads(capsys.readouterr().out)
    assert payload["filters"]["min_confidence"] == "high"
    assert payload["findings"]
    assert all(item["confidence"] == "high" for item in payload["findings"])
    assert all(item["rule"] != "IDOR-001" for item in payload["findings"])
