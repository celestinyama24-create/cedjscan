from pathlib import Path
import json
import runpy

_bench = runpy.run_path(str(Path(__file__).with_name("reference_bench.py")))
check_gate = _bench["check_gate"]
evaluate_reference = _bench["evaluate_reference"]


def test_reference_review_baselines_have_expected_false_alert_budgets():
    allowlist = json.loads(
        (Path(__file__).parent / "fixtures/reference_benchmarks/reviewed_findings.json")
        .read_text(encoding="utf-8")
    )["projects"]
    assert len(allowlist["pygoat"]["findings"]) == 69
    assert sum(
        item["classification"] == "false_positive"
        for item in allowlist["pygoat"]["findings"]
    ) == 12
    assert len(allowlist["vulpy_bad"]["findings"]) == 13
    assert len(allowlist["vulpy_good"]["findings"]) == 10
    assert len(allowlist["flask_webgoat"]["findings"]) == 8


def test_reference_gate_fails_on_an_unreviewed_finding_or_low_recall():
    broken = {
        "recall": 0.50,
        "false_alerts": 1,
        "missing_required_rules": [],
        "unexpected_findings": 1,
    }
    assert check_gate(broken, min_recall=0.90, max_false_alerts=0) is False
