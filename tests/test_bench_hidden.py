from pathlib import Path
import runpy

_bench = runpy.run_path(str(Path(__file__).with_name("bench_hidden.py")))
check_thresholds = _bench["check_thresholds"]
evaluate_hidden = _bench["evaluate_hidden"]


def test_hidden_benchmark_contains_exactly_thirty_vulnerable_and_clean_cases():
    report = evaluate_hidden()
    assert report["vulnerable_cases"] == 30
    assert report["clean_cases"] == 30
    assert set(report["by_family"]) == {
        "SQLI", "CMD", "XSS", "SSRF", "REDIR", "COOKIE", "IDOR"
    }


def test_quality_gate_fails_when_a_rule_is_deliberately_broken():
    deliberately_broken = {
        "by_family": {
            "SQLI": {
                "recall": 0.0,
                "false_alerts": 2,
            }
        }
    }
    gate = check_thresholds(
        deliberately_broken,
        {"SQLI": {"min_recall": 0.80, "max_false_alerts": 0}},
    )
    assert gate["passed"] is False
    assert len(gate["failures"]) == 2
