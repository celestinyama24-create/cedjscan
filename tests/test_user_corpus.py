"""Six phase-0 acceptance tests for the user-provided labelled corpus."""
from pathlib import Path

from cedjscan.scanner import scan_directory


ROOT = Path(__file__).parent / "fixtures" / "user_corpus"


def _rule_count(filename: str, rule: str) -> int:
    result = scan_directory(ROOT / filename)
    return sum(finding.rule == rule for finding in result.findings)


def test_redir_vulnerable_cases_are_all_detected():
    assert _rule_count("redir_vuln.py", "REDIR-001") == 4


def test_redir_safe_cases_have_no_false_positive():
    assert _rule_count("redir_safe.py", "REDIR-001") == 0


def test_cookie_vulnerable_cases_are_all_detected():
    assert _rule_count("cookie_vuln.py", "COOKIE-001") == 4


def test_cookie_safe_cases_have_no_false_positive():
    assert _rule_count("cookie_safe.py", "COOKIE-001") == 0


def test_idor_vulnerable_cases_are_all_detected():
    assert _rule_count("idor_vuln.py", "IDOR-001") == 7


def test_idor_safe_cases_have_no_false_positive():
    assert _rule_count("idor_safe.py", "IDOR-001") == 0
