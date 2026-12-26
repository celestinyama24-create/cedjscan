from pathlib import Path

from secuscan.scanner import scan_directory


CORPUS = Path(__file__).parent / "fixtures" / "labelled_corpus"


def _rules(path: Path) -> set[str]:
    result = scan_directory(path)
    return {finding.rule for finding in result.findings}


def test_detects_or_fallback_secret_key():
    rules = _rules(CORPUS / "vulnerable" / "secret_key_or_fallback.py")
    assert "SEC-001" in rules


def test_detects_getenv_default_secret_key():
    rules = _rules(CORPUS / "vulnerable" / "secret_key_getenv_default.py")
    assert "SEC-001" in rules


def test_accepts_required_environment_secret():
    rules = _rules(CORPUS / "clean" / "secret_key_environment_required.py")
    assert "SEC-001" not in rules


def test_accepts_environment_lookup_without_literal_fallback():
    rules = _rules(CORPUS / "clean" / "secret_key_getenv_without_default.py")
    assert "SEC-001" not in rules
