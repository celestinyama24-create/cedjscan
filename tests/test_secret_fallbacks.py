from pathlib import Path

from secuscan.scanner import scan_directory


CORPUS = Path(__file__).parent / "fixtures" / "labelled_corpus"


def _rules(tmp_path: Path, source: str) -> set[str]:
    target = tmp_path / "secret_settings.py"
    target.write_text(source, encoding="utf-8")
    result = scan_directory(target)
    return {finding.rule for finding in result.findings}


def _fixture_rules(path: Path) -> set[str]:
    result = scan_directory(path)
    return {finding.rule for finding in result.findings}


def test_detects_or_fallback_secret_key():
    rules = _fixture_rules(CORPUS / "vulnerable" / "secret_key_or_fallback.py")
    assert "SEC-001" in rules


def test_detects_getenv_default_secret_key():
    rules = _fixture_rules(CORPUS / "vulnerable" / "secret_key_getenv_default.py")
    assert "SEC-001" in rules


def test_accepts_required_environment_secret():
    rules = _fixture_rules(CORPUS / "clean" / "secret_key_environment_required.py")
    assert "SEC-001" not in rules


def test_accepts_environment_lookup_without_literal_fallback():
    rules = _fixture_rules(CORPUS / "clean" / "secret_key_getenv_without_default.py")
    assert "SEC-001" not in rules


def test_detects_os_environ_get_literal_fallback(tmp_path):
    rules = _rules(
        tmp_path,
        'import os\nSECRET_KEY = os.environ.get("SECRET_KEY", "hardcoded-fallback-secret")\n',
    )
    assert "SEC-001" in rules


def test_detects_keyword_default_fallback(tmp_path):
    rules = _rules(
        tmp_path,
        'import os\nSECRET_KEY = os.getenv("SECRET_KEY", default="hardcoded-key-default")\n',
    )
    assert "SEC-001" in rules


def test_ignores_placeholder_and_url_fallbacks(tmp_path):
    rules = _rules(
        tmp_path,
        'import os\n'
        'SECRET_KEY = os.getenv("SECRET_KEY") or "your-secret-key-here"\n'
        'JWT_SECRET = os.getenv("JWT_SECRET", "https://example.test/key")\n',
    )
    assert "SEC-001" not in rules


def test_ignores_non_secret_environment_fallback(tmp_path):
    rules = _rules(
        tmp_path,
        'import os\nDATABASE_URL = os.getenv("DATABASE_URL") or "postgresql://db.example.test/app"\n',
    )
    assert "SEC-001" not in rules
