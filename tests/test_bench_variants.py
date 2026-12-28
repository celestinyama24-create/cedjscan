from pathlib import Path
import runpy

_generator = runpy.run_path(str(Path(__file__).with_name("bench_variants.py")))
generate_variants = _generator["generate_variants"]
evaluate_variants = _generator["evaluate_variants"]
RULES = _generator["RULES"]


def test_every_active_rule_has_at_least_five_generated_variants():
    variants = generate_variants()
    assert set({variant["family"] for variant in variants}) == set(RULES)
    assert all(
        sum(variant["family"] == family for variant in variants) >= 5
        for family in RULES
    )


def test_variant_registry_covers_all_active_rule_ids():
    expected = {
        "SQLI-001", "SQLI-002", "CMD-001", "CMD-002", "CMD-003",
        "XSS-001", "XSS-002", "XSS-003", "XSS-010", "SSRF-001",
        "REDIR-001", "COOKIE-001", "COOKIE-002", "COOKIE-003", "COOKIE-004",
        "IDOR-001", "SEC-001", "SEC-002", "CRYPTO-001", "CRYPTO-002",
        "DESER-001", "DESER-002", "EVAL-001", "EVAL-002", "JWT-001",
        "JWT-002", "ARCHIVE-001", "TMP-001", "PATH-001", "XXE-001",
        "CSRF-001", "TLS-001", "TLS-002", "TLS-003", "CFG-001",
        "CFG-002", "CFG-003", "UPLOAD-001", "UPLOAD-002", "UPLOAD-003",
        "PARSE-001", "DEP-001", "DATA-001",
    }
    assert {rule for rules in RULES.values() for rule in rules} == expected


def test_variant_report_lists_missed_variants_for_every_active_rule():
    report = evaluate_variants()
    expected_rule_ids = {rule for rules in RULES.values() for rule in rules}
    assert report["total_variants"] == 5 * len(RULES)
    assert set(report["by_family"]) == set(RULES)
    assert set(report["by_rule"]) == expected_rule_ids
    assert all(
        values["tested"] == 5 and isinstance(values["missed"], list)
        for values in report["by_family"].values()
    )
    assert all(
        values["tested"] == 5 and isinstance(values["missed"], list)
        for values in report["by_rule"].values()
    )
