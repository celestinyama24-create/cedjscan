from pathlib import Path
import runpy

_generator = runpy.run_path(str(Path(__file__).with_name("bench_variants.py")))
generate_variants = _generator["generate_variants"]
evaluate_variants = _generator["evaluate_variants"]


def test_every_measured_rule_family_has_at_least_five_generated_variants():
    variants = generate_variants()
    by_family = {}
    for variant in variants:
        by_family.setdefault(variant["family"], []).append(variant)
    assert set(by_family) == {"SQLI", "CMD", "XSS", "SSRF", "REDIR", "COOKIE", "IDOR"}
    assert all(len(items) >= 5 for items in by_family.values())


def test_variant_report_lists_missed_variants():
    report = evaluate_variants()
    assert report["total_variants"] == 35
    assert all(
        values["tested"] == 5 and isinstance(values["missed"], list)
        for values in report["by_family"].values()
    )
