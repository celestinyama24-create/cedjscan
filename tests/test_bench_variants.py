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
