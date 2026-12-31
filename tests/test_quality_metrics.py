"""Tests for AST-based function complexity and size gates."""
from __future__ import annotations

from pathlib import Path

from tools.check_complexity import _function_metrics, violations


def test_complexity_counts_branches_boolean_operators_and_comprehensions(tmp_path):
    source = """
def sample(value, items):
    if value and items:
        for item in items:
            if item:
                value = item
    return [item for item in items if item]
"""
    metrics = _function_metrics(Path("sample.py"), source)
    assert metrics[0].complexity == 7
    assert not violations(metrics, max_complexity=7)


def test_nested_functions_are_measured_separately():
    source = """
def outer():
    def inner(value):
        if value:
            return True
        return False
    return inner(1)
"""
    metrics = _function_metrics(Path("nested.py"), source)
    by_name = {metric.name: metric for metric in metrics}
    assert by_name["outer"].complexity == 1
    assert by_name["inner"].complexity == 2


def test_size_and_complexity_violations_are_reported():
    body = "\n".join(f"    value_{index} = {index}" for index in range(105))
    source = f"def too_long():\n{body}\n"
    metrics = _function_metrics(Path("large.py"), source)
    failures = violations(metrics, max_complexity=1, max_lines=100)
    assert any("lignes > 100" in failure for failure in failures)


def test_async_function_and_match_cases_are_measured():
    source = """
async def choose(value):
    match value:
        case 1:
            return "one"
        case 2 if value > 0:
            return "two"
        case _:
            return "other"
"""
    metrics = _function_metrics(Path("match.py"), source)
    assert metrics[0].complexity == 4
