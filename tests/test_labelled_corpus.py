"""Tests du corpus de sécurité labellisé."""
import json
from pathlib import Path

import pytest

from secuscan.scanner import scan_directory

CORPUS = Path(__file__).parent / "fixtures" / "labelled_corpus"
MANIFEST = CORPUS / "manifest.json"
_DATA = json.loads(MANIFEST.read_text(encoding="utf-8"))


@pytest.mark.parametrize("case,expected_groups", sorted(_DATA["vulnerable"].items()))
def test_labelled_vulnerable_cases_trigger_expected_rule(case, expected_groups):
    result = scan_directory(CORPUS / "vulnerable" / case)
    observed = {finding.rule for finding in result.findings}
    assert all(observed.intersection(group) for group in expected_groups), (
        f"{case}: groupe(s) attendu(s) non détecté(s); observées={sorted(observed)}"
    )


@pytest.mark.parametrize("case", sorted(_DATA["clean"]))
def test_labelled_clean_cases_produce_no_findings(case):
    result = scan_directory(CORPUS / "clean" / case)
    assert not result.findings, [
        (finding.rule, finding.file, finding.line, finding.message)
        for finding in result.findings
    ]
