"""Tests de la migration douce du namespace Python CEDJSCAN."""
import cedjscan
import cedjscan.scanner as canonical_scanner
import secuscan
import secuscan.scanner as legacy_scanner


def test_cedjscan_is_the_canonical_package():
    assert cedjscan.__name__ == "cedjscan"
    assert callable(canonical_scanner.scan_directory)


def test_secuscan_imports_are_aliases_to_cedjscan():
    assert secuscan.__version__ == cedjscan.__version__
    assert legacy_scanner is canonical_scanner
    assert secuscan.scanner is canonical_scanner
