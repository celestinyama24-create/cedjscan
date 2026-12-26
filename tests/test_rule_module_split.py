"""Tests for the extracted file-family rule modules."""
from cedjscan import config_rules, scanner, template_rules


def test_scanner_delegates_template_and_config_files_to_rule_modules():
    assert scanner.scan_template_file is template_rules.scan_template_file
    assert scanner.scan_config_file is config_rules.scan_config_file
    assert scanner._has_database_url_credentials is config_rules._has_database_url_credentials
