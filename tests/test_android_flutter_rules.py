from pathlib import Path

from cedjscan.scanner import scan_directory

FIXTURES = Path(__file__).parent / "fixtures" / "android_flutter"
EXPECTED = {
    "01_allow_backup.xml": "ANDROID-001",
    "02_exported_service.xml": "ANDROID-002",
    "03_cleartext.xml": "ANDROID-003",
    "04_custom_scheme.xml": "ANDROID-004",
    "05_http_endpoint.dart": "ANDROID-003",
    "06_shared_preferences_secret.dart": "ANDROID-005",
}


def test_six_vulnerable_android_flutter_cases_are_detected():
    for filename, rule in EXPECTED.items():
        source = FIXTURES / "vulnerable" / filename
        if source.suffix == ".xml":
            import tempfile
            with tempfile.TemporaryDirectory() as directory:
                target = Path(directory) / "AndroidManifest.xml"
                target.write_text(source.read_text(encoding="utf-8"), encoding="utf-8")
                result = scan_directory(target)
        else:
            result = scan_directory(source)
        observed = {finding.rule for finding in result.findings}
        assert rule in observed, (filename, sorted(observed))


def test_six_safe_android_flutter_cases_produce_no_android_findings():
    android_rules = {
        "ANDROID-001", "ANDROID-002", "ANDROID-003", "ANDROID-004", "ANDROID-005"
    }
    for path in sorted((FIXTURES / "clean").iterdir()):
        if path.suffix == ".xml":
            import tempfile
            with tempfile.TemporaryDirectory() as directory:
                target = Path(directory) / "AndroidManifest.xml"
                target.write_text(path.read_text(encoding="utf-8"), encoding="utf-8")
                result = scan_directory(target)
        else:
            result = scan_directory(path)
        observed = {finding.rule for finding in result.findings}
        assert not observed.intersection(android_rules), (path.name, sorted(observed))


def test_dart_http_url_is_detected_but_comment_is_ignored(tmp_path):
    target = tmp_path / "network.dart"
    target.write_text(
        '// http://comment.example.invalid is not executable\n'
        'const api = "http://api.example.net/v1";\n',
        encoding="utf-8",
    )
    result = scan_directory(target)
    findings = [item for item in result.findings if item.rule == "ANDROID-003"]
    assert len(findings) == 1
    assert findings[0].line == 2


def test_dart_https_and_secure_storage_do_not_trigger_shared_preferences_rule(tmp_path):
    target = tmp_path / "secure.dart"
    target.write_text(
        'const api = "https://api.example.net";\n'
        "await storage.write(key: 'auth_token', value: token);\n",
        encoding="utf-8",
    )
    result = scan_directory(target)
    assert not [item for item in result.findings if item.rule.startswith("ANDROID-")]


def test_android_manifest_malformed_xml_becomes_parse_finding(tmp_path):
    target = tmp_path / "AndroidManifest.xml"
    target.write_text("<manifest><application>", encoding="utf-8")
    result = scan_directory(target)
    assert any(item.rule == "PARSE-001" for item in result.findings)


def test_experimental_android_rules_are_low_confidence():
    from cedjscan.result_models import ScanResult

    result = ScanResult()
    for index, rule in enumerate(
        ("ANDROID-001", "ANDROID-002", "ANDROID-003", "ANDROID-004", "ANDROID-005"),
        start=1,
    ):
        result.add("AndroidManifest.xml", index, rule, "haute", "test", "review", confidence="high")
    assert {finding.confidence for finding in result.findings} == {"low"}
