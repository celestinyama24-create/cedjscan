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


def test_manifest_without_application_and_non_exported_components_are_ignored(tmp_path):
    target = tmp_path / "AndroidManifest.xml"
    target.write_text("<manifest><uses-sdk /></manifest>", encoding="utf-8")
    assert not scan_directory(target).findings
    target.write_text(
        '<manifest xmlns:android="http://schemas.android.com/apk/res/android">'
        '<application android:allowBackup="false"><meta-data android:name="x" android:value="y" />'
        '<service android:name=".PrivateService" android:exported="false" />'
        '</application></manifest>',
        encoding="utf-8",
    )
    assert not scan_directory(target).findings


def test_manifest_provider_permission_and_launcher_activity_are_accepted(tmp_path):
    target = tmp_path / "AndroidManifest.xml"
    target.write_text(
        '<manifest xmlns:android="http://schemas.android.com/apk/res/android">'
        '<application android:allowBackup="false">'
        '<provider android:name=".SafeProvider" android:exported="true" '
        'android:readPermission="com.example.READ" />'
        '<activity android:name=".MainActivity" android:exported="true">'
        '<intent-filter><action android:name="android.intent.action.MAIN" />'
        '<category android:name="android.intent.category.LAUNCHER" />'
        '<data android:scheme="https" android:host="example.org" />'
        '</intent-filter></activity>'
        '<activity android:name=".WebActivity" android:exported="true" '
        'android:permission="com.example.permission.WEB">'
        '<intent-filter><data android:scheme="https" android:host="example.org" />'
        '</intent-filter></activity>'
        '</application></manifest>',
        encoding="utf-8",
    )
    result = scan_directory(target)
    assert not [item for item in result.findings if item.rule.startswith("ANDROID-")]


def test_dart_comment_lexer_handles_block_comments_triple_strings_and_escaped_quotes(tmp_path):
    target = tmp_path / "comments.dart"
    target.write_text(
        '/* http://ignored.example.invalid */\n'
        'const text = """a // remains in string""";\n'
        r"""const escaped = "quote: \" ok"; // comment ends here""" + "\n"
        'const api = "http://api.example.net";\n',
        encoding="utf-8",
    )
    result = scan_directory(target)
    findings = [item for item in result.findings if item.rule == "ANDROID-003"]
    assert len(findings) == 1
    assert findings[0].line == 4


def test_dart_local_http_and_unreadable_file_handling(tmp_path, monkeypatch):
    target = tmp_path / "local.dart"
    target.write_text('const local = "http://localhost:8080";\n', encoding="utf-8")
    assert not scan_directory(target).findings
    original = Path.read_text

    def unreadable(path, *args, **kwargs):
        if path == target:
            raise OSError("permission denied")
        return original(path, *args, **kwargs)

    monkeypatch.setattr(Path, "read_text", unreadable)
    assert any(item.rule == "PARSE-001" for item in scan_directory(target, use_cache=False).findings)


def test_unprotected_exported_activity_without_custom_scheme_is_reported(tmp_path):
    target = tmp_path / "AndroidManifest.xml"
    target.write_text(
        '<manifest xmlns:android="http://schemas.android.com/apk/res/android">'
        '<application android:allowBackup="false">'
        '<activity android:name=".InternalActivity" android:exported="true" />'
        '</application></manifest>',
        encoding="utf-8",
    )
    result = scan_directory(target)
    assert "ANDROID-002" in {item.rule for item in result.findings}
