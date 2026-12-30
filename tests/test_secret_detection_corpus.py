from pathlib import Path
import subprocess

import pytest

from secuscan.scanner import scan_directory


ALPHABET = "A7b9C2d4E6f8G1h3J5k0LmNqPrStUvWxYz"


def _payload(seed: int, length: int = 40) -> str:
    return "".join(ALPHABET[(index * 11 + seed * 7) % len(ALPHABET)] for index in range(length))


def _positive_corpus() -> list[str]:
    samples = []
    for index in range(10):
        samples.append(f"bot_ref_{index} = '12345678:{_payload(index)}'")
    for index in range(10):
        samples.append(f"stripe_ref_{index} = '{'sk_test_' if index == 0 else 'sk_live_'}{_payload(index + 10, 28)}'")
    for index in range(6):
        samples.append(f"gh_ref_{index} = '{'github_pat_' if index == 0 else 'ghp_'}{_payload(index + 20)}'")
    for index in range(5):
        samples.append(
            f"jwt_ref_{index} = 'eyJ{_payload(index, 16)}.{_payload(index + 2, 18)}.{_payload(index + 4, 18)}'"
        )
    for index in range(4):
        samples.append(f"AWS_SECRET_ACCESS_KEY_{index} = '{_payload(index + 25)}'")
    for index in range(5):
        samples.append(f"credential_blob_{index} = '{_payload(index + 30, 48)}'")
    return samples


def _negative_corpus() -> list[str]:
    return [
        "BOT_TOKEN=your_bot_token_here",
        "STRIPE_SECRET=sk_live_example",
        "GITHUB_TOKEN=ghp_example",
        "API_KEY=change_me",
        "PASSWORD=replace-this-value",
        "TOKEN = '${TOKEN}'",
        "SECRET_KEY=$SECRET_KEY",
        "credential='placeholder'",
        "api_key='dummy-value'",
        "bot_token='12345678:short'",
        "stripe_ref='sk_live_1234567890'",
        "github_ref='ghp_1234567890'",
        "jwt_ref='eyJabc.def.ghi'",
        "endpoint='https://example.test/api/token'",
        "callback_url='https://service.test/token'",
        "token_url='https://service.test/token'",
        "username='celestin'",
        "tokenizer='bert'",
        "session_name='frontend-session'",
        "client_id='public-client-id'",
        "access_key_id='public-access-key-id'",
        "jwt_algorithm='HS256'",
        "secret_name='example'",
        "password=''",
        "password=None",
        "api_key=api_key",
        "token=os.getenv('TOKEN')",
        "credential='a' * 64",
        "secret='aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa'",
        "password='11111111111111111111111111111111'",
        "token='your-secret-key-here'",
        "api_key='replace_me_with_a_real_key'",
        "stripe_key='sk_test_example'",
        "github_pat='github_pat_example'",
        "bot_token='00000000:example'",
        "jwt='eyJhbGciOiJub25lIn0.e30.signature'",
        "documentation='Authorization: Bearer example-token'",
        "hash='0123456789abcdef0123456789abcdef'",
        "public_key='ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAA'",
        "message='This is ordinary application configuration text.'",
    ]


@pytest.mark.parametrize("source", _positive_corpus())
def test_detects_synthetic_provider_tokens_and_high_entropy_secrets(tmp_path: Path, source: str):
    target = tmp_path / "sample.py"
    target.write_text(source + "\n", encoding="utf-8")
    result = scan_directory(target)
    assert any(item.rule == "SEC-001" for item in result.findings)


@pytest.mark.parametrize("source", _negative_corpus())
def test_ignores_examples_placeholders_and_non_secrets(tmp_path: Path, source: str):
    target = tmp_path / "sample.py"
    target.write_text(source + "\n", encoding="utf-8")
    result = scan_directory(target)
    assert not any(item.rule == "SEC-001" for item in result.findings)


def test_secret_finding_never_reproduces_token_value(tmp_path: Path):
    token = "ghp_" + _payload(3)
    target = tmp_path / "sample.py"
    target.write_text(f"opaque = '{token}'\n", encoding="utf-8")
    result = scan_directory(target)
    finding = next(item for item in result.findings if item.rule == "SEC-001")
    assert token not in finding.message
    assert token not in finding.fix


def test_optional_git_history_scan_finds_removed_secret_without_printing_it(tmp_path: Path):
    from cedjscan.git_history import scan_git_history
    from secuscan.scanner import ScanResult

    subprocess.run(["git", "init", str(tmp_path)], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(tmp_path), "config", "user.email", "cedjscan-test@example.invalid"], check=True)
    subprocess.run(["git", "-C", str(tmp_path), "config", "user.name", "CEDJSCAN Test"], check=True)
    target = tmp_path / "settings.py"
    target.write_text("value = 'safe-example'\n", encoding="utf-8")
    subprocess.run(["git", "-C", str(tmp_path), "add", "settings.py"], check=True)
    subprocess.run(["git", "-C", str(tmp_path), "commit", "-m", "safe baseline"], check=True, capture_output=True)

    token = "ghp_" + _payload(9)
    target.write_text(f"opaque_value = '{token}'\n", encoding="utf-8")
    subprocess.run(["git", "-C", str(tmp_path), "add", "settings.py"], check=True)
    subprocess.run(["git", "-C", str(tmp_path), "commit", "-m", "temporary credential"], check=True, capture_output=True)
    target.write_text("value = 'safe-example'\n", encoding="utf-8")
    subprocess.run(["git", "-C", str(tmp_path), "add", "settings.py"], check=True)
    subprocess.run(["git", "-C", str(tmp_path), "commit", "-m", "remove exposed credential"], check=True, capture_output=True)

    result = ScanResult()
    assert scan_git_history(tmp_path, result) >= 1
    finding = next(item for item in result.findings if item.rule == "SEC-001")
    assert finding.file == "git-history:settings.py"
    assert token not in finding.message
    assert token not in finding.fix


def test_git_history_scan_enforces_output_size_limit(tmp_path: Path):
    from cedjscan.git_history import GitHistoryScanError, scan_git_history
    from secuscan.scanner import ScanResult

    subprocess.run(["git", "init", str(tmp_path)], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(tmp_path), "config", "user.email", "cedjscan-test@example.invalid"], check=True)
    subprocess.run(["git", "-C", str(tmp_path), "config", "user.name", "CEDJSCAN Test"], check=True)
    target = tmp_path / "large.txt"
    target.write_text("x" * (8 * 1024 * 1024 + 1), encoding="utf-8")
    subprocess.run(["git", "-C", str(tmp_path), "add", "large.txt"], check=True)
    subprocess.run(["git", "-C", str(tmp_path), "commit", "-m", "large history fixture"], check=True, capture_output=True)

    with pytest.raises(GitHistoryScanError, match="8 Mio"):
        scan_git_history(tmp_path, ScanResult())
