from pathlib import Path
import pytest
from toker.core.scanner import SecretScanner
from toker.remediation.scrubber import scrub_secrets_in_files


def test_scrub_secrets(tmp_path: Path):
    sample_file = tmp_path / "leaked.env"
    fake_key = "sk-proj-9999999999abcdefghijklmnopqrstuvwxyz123456"
    sample_file.write_text(f"API_SECRET={fake_key}\n")

    scanner = SecretScanner(target_path=tmp_path)
    summary = scanner.run_scan()

    assert len(summary.findings) >= 1
    count = scrub_secrets_in_files(summary.findings, root_path=tmp_path, create_backup=True)

    assert count >= 1
    content_after = sample_file.read_text()
    assert fake_key not in content_after
    assert "[REDACTED_BY_TOKER" in content_after

    # Backup file check
    backup_file = tmp_path / "leaked.env.toker.bak"
    assert backup_file.is_file()
