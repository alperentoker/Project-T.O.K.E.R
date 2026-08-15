import os
from pathlib import Path
import pytest
from toker.core.scanner import SecretScanner


def test_scanner_detection(tmp_path: Path):
    # Create dummy file with fake secrets
    sample_file = tmp_path / "test_config.py"
    sample_file.write_text(
        'OPENAI_KEY = "sk-proj-1234567890abcdefghijklmnopqrstuvwxyz123456"\n'
        'AWS_KEY = "AKIA1234567890ABCDEF"\n'
        'SAFE_VAR = "hello_world"\n'
    )

    scanner = SecretScanner(target_path=tmp_path)
    summary = scanner.run_scan()

    assert summary.total_files_scanned == 1
    assert summary.total_secrets_found >= 2

    rules_found = [f.rule_id for f in summary.findings]
    assert "OPENAI_API_KEY" in rules_found
    assert "AWS_ACCESS_KEY" in rules_found
