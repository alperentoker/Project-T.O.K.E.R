"""
Secret Redaction & Scrubber utility for Project T.O.K.E.R.
"""

from pathlib import Path
from typing import List
from toker.core.models import SecretFinding


def scrub_secrets_in_files(findings: List[SecretFinding], root_path: Path, create_backup: bool = True) -> int:
    """
    Replaces exposed raw secrets in target files with '[REDACTED_BY_TOKER]'.
    Returns total count of redacted instances.
    """
    redacted_count = 0
    # Group findings by file_path
    findings_by_file = {}
    for f in findings:
        findings_by_file.setdefault(f.file_path, []).append(f)

    for rel_path, file_findings in findings_by_file.items():
        abs_path = root_path / rel_path
        if not abs_path.is_file():
            continue

        try:
            with open(abs_path, "r", encoding="utf-8", errors="ignore") as f:
                content = f.read()

            if create_backup:
                backup_path = abs_path.with_suffix(abs_path.suffix + ".toker.bak")
                with open(backup_path, "w", encoding="utf-8") as f_bak:
                    f_bak.write(content)

            new_content = content
            for finding in file_findings:
                if finding.raw_match and finding.raw_match in new_content:
                    replacement = f"[REDACTED_BY_TOKER_{finding.rule_id}]"
                    new_content = new_content.replace(finding.raw_match, replacement)
                    redacted_count += 1

            with open(abs_path, "w", encoding="utf-8") as f:
                f.write(new_content)

        except Exception:
            pass

    return redacted_count
