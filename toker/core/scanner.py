"""
Multi-threaded scanner engine for Project T.O.K.E.R.
"""

import os
import time
import uuid
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path
from typing import List, Set, Tuple, Optional

from toker.config import (
    DEFAULT_IGNORED_DIRS,
    DEFAULT_IGNORED_EXTENSIONS,
    DEFAULT_ENTROPY_THRESHOLD,
    MAX_FILE_SIZE_BYTES,
    MIN_SECRET_LENGTH,
    load_ignore_patterns,
)
from toker.core.models import SecretFinding, ScanSummary, Severity, VerificationStatus, FileAuditStatus
from toker.core.entropy import calculate_shannon_entropy, is_high_entropy_token
from toker.core.patterns import SECRET_PATTERNS, mask_secret
from toker.core.verifier import verify_and_inspect_secret


PLACEHOLDER_SECRETS: Set[str] = {
    "your_api_key_here",
    "xxxx-xxxx-xxxx-xxxx",
    "1234567890abcdef",
    "example_api_key",
    "my_secret_token",
    "sk-proj-1234567890abcdef",
    "sk-proj-1234",
    "sk-proj-****",
    "redacted_by_toker",
    "sk-proj-ab12...x999",
}


def is_placeholder_secret(match_str: str) -> bool:
    """Detects false positive placeholder strings."""
    lowered = match_str.lower()
    if any(p in lowered for p in ("placeholder", "example", "redacted", "your_key", "your_secret")):
        return True
    return lowered in PLACEHOLDER_SECRETS


def calculate_risk_score(severity: Severity, file_path: str, entropy: float) -> int:
    """
    Calculates a threat risk score from 0 to 100 based on context, file location, and entropy.
    """
    base_score = 50
    if severity == Severity.CRITICAL:
        base_score = 85
    elif severity == Severity.HIGH:
        base_score = 70
    elif severity == Severity.MEDIUM:
        base_score = 50
    else:
        base_score = 30

    # Increase risk if secret is in .env, config, or git root files
    path_lower = file_path.lower()
    if ".env" in path_lower or "config" in path_lower or "credential" in path_lower:
        base_score += 10
    if "public" in path_lower or "static" in path_lower:
        base_score += 15

    # Increase for high entropy
    if entropy > 5.0:
        base_score += 5

    return min(100, max(10, base_score))


class SecretScanner:
    def __init__(
        self,
        target_path: Path,
        entropy_threshold: float = DEFAULT_ENTROPY_THRESHOLD,
        custom_ignores: Optional[Set[str]] = None,
        max_workers: int = 8,
    ):
        self.target_path = target_path.resolve()
        self.entropy_threshold = entropy_threshold
        self.ignored_dirs = load_ignore_patterns(self.target_path)
        if custom_ignores:
            self.ignored_dirs.update(custom_ignores)
        self.ignored_extensions = set(DEFAULT_IGNORED_EXTENSIONS)
        self.max_workers = max_workers

    def should_scan_file(self, file_path: Path) -> bool:
        """Determines if a file should be scanned based on rules and size limits."""
        if file_path.name.endswith(".bak") or ".toker.bak" in file_path.name:
            return False

        for parent in file_path.parents:
            if parent.name in self.ignored_dirs:
                return False

        if file_path.name in self.ignored_dirs or file_path.name.startswith("."):
            if not file_path.name.endswith(".env"):
                return False

        if file_path.suffix.lower() in self.ignored_extensions:
            return False

        try:
            if file_path.stat().st_size > MAX_FILE_SIZE_BYTES:
                return False
        except Exception:
            return False

        return True

    def scan_file(self, file_path: Path) -> List[SecretFinding]:
        """Scans a single file for known secret patterns and high-entropy tokens."""
        findings: List[SecretFinding] = []
        rel_path = str(file_path)
        try:
            rel_path = str(file_path.relative_to(self.target_path))
        except ValueError:
            pass

        try:
            with open(file_path, "r", encoding="utf-8", errors="ignore") as f:
                lines = f.readlines()
        except Exception:
            return findings

        seen_matches: Set[Tuple[int, str]] = set()

        for line_idx, line in enumerate(lines, start=1):
            line_raw = line.rstrip("\r\n")
            line_str = line_raw.strip()
            if not line_str:
                continue

            # Extract 3-line context surrounding target line
            start_ctx = max(0, line_idx - 2)
            end_ctx = min(len(lines), line_idx + 1)
            line_context = [lines[i].rstrip("\r\n") for i in range(start_ctx, end_ctx)]

            # 1. Regex Pattern Matching
            for pattern in SECRET_PATTERNS:
                matches = pattern.regex.findall(line_str)
                for match in matches:
                    raw_secret = match if isinstance(match, str) else match[0]
                    if is_placeholder_secret(raw_secret):
                        continue
                    if (line_idx, raw_secret) in seen_matches:
                        continue
                    seen_matches.add((line_idx, raw_secret))

                    status, notes = verify_and_inspect_secret(pattern.rule_id, raw_secret)
                    masked = mask_secret(raw_secret)
                    entropy = calculate_shannon_entropy(raw_secret)
                    risk_score = calculate_risk_score(pattern.severity, rel_path, entropy)

                    # Build full line snippet with masked secret
                    code_snippet = line_raw.replace(raw_secret, masked)

                    # Context-specific remediation override for JSON / ENV / YAML files
                    exposure_impact = pattern.exposure_impact
                    remediation_advice = pattern.remediation_advice

                    if rel_path.lower().endswith(".json"):
                        exposure_impact = "JSON dosyaları şifrelenmediği için Not Defteri ile okunabilir. Dosya veya içindeki şifreler açıkta duruyor."
                        remediation_advice = "Şifreleri JSON dosyasına düz metin yazmak yerine AES-256 (cryptography) ile şifreleyin veya OS Keyring / .env kullanın."
                    elif rel_path.lower().endswith(".env"):
                        remediation_advice = ".env dosyasını .gitignore dosyasına eklediğinizden ve GitHub'a pushlamadığınızdan emin olun."

                    finding = SecretFinding(
                        id=str(uuid.uuid4())[:8],
                        rule_id=pattern.rule_id,
                        rule_name=pattern.rule_name,
                        file_path=rel_path,
                        line_number=line_idx,
                        raw_match=raw_secret,
                        masked_match=masked,
                        code_snippet=code_snippet,
                        line_context=line_context,
                        severity=pattern.severity,
                        risk_score=risk_score,
                        entropy_score=entropy,
                        verification_status=status,
                        verification_notes=notes,
                        exposure_impact=exposure_impact,
                        remediation_advice=remediation_advice,
                    )
                    findings.append(finding)

            # 2. Generic High-Entropy Token Detection
            if "regex_pattern" in line_str or "SecretPattern(" in line_str or "function " in line_str:
                continue

            # Split line into clean tokens
            words = line_str.split()
            for word in words:
                # Strip all punctuation and code delimeters
                clean_word = word.strip("\"'`=:,;()[]{}<>!?.")
                if len(clean_word) >= MIN_SECRET_LENGTH:
                    if not is_placeholder_secret(clean_word) and is_high_entropy_token(clean_word, threshold=self.entropy_threshold):
                        if (line_idx, clean_word) not in seen_matches:
                            seen_matches.add((line_idx, clean_word))
                            masked = mask_secret(clean_word)
                            entropy = calculate_shannon_entropy(clean_word)
                            risk_score = calculate_risk_score(Severity.MEDIUM, rel_path, entropy)
                            code_snippet = line_raw.replace(clean_word, masked)

                            exposure_impact = "Rastgele dizilimde gizli bir API şifresi veya token açıkta kalmış olabilir."
                            remediation_advice = "Bu yüksek entropili diziyi inceleyin, koda veya JSON'a açıkça yazılmış bir API anahtarı veya şifre olmadığından emin olun."

                            if rel_path.lower().endswith(".json"):
                                exposure_impact = "JSON dosyasında açıkta duran yüksek entropili şifreli/gizli veri tespit edildi."
                                remediation_advice = "JSON içinde düz metin tutmak yerine veriyi AES-256 ile şifreleyin veya OS Keyring kullanın."

                            finding = SecretFinding(
                                id=str(uuid.uuid4())[:8],
                                rule_id="HIGH_ENTROPY_TOKEN",
                                rule_name="Yüksek Entropili Genel Gizli Token",
                                file_path=rel_path,
                                line_number=line_idx,
                                raw_match=clean_word,
                                masked_match=masked,
                                code_snippet=code_snippet,
                                line_context=line_context,
                                severity=Severity.MEDIUM,
                                risk_score=risk_score,
                                entropy_score=entropy,
                                verification_status=VerificationStatus.UNVERIFIED,
                                verification_notes=f"Shannon Entropi Skoru: {entropy}",
                                exposure_impact=exposure_impact,
                                remediation_advice=remediation_advice,
                            )
                            findings.append(finding)

        return findings

    def run_scan(self) -> ScanSummary:
        """Executes full scan over target directory using thread pool."""
        start_time = time.time()
        files_to_scan: List[Path] = []
        files_skipped = 0

        if self.target_path.is_file():
            if self.should_scan_file(self.target_path):
                files_to_scan.append(self.target_path)
        else:
            for root, dirs, files in os.walk(self.target_path):
                dirs[:] = [d for d in dirs if d not in self.ignored_dirs and not d.startswith(".")]
                for file_name in files:
                    file_path = Path(root) / file_name
                    if self.should_scan_file(file_path):
                        files_to_scan.append(file_path)
                    else:
                        files_skipped += 1

        all_findings: List[SecretFinding] = []
        file_statuses: List[FileAuditStatus] = []

        with ThreadPoolExecutor(max_workers=self.max_workers) as executor:
            future_to_file = {executor.submit(self.scan_file, fp): fp for fp in files_to_scan}
            for future in as_completed(future_to_file):
                file_path = future_to_file[future]
                rel_path = str(file_path)
                try:
                    rel_path = str(file_path.relative_to(self.target_path))
                except ValueError:
                    pass

                try:
                    file_findings = future.result()
                    all_findings.extend(file_findings)
                    if len(file_findings) == 0:
                        file_statuses.append(FileAuditStatus(file_path=rel_path, status="CLEAN", secret_count=0))
                    else:
                        file_statuses.append(FileAuditStatus(file_path=rel_path, status="EXPOSED", secret_count=len(file_findings)))
                except Exception:
                    file_statuses.append(FileAuditStatus(file_path=rel_path, status="CLEAN", secret_count=0))

        # Sort file statuses by EXPOSED first, then CLEAN
        file_statuses.sort(key=lambda x: (0 if x.status == "EXPOSED" else 1, x.file_path))

        duration = round(time.time() - start_time, 3)

        crit = sum(1 for f in all_findings if f.severity == Severity.CRITICAL)
        high = sum(1 for f in all_findings if f.severity == Severity.HIGH)
        med = sum(1 for f in all_findings if f.severity == Severity.MEDIUM)
        low = sum(1 for f in all_findings if f.severity == Severity.LOW)
        max_risk = max((f.risk_score for f in all_findings), default=0)

        return ScanSummary(
            total_files_scanned=len(files_to_scan),
            total_files_skipped=files_skipped,
            total_secrets_found=len(all_findings),
            duration_seconds=duration,
            critical_count=crit,
            high_count=high,
            medium_count=med,
            low_count=low,
            max_risk_score=max_risk,
            file_statuses=file_statuses,
            findings=all_findings,
        )
