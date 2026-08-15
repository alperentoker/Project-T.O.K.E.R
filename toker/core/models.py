from enum import Enum
from pathlib import Path
from typing import List, Optional
from pydantic import BaseModel, Field


class Severity(str, Enum):
    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"
    INFO = "INFO"


class VerificationStatus(str, Enum):
    UNVERIFIED = "Hassas Kod Tespiti"
    VALID = "Doğrulanmış Aktif Anahtar"
    INVALID = "Geçersiz / Pasif Anahtar"
    EXPIRED = "Süresi Dolmuş Token"
    DECODED_JWT = "JWT İncelemesi Başarılı"
    ERROR = "Doğrulama Hatası"


class FileAuditStatus(BaseModel):
    file_path: str
    status: str = Field(default="CLEAN")
    secret_count: int = Field(default=0)


class SecretFinding(BaseModel):
    id: str
    rule_id: str
    rule_name: str
    file_path: str
    line_number: int
    raw_match: str
    masked_match: str
    code_snippet: str = Field(default="")
    line_context: List[str] = Field(default_factory=list)
    severity: Severity = Field(default=Severity.HIGH)
    risk_score: int = Field(default=50)
    entropy_score: float = Field(default=0.0)
    verification_status: VerificationStatus = Field(default=VerificationStatus.UNVERIFIED)
    verification_notes: Optional[str] = Field(default=None)
    exposure_impact: str = Field(default="")
    remediation_advice: str = Field(default="")

    def get_display_line_snippet(self, max_length: int = 80) -> str:
        val = self.code_snippet or self.masked_match
        if len(val) > max_length:
            return val[:max_length] + "..."
        return val


class ScanSummary(BaseModel):
    total_files_scanned: int = 0
    total_files_skipped: int = 0
    total_secrets_found: int = 0
    duration_seconds: float = 0.0
    critical_count: int = 0
    high_count: int = 0
    medium_count: int = 0
    low_count: int = 0
    max_risk_score: int = 0
    file_statuses: List[FileAuditStatus] = Field(default_factory=list)
    findings: List[SecretFinding] = Field(default_factory=list)
