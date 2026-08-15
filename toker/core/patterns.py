"""
Pattern matching rules, Regex definitions, and secret masking utilities for Project T.O.K.E.R.
"""

import re
from typing import List, Dict, Any, Tuple
from toker.core.models import Severity


class SecretPattern:
    def __init__(
        self,
        rule_id: str,
        rule_name: str,
        regex_pattern: str,
        severity: Severity = Severity.HIGH,
        exposure_impact: str = "",
        remediation_advice: str = "",
    ):
        self.rule_id = rule_id
        self.rule_name = rule_name
        self.regex = re.compile(regex_pattern)
        self.severity = severity
        self.exposure_impact = exposure_impact
        self.remediation_advice = remediation_advice


SECRET_PATTERNS: List[SecretPattern] = [
    # AWS
    SecretPattern(
        rule_id="AWS_ACCESS_KEY",
        rule_name="AWS Erişik Anahtarı (Access Key ID)",
        regex_pattern=r"\b(AKIA[0-9A-Z]{16})\b",
        severity=Severity.CRITICAL,
        exposure_impact="Saldırganlar AWS hesabınızdaki sunucuları (EC2), veritabanlarını (RDS) ve S3 depolama alanlarınızı tamamen ele geçirebilir veya devasa kripto madenciliği faturaları üretebilir.",
        remediation_advice="AWS IAM Konsolundan bu Access Key'i derhal iptal edin (Revoke) ve yeni anahtar oluşturun.",
    ),
    SecretPattern(
        rule_id="AWS_SECRET_KEY",
        rule_name="AWS Gizli Anahtarı (Secret Key)",
        regex_pattern=r"(?i)aws_secret_access_key\s*[:=]\s*['\"]?([A-Za-z0-9/+=]{40})['\"]?",
        severity=Severity.CRITICAL,
        exposure_impact="Access Key ile birleştiğinde AWS altyapınızın tam yönetim yetkisini saldırgana verir.",
        remediation_advice="AWS IAM panelinde sızan Secret Key'i derhal geçersiz kılın.",
    ),
    # OpenAI & Anthropic & Gemini & HuggingFace
    SecretPattern(
        rule_id="OPENAI_API_KEY",
        rule_name="OpenAI API Anahtarı",
        regex_pattern=r"\b(sk-[a-zA-Z0-9]{32,}|sk-proj-[a-zA-Z0-9_-]{32,})\b",
        severity=Severity.CRITICAL,
        exposure_impact="OpenAI hesabınızdaki bakiyeniz/krediniz tüketilebilir, GPT-4o gibi pahalı modeller üzerinden adınıza binlerce dolarlık kullanım yapılabilir.",
        remediation_advice="OpenAI API Keys panelinden bu anahtarı anında silin / iptal edin.",
    ),
    SecretPattern(
        rule_id="ANTHROPIC_API_KEY",
        rule_name="Anthropic Claude API Anahtarı",
        regex_pattern=r"\b(sk-ant-api[0-9]{2}-[a-zA-Z0-9_-]{32,})\b",
        severity=Severity.CRITICAL,
        exposure_impact="Anthropic Claude API kotanız ve kredi kartı bakiyeniz yetkisiz kişilerce harcanabilir.",
        remediation_advice="Anthropic Console üzerinden API anahtarını derhal pasife çekin.",
    ),
    SecretPattern(
        rule_id="GEMINI_API_KEY",
        rule_name="Google Gemini / Cloud API Anahtarı",
        regex_pattern=r"\b(AIzaSy[a-zA-Z0-9_-]{33})\b",
        severity=Severity.CRITICAL,
        exposure_impact="Google Cloud servislerinize (Gemini AI, Maps, Firebase) yetkisiz erişim sağlanabilir.",
        remediation_advice="Google Cloud Console Kimlik Bilgileri sayfasından anahtarı kısıtlayın veya silin.",
    ),
    SecretPattern(
        rule_id="HUGGINGFACE_TOKEN",
        rule_name="HuggingFace API Token'ı",
        regex_pattern=r"\b(hf_[a-zA-Z0-9]{34,})\b",
        severity=Severity.HIGH,
        exposure_impact="Özel AI modelleriniz, verisetleriniz çalınabilir veya değiştirilebilir.",
        remediation_advice="HuggingFace Settings -> Access Tokens sayfasından token'ı derhal silin.",
    ),
    # GCP & Azure & Firebase
    SecretPattern(
        rule_id="GCP_SERVICE_ACCOUNT",
        rule_name="Google Cloud Servis Hesabı Özel Anahtarı",
        regex_pattern=r"\"type\":\s*\"service_account\"[\s\S]*?\"private_key\":\s*\"-----BEGIN PRIVATE KEY-----",
        severity=Severity.CRITICAL,
        exposure_impact="Tüm Google Cloud projenizin ve Kubernetes/BigQuery sistemlerinizin kontrolü saldırgana geçer.",
        remediation_advice="GCP IAM Console -> Service Accounts sekmesinden JSON anahtarını derhal silin.",
    ),
    SecretPattern(
        rule_id="FIREBASE_KEY",
        rule_name="Firebase Veritabanı / Secret Key",
        regex_pattern=r"(?i)firebase[a-z_]*key\s*[:=]\s*['\"]?([a-zA-Z0-9_-]{30,})['\"]?",
        severity=Severity.HIGH,
        exposure_impact="Firebase Realtime Database veya Firestore verileriniz sızdırılabilir veya silinebilir.",
        remediation_advice="Firebase Console -> Project Settings -> Service Accounts bölümünden anahtarları yenileyin.",
    ),
    # GitHub & GitLab & NPM & PyPI
    SecretPattern(
        rule_id="GITHUB_TOKEN",
        rule_name="GitHub Kişisel Erişim Token'ı (PAT)",
        regex_pattern=r"\b(ghp_[a-zA-Z0-9]{36}|github_pat_[a-zA-Z0-9]{22}_[a-zA-Z0-9]{59})\b",
        severity=Severity.CRITICAL,
        exposure_impact="Özel (private) kod depolarınız çalınabilir, ana kodunuza virüslü komutlar eklenebilir.",
        remediation_advice="GitHub Settings -> Developer settings -> Personal Access Tokens panelinden token'ı iptal edin.",
    ),
    SecretPattern(
        rule_id="PYPI_API_TOKEN",
        rule_name="PyPI Paket Yayınlama Token'ı",
        regex_pattern=r"\b(pypi-[a-zA-Z0-9_-]{50,})\b",
        severity=Severity.CRITICAL,
        exposure_impact="Saldırgan sizin adınıza Python PyPI'ya zararlı güncellemeler yayınlayabilir (Supply Chain Attack).",
        remediation_advice="PyPI Account Settings sekmesinden API token'ını derhal silin.",
    ),
    SecretPattern(
        rule_id="NPM_AUTH_TOKEN",
        rule_name="NPM Paket Yayınlama Token'ı",
        regex_pattern=r"\b(npm_[a-zA-Z0-9]{36})\b",
        severity=Severity.CRITICAL,
        exposure_impact="NPM üzerindeki JavaScript paketlerinize virüslü sürümler yüklenebilir.",
        remediation_advice="npm.im/settings/tokens adresinden token'ı geçersiz kılın.",
    ),
    # Slack & Twilio & SendGrid
    SecretPattern(
        rule_id="SLACK_TOKEN",
        rule_name="Slack API Token'ı",
        regex_pattern=r"\b(xox[baprs]-[0-9a-zA-Z]{10,48})\b",
        severity=Severity.HIGH,
        exposure_impact="Şirket içi Slack mesajlaşmaları okunabilir, çalışanlara kimlik avı (phishing) mesajları atılabilir.",
        remediation_advice="Slack API Developer Portal üzerinden bot/kullanıcı token'ını yenileyin.",
    ),
    SecretPattern(
        rule_id="TWILIO_API_KEY",
        rule_name="Twilio SMS/Ses API Anahtarı",
        regex_pattern=r"\b(SK[a-f0-9]{32})\b",
        severity=Severity.HIGH,
        exposure_impact="Saldırganlar adınıza SMS/Arama trafiği oluşturup yüksek faturalar çıkarabilir.",
        remediation_advice="Twilio Console üzerinden API Key'i derhal iptal edin.",
    ),
    SecretPattern(
        rule_id="SENDGRID_API_KEY",
        rule_name="SendGrid E-Posta API Anahtarı",
        regex_pattern=r"\b(SG\.[a-zA-Z0-9_-]{22}\.[a-zA-Z0-9_-]{43})\b",
        severity=Severity.HIGH,
        exposure_impact="Domain adınız üzerinden spamlama ve sahte e-posta gönderimi yapılabilir.",
        remediation_advice="SendGrid Settings -> API Keys panelinden anahtarı silin.",
    ),
    # Stripe & Payment
    SecretPattern(
        rule_id="STRIPE_KEY",
        rule_name="Stripe Canlı Gizli API Anahtarı",
        regex_pattern=r"\b(sk_live_[0-9a-zA-Z]{24,})\b",
        severity=Severity.CRITICAL,
        exposure_impact="Müşteri ödeme verileri, finansal işlem geçmişi çalınabilir veya iade/transfer yapılabilir.",
        remediation_advice="Stripe Dashboard -> API Keys bölümünden canlı secret key'i derhal değiştirin (Roll key).",
    ),
    # JWT & OAuth & Auth
    SecretPattern(
        rule_id="JWT_TOKEN",
        rule_name="JSON Web Token (JWT)",
        regex_pattern=r"\b(eyJ[a-zA-Z0-9_-]{10,}\.eyJ[a-zA-Z0-9_-]{10,}\.[a-zA-Z0-9_-]{10,})\b",
        severity=Severity.MEDIUM,
        exposure_impact="Süresi dolmamış aktif oturum token'ları kullanıcıların hesabının ele geçirilmesine yol açabilir.",
        remediation_advice="JWT token'ı koda sabit yazmayın. Dinamik kimlik doğrulama katmanından üretilmesini sağlayın.",
    ),
    # Private Keys
    SecretPattern(
        rule_id="PRIVATE_KEY",
        rule_name="RSA / SSH Özel Anahtar Bloğu (Private Key)",
        regex_pattern=r"(-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----[\s\S]*?-----END (?:RSA |EC |OPENSSH )?PRIVATE KEY-----)",
        severity=Severity.CRITICAL,
        exposure_impact="Sunucularınıza doğrudan şifresiz SSH erişimi (root) verilebilir.",
        remediation_advice="Özel anahtarı koddan derhal kaldırın. Yeni SSH/RSA anahtar çifti oluşturun.",
    ),
    # Database URIs
    SecretPattern(
        rule_id="DATABASE_URI",
        rule_name="Şifreli Veritabanı Bağlantı Cümlesi (Database URI)",
        regex_pattern=r"\b((?:postgres|postgresql|mongodb|mongodb\+srv|mysql|redis)://[a-zA-Z0-9_.-]+:[^@\s\"']{3,}@[a-zA-Z0-9_.-]+(?::\d+)?/[a-zA-Z0-9_.-]+)",
        severity=Severity.HIGH,
        exposure_impact="Tüm üretim veritabanınız (kullanıcılar, şifreler, veriler) doğrudan dışarıdan indirilebilir.",
        remediation_advice="Veritabanı kullanıcı adı ve şifresini koda yazmak yerine çevre değişkenlerinden (.env / Environment Variables) okuyun.",
    ),
]


def mask_secret(secret: str) -> str:
    """
    Safely masks a secret string for logs and UI display.
    """
    secret = secret.strip()
    length = len(secret)
    if length <= 6:
        return "*" * length
    if length <= 12:
        return secret[:2] + "*" * (length - 4) + secret[-2:]
    
    prefix_len = 4 if len(secret) < 20 else 6
    suffix_len = 4
    return f"{secret[:prefix_len]}...{secret[-suffix_len:]}"
