# 🛡️ Project T.O.K.E.R. (Threat & Over-privileged Key Exposure Recovery)

> **Geliştirici:** Alperen  
> **Portfolyo / CV Projesi:** DevSecOps Güvenlik Muhafızı & Sızıntı Tarayıcı  
> **Teknolojiler:** Python 3.10+, Typer CLI, Textual TUI, Rich, Pydantic, ThreadPoolExecutor, Shannon Entropy Engine

---

## 📌 Proje Hakkında ve Doğuş Hikayesi

Merhaba, ben **Alperen**. Bu projeyi geliştirme amacım, modern yazılım geliştirme süreçlerinde sıkça karşılaşılan en kritik güvenlik zafiyetlerinden birine yenilikçi ve yüksek performanslı bir çözüm sunmaktır.

Geliştiriciler ve ekipler, yazılım projeleri ürettiklerinde farkında olmadan API anahtarlarını (OpenAI, AWS, Stripe), veritabanı şifrelerini veya OAuth token'larını kod dosyalarına sert yazabilmekte (`hardcode`) veya `.env` / `kasa.json` gibi yapılandırma dosyalarını yanlışlıkla versiyon kontrol sistemlerine (`Git/GitHub`) gönderilmektedir. Bu durum şirketler için ciddi veri sızıntılarına ve yüksek finansal kayıplara yol açar.

**Project T.O.K.E.R.**, kod tabanlarını milisaniyeler içinde tarayan, sızan gizli verileri hibrit tespit algoritmalarıyla (Regex + Shannon Entropi Hesabı) ortaya çıkaran, **0-100 arasında dinamik risk puanı** üreten ve bulunan anahtarları kod kaybı yaşatmadan **otomatik maskeleyip temizleyen** açık kaynaklı bir **DevSecOps Güvenlik Muhafızıdır**.

---

## 🔥 Temel Teknik Başarılar ve Özellikler

### 1. 🧠 Hibrit Sızıntı Tespit Algoritması
- **Desen Eşleştirme (Regex Engine):** AWS (Access & Secret Key), OpenAI, Anthropic Claude, Google Gemini, HuggingFace, GitHub PAT, PyPI, NPM, Slack, Stripe, Twilio, SendGrid, JWT, SSH Private Key ve DB Connection String (PostgreSQL, MongoDB, MySQL) dahil 20'den fazla sağlayıcı kuralı.
- **Shannon Entropi Analizi ($H(X)$):** Belirli bir kalıba uymasa dahi metindeki matematiksel karmaşıklığı ($H(X) \ge 4.8$) hesaplayarak özel üretilmiş rastgele şifre ve token dizilerini tespit eder.
- **Sahte Pozitif (False-Positive) Filtresi:** DOM metodları (`document.getElementById`), JavaScript zincirleri ve `YOUR_API_KEY` gibi örnek ifadeleri ayırt eder.

### 2. 📊 Dinamik Risk Puanlaması (0 - 100 Risk Score)
Sızıntının gerçekleştiği dosya türüne (örn. public kodlar, `.env`, `.json`), tehdit seviyesine ve entropi değerine göre anlık güvenlik risk skoru üretir.

### 3. 📂 Taranan Tüm Dosyalar İçin "Güvenlik Onay Listesi"
Taranan her dosya için özel güvenlik durumu üretir:
- `✅ [OK] Temiz (Onaylandı)`: Dosyada hiçbir sızıntı bulunmadığını doğrular.
- `❌ [!] X Sızıntı Var`: Sızıntı içeren dosyaları kırmızı renkle vurgular.

### 4. 🖥️ Cyberpunk Terminal UI (TUI) & Görsel Klasör Seçici
- `Textual` ve `Rich` kütüphaneleri ile geliştirilmiş dinamik terminal paneli.
- Girişte animasyonlu açılış logosu ve yükleme çubuğu.
- Dosya yolu yazmaya gerek kalmadan işletim sistemi klasör seçme penceresi (`toker select` / `toker launch`).
- Tek tuşla sızıntıları maskeleme (`[S]`), yeniden tarama (`[R]`) ve Markdown/SVG rapor çıktısı alma (`[P]`).

### 5. 🪝 Otomatik Temizleme (Scrubber) & Git Pre-Commit Hook
- **Sanitization (Maskeleme):** Kod kaybı riskini önlemek için `.toker.bak` yedeği alır ve açık şifreyi `[REDACTED_BY_TOKER]` etiketiyle değiştirir.
- **Pre-Commit Hook:** Projeye kurulduğunda (`toker install-hook`), içinde sızıntı bulunan kodların `git commit` edilmesini engeller.

---

## 💻 Kurulum ve Kullanım

### 📋 Ön Gereksinimler
- **Python 3.10** veya üzeri
- **Git** (Depoyu klonlamak için)

---

### 📥 1. Depoyu İndirme (Klonlama)

Terminal veya komut satırınızı açıp projeyi bilgisayarınıza klonlayın ve proje dizinine geçin:

```bash
git clone https://github.com/alperentoker/Project-T.O.K.E.R.git
cd Project-T.O.K.E.R
```

> 💡 *Alternatif olarak GitHub sayfasındaki **Code > Download ZIP** butonuna basarak projeyi indirebilir ve arşivden çıkartabilirsiniz.*

---

### 🐍 2. Sanal Ortam Oluşturma (Önerilen)

Projelerin bağımlılıklarını sistem geneline karışmadan izole çalıştırmak için bir Python sanal ortamı oluşturun ve aktifleştirin:

- **Windows (PowerShell / CMD):**
  ```powershell
  python -m venv venv
  .\venv\Scripts\activate
  ```
- **Linux / macOS:**
  ```bash
  python3 -m venv venv
  source venv/bin/activate
  ```

---

### ⚙️ 3. Bağımlılıkların ve T.O.K.E.R.'ın Kurulumu

Proje klasöründeyken uygulamayı ve bağımlılıklarını geliştirilebilir modda kurun:

```bash
pip install -e .
```

---

### 🚀 4. Uygulamayı Çalıştırma ve Kullanım

#### A. Görsel Klasör Seçici İle Başlatma
Klasör yolu yazmakla uğraşmadan işletim sistemi diyalog penceresinden klasör seçmek için:
```bash
toker select
```
veya tam ekran Cyberpunk TUI modunda başlatmak için:
```bash
toker launch
```

> 🪟 **Windows Kullanıcıları İçin:** Proje kökündeki `Launch_TOKER.bat` dosyasına çift tıklayarak da uygulamayı doğrudan başlatabilirsiniz.

#### B. Belirli Bir Klasörü Doğrudan Taramak
```bash
toker scan "C:\Yol\To\Projeniz"
```

#### C. Raporları Dışa Aktarma (JSON & Markdown)
```bash
toker scan . --json-out rapor.json --md-out rapor.md
```

#### D. Git Pre-Commit Hook Entegrasyonu
Projelerinizde `git commit` yapmadan önce otomatik sızıntı taraması yapılması için:
```bash
toker install-hook
```

#### E. Test Paketini Çalıştırma
```bash
pytest
```

---

## 🛠️ Proje Mimarisi

```text
Project T.O.K.E.R/
├── toker/
│   ├── cli.py                  # Typer tabanlı CLI ve görsel klasör seçici
│   ├── config.py               # Varsayılan ignore kuralları ve eşik değerleri
│   ├── core/
│   │   ├── scanner.py          # Multi-threaded (ThreadPoolExecutor) tarama motoru
│   │   ├── entropy.py          # Shannon Entropi matematiksel hesaplama
│   │   ├── patterns.py         # 20+ Sağlayıcı Regex desenleri ve Türkçe çözüm tavsiyeleri
│   │   ├── models.py           # Pydantic veri modelleri (Finding, Summary, Status)
│   │   └── verifier.py         # Pasif JWT ve token metadata doğrulayıcı
│   ├── tui/
│   │   ├── app.py              # Textual TUI arayüzü ve SplashScreen açılış ekranı
│   │   └── styles.tcss         # Responsive Cyberpunk CSS stilleri
│   ├── remediation/
│   │   ├── scrubber.py         # Otomatik dosya maskeleme ve temizleme motoru
│   │   └── hooks.py            # Git pre-commit hook entegrasyonu
│   └── reporting/
│       └── reporter.py         # Rich tablo gösterimi, JSON ve Markdown rapor üreteci
├── tests/                      # Pytest birim test paketi
├── Launch_TOKER.bat            # Windows tek tıkla başlatıcı
└── pyproject.toml              # Proje bağımlılıkları ve metadata
```

---

Geliştiren: **Alperen**
