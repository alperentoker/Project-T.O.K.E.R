"""
Textual TUI Application with Cyberpunk Intro Splash Screen for Project T.O.K.E.R.
"""

import time
from pathlib import Path
from typing import Optional, List

from textual.app import App, ComposeResult
from textual.containers import Container, Horizontal, Vertical
from textual.widgets import Header, Footer, Static, DataTable, Button, Markdown, ProgressBar, LoadingIndicator
from textual.binding import Binding
from textual.screen import Screen
from rich.text import Text
from rich.panel import Panel

from toker.core.scanner import SecretScanner
from toker.core.models import ScanSummary, SecretFinding, Severity
from toker.remediation.scrubber import scrub_secrets_in_files


ASCII_LOGO = r"""
 [bold cyan] ████████╗    ██████╗    ██╗  ██╗    ███████╗    ██████╗ [/bold cyan]
 [bold cyan] ╚══██╔══╝   ██╔═══██╗   ██║ ██╔╝    ██╔════╝    ██╔══██╗[/bold cyan]
 [bold cyan]    ██║      ██║   ██║   █████═╝     █████╗      ██████╔╝[/bold cyan]
 [bold cyan]    ██║      ██║   ██║   ██╔═██╗     ██╔══╝      ██╔══██╗[/bold cyan]
 [bold cyan]    ██║      ╚██████╔╝   ██║  ██╗    ███████╗    ██║  ██║[/bold cyan]
 [bold cyan]    ╚═╝       ╚═════╝    ╚═╝  ╚═╝    ╚══════╝    ╚═╝  ╚═╝[/bold cyan]
 [bold magenta]           Threat & Over-privileged Key Exposure Recovery[/bold magenta]
"""


class SplashScreen(Screen):
    """Cyberpunk Intro Loading & Splash Screen."""
    BINDINGS = [
        Binding("enter", "dismiss_splash", "Sisteme Giriş Yap [ENTER]", show=True),
        Binding("space", "dismiss_splash", "Atla [SPACE]", show=True),
    ]

    def compose(self) -> ComposeResult:
        with Vertical(id="splash-container"):
            yield Static(Panel(ASCII_LOGO, border_style="cyan", title="[bold white]DEVSECOPS SENTINEL v0.1.0[/bold white]"), id="splash-logo")
            yield Static("[bold yellow]⚡ Sistem Başlatılıyor & Güvenlik Kuralları Yükleniyor...[/bold yellow]", id="splash-status")
            yield ProgressBar(total=100, show_percentage=True, id="splash-progress")
            yield Static("[dim white]Giriş yapmak için [ENTER] veya [SPACE] tuşuna basın...[/dim white]", id="splash-footer")

    def on_mount(self) -> None:
        self.set_timer(0.05, self.advance_progress)

    def advance_progress(self) -> None:
        progress = self.query_one("#splash-progress", ProgressBar)
        if progress.progress < 100:
            progress.advance(10)
            status = self.query_one("#splash-status", Static)
            if progress.progress == 30:
                status.update("[bold cyan]🛡️ Shannon Entropi Algoritması Aktifleştiriliyor...[/bold cyan]")
            elif progress.progress == 60:
                status.update("[bold green]🧠 20+ Provider Güvenlik Deseni Yükleniyor...[/bold green]")
            elif progress.progress == 90:
                status.update("[bold magenta]🚀 Tarama Motoru Başlatılmaya Hazır![/bold magenta]")
            self.set_timer(0.12, self.advance_progress)
        else:
            self.set_timer(0.4, self.action_dismiss_splash)

    def action_dismiss_splash(self) -> None:
        self.app.pop_screen()


class TokerApp(App):
    TITLE = "PROJECT T.O.K.E.R. - DevSecOps Güvenlik Muhafızı"
    SUB_TITLE = "Threat & Over-privileged Key Exposure Recovery"
    CSS_PATH = "styles.tcss"

    BINDINGS = [
        Binding("o", "browse_folder", "Klasör Seç [O]", show=True),
        Binding("r", "rescan", "Yeniden Tara [R]", show=True),
        Binding("s", "scrub_all", "Sızıntıları Temizle [S]", show=True),
        Binding("p", "take_screenshot", "Rapor/SS Kaydet [P]", show=True),
        Binding("q", "quit", "Çıkış [Q]", show=True),
    ]

    def __init__(self, target_path: Path, show_splash: bool = True):
        super().__init__()
        self.target_path = target_path.resolve()
        self.show_splash = show_splash
        self.scan_summary: Optional[ScanSummary] = None
        self.findings_map = {}

    def compose(self) -> ComposeResult:
        yield Header(show_clock=True)

        # Stats Bar
        with Horizontal(id="stats-bar"):
            yield Static("Taranan Dosya: 0", id="stat-files", classes="stat-box")
            yield Static("Tespit Edilen Sızıntı: 0", id="stat-findings", classes="stat-box")
            yield Static("Geçen Süre: 0.0s", id="stat-duration", classes="stat-box")

        # Main Layout
        with Horizontal(id="main-container"):
            with Vertical(id="table-container"):
                yield DataTable(id="findings-table")
            with Vertical(id="detail-container"):
                yield Static("Sızıntı & Kod Detay Paneli", id="detail-title")
                yield Markdown("Güvenlik detaylarını ve kod satırını incelemek için tablodan bir sızıntı seçin.", id="detail-content")

        # Action Bar
        with Horizontal(id="action-bar"):
            yield Button("📂 Klasör Seç [O]", id="btn-browse", variant="default")
            yield Button("Yeniden Tara [R]", id="btn-rescan", variant="primary")
            yield Button("Tüm Sızıntıları Maskele/Temizle [S]", id="btn-scrub", variant="error")
            yield Button("📸 Rapor/SS Kaydet [P]", id="btn-screenshot", variant="default")
            yield Button("Çıkış [Q]", id="btn-quit", variant="default")

        yield Footer()

    def on_mount(self) -> None:
        table = self.query_one("#findings-table", DataTable)
        table.cursor_type = "row"
        table.add_columns("ID", "Seviye", "Risk", "Sızıntı Türü", "Dosya:Satır", "Kod Satırı Önizlemesi")
        
        if self.show_splash:
            self.push_screen(SplashScreen())
            
        self.perform_scan()

    def perform_scan(self) -> None:
        scanner = SecretScanner(self.target_path)
        summary = scanner.run_scan()
        self.scan_summary = summary
        self.update_ui(summary)

    def update_ui(self, summary: ScanSummary) -> None:
        self.query_one("#stat-files", Static).update(f"Taranan Dosya: {summary.total_files_scanned}")
        self.query_one("#stat-findings", Static).update(f"Tespit Edilen Sızıntı: {summary.total_secrets_found}")
        self.query_one("#stat-duration", Static).update(f"Geçen Süre: {summary.duration_seconds}s")

        table = self.query_one("#findings-table", DataTable)
        table.clear()
        self.findings_map.clear()

        for finding in summary.findings:
            self.findings_map[finding.id] = finding
            sev_color = "red" if finding.severity == Severity.CRITICAL else "yellow"
            sev_badge = Text(finding.severity.value, style=sev_color)
            
            risk_color = "bold red" if finding.risk_score >= 80 else "bold yellow"
            risk_badge = Text(f"{finding.risk_score}/100", style=risk_color)
            
            loc = f"{finding.file_path}:{finding.line_number}"
            snippet_preview = finding.code_snippet if len(finding.code_snippet) <= 45 else finding.code_snippet[:42] + "..."
            
            table.add_row(
                finding.id,
                sev_badge,
                risk_badge,
                finding.rule_name,
                loc,
                Text(snippet_preview),
                key=finding.id,
            )

        if not summary.findings:
            self.query_one("#detail-content", Markdown).update("### ✅ Kod Tabanınız Temiz!\nBu taramada hiçbir açık API anahtarı veya şifre sızıntısı bulunamadı.")
        else:
            first_finding = summary.findings[0]
            self.show_finding_detail(first_finding)

    def show_finding_detail(self, finding: SecretFinding) -> None:
        context_str = "\n".join([f"> {line}" for line in finding.line_context]) if finding.line_context else finding.code_snippet

        detail_md = f"""
### 🚨 **Sızıntı Türü:** `{finding.rule_name}`
- **Tehdit Seviyesi:** `{finding.severity.value}`
- **Risk Skoru:** `{finding.risk_score} / 100`
- **Konum:** `{finding.file_path}` (Satır: {finding.line_number})
- **Maskelenmiş Değer:** `{finding.masked_match}`
- **Entropi Skoru:** `{finding.entropy_score}`
- **Doğrulama Durumu:** `{finding.verification_status.value}`
{"- **Doğrulama Notu:** " + finding.verification_notes if finding.verification_notes else ""}

---
#### 📄 **Sızan Kod Satırı & Çevre İçeriği:**
```text
{context_str}
```

---
#### ⚠️ **Tehdit & Etki Analizi:**
{finding.exposure_impact if finding.exposure_impact else "Saldırganlar bu anahtarı kullanarak sistemlerinize yetkisiz erişim sağlayabilir."}

---
#### 🛡️ **Güvenlik & Çözüm Önerisi:**
{finding.remediation_advice}
        """
        self.query_one("#detail-content", Markdown).update(detail_md)

    def on_data_table_row_selected(self, event: DataTable.RowSelected) -> None:
        row_key = event.row_key.value
        if row_key in self.findings_map:
            self.show_finding_detail(self.findings_map[row_key])

    def action_browse_folder(self) -> None:
        from toker.cli import select_folder_dialog
        new_folder = select_folder_dialog(initial_dir=self.target_path)
        if new_folder and new_folder.exists():
            self.target_path = new_folder.resolve()
            self.notify(f"Yeni Klasör Seçildi: {self.target_path}", title="Klasör Değiştirildi")
            self.perform_scan()

    def action_take_screenshot(self) -> None:
        import datetime
        timestamp = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
        svg_filename = f"toker_ss_{timestamp}.svg"
        
        try:
            self.save_screenshot(filename=svg_filename, path=str(self.target_path))
            if self.scan_summary:
                from toker.reporting.reporter import export_markdown_report
                md_path = self.target_path / f"toker_guvenlik_raporu_{timestamp}.md"
                export_markdown_report(self.scan_summary, md_path)
            
            self.notify(f"Ekran Görüntüsü (.svg) ve Rapor (.md) Kaydedildi: {self.target_path}", title="📸 Kayıt Başarılı", severity="information")
        except Exception as e:
            self.notify(f"Kayıt Hatası: {str(e)}", title="Hata", severity="error")

    def action_rescan(self) -> None:
        self.perform_scan()

    def action_scrub_all(self) -> None:
        if self.scan_summary and self.scan_summary.findings:
            count = scrub_secrets_in_files(self.scan_summary.findings, self.target_path)
            self.notify(f"Başarıyla {count} adet sızıntı maskelendi ve temizlendi.", title="Temizleme Tamamlandı", severity="information")
            self.perform_scan()
        else:
            self.notify("Temizlenecek herhangi bir sızıntı bulunamadı.", title="Bilgi")

    def on_button_pressed(self, event: Button.Pressed) -> None:
        if event.button.id == "btn-browse":
            self.action_browse_folder()
        elif event.button.id == "btn-rescan":
            self.action_rescan()
        elif event.button.id == "btn-scrub":
            self.action_scrub_all()
        elif event.button.id == "btn-screenshot":
            self.action_take_screenshot()
        elif event.button.id == "btn-quit":
            self.exit()
