"""
Rich Terminal table outputs and JSON/Markdown export utilities.
"""

import sys
import json
from pathlib import Path
from typing import Optional
from rich.console import Console
from rich.table import Table
from rich.panel import Panel
from rich.text import Text

if sys.platform == "win32":
    try:
        sys.stdout.reconfigure(encoding="utf-8")
        sys.stderr.reconfigure(encoding="utf-8")
    except Exception:
        pass

from toker.core.models import ScanSummary, Severity

console = Console()


def print_cli_banner():
    """Prints cyberpunk styled banner for Project T.O.K.E.R."""
    banner_lines = [
        "[bold cyan]  ████████╗    ██████╗    ██╗  ██╗    ███████╗    ██████╗ [/bold cyan]",
        "[bold cyan]  ╚══██╔══╝   ██╔═══██╗   ██║ ██╔╝    ██╔════╝    ██╔══██╗[/bold cyan]",
        "[bold cyan]     ██║      ██║   ██║   █████═╝     █████╗      ██████╔╝[/bold cyan]",
        "[bold cyan]     ██║      ██║   ██║   ██╔═██╗     ██╔══╝      ██╔══██╗[/bold cyan]",
        "[bold cyan]     ██║      ╚██████╔╝   ██║  ██╗    ███████╗    ██║  ██║[/bold cyan]",
        "[bold cyan]     ╚═╝       ╚═════╝    ╚═╝  ╚═╝    ╚══════╝    ╚═╝  ╚═╝[/bold cyan]",
        "[bold magenta]           Threat & Over-privileged Key Exposure Recovery[/bold magenta]",
    ]
    banner = "\n".join(banner_lines)
    console.print(Panel(banner, border_style="cyan", expand=False))


def render_scan_summary_table(summary: ScanSummary):
    """Renders a formatted Rich table displaying findings."""
    print_cli_banner()

    # Overview Metrics Panel
    metrics_text = (
        f"[bold white]Taranan Dosyalar:[/bold white] {summary.total_files_scanned}  |  "
        f"[bold white]Atlanan Dosyalar:[/bold white] {summary.total_files_skipped}  |  "
        f"[bold white]Geçen Süre:[/bold white] {summary.duration_seconds}s  |  "
        f"[bold red]Maksimum Risk:[/bold red] {summary.max_risk_score}/100\n"
        f"[bold red]KRİTİK (CRITICAL):[/bold red] {summary.critical_count}  |  "
        f"[bold yellow]YÜKSEK (HIGH):[/bold yellow] {summary.high_count}  |  "
        f"[bold blue]ORTA (MEDIUM):[/bold blue] {summary.medium_count}  |  "
        f"[bold green]DÜŞÜK (LOW):[/bold green] {summary.low_count}"
    )
    console.print(Panel(metrics_text, title="[bold green]Derin Güvenlik & Tarama Metrikleri[/bold green]", border_style="magenta"))

    # Render File Audit Status Table (Shows CLEAN / EXPOSED for every single file scanned)
    file_table = Table(title="Taranan Dosyalar ve Onay Durum Listesi", border_style="green", show_header=True, header_style="bold white")
    file_table.add_column("Dosya Yolu", width=50)
    file_table.add_column("Güvenlik Durumu", width=25)
    file_table.add_column("Tespit Edilen Sızıntı", justify="right", width=20)

    for fs in summary.file_statuses:
        if fs.status == "CLEAN":
            status_text = Text("[OK] Temiz (Onaylandı)", style="bold green")
            count_text = "0"
        else:
            status_text = Text(f"[!] {fs.secret_count} Sızıntı Var", style="bold red")
            count_text = str(fs.secret_count)
        file_table.add_row(fs.file_path, status_text, count_text)

    console.print(file_table)

    if not summary.findings:
        console.print("\n[bold green][OK] Tüm Dosyalar İncelendi ve Onaylandı! Hiçbir açık sızıntı veya şifre bulunamadı.[/bold green]\n")
        return

    table = Table(title="Tespit Edilen Sızıntılar ve Derin Risk Analizi", border_style="cyan", show_header=True, header_style="bold white")
    table.add_column("ID", style="dim", width=8)
    table.add_column("Seviye", width=10)
    table.add_column("Risk", width=8)
    table.add_column("Sızıntı Türü", width=28)
    table.add_column("Dosya & Satır", width=25)
    table.add_column("Kod Satırı Önizlemesi", width=32)

    for f in summary.findings:
        sev_style = "bold red" if f.severity == Severity.CRITICAL else (
            "yellow" if f.severity == Severity.HIGH else (
                "blue" if f.severity == Severity.MEDIUM else "green"
            )
        )
        file_loc = f"{f.file_path}:{f.line_number}"
        snippet = f.code_snippet if len(f.code_snippet) <= 30 else f.code_snippet[:27] + "..."
        table.add_row(
            f.id,
            Text(f.severity.value, style=sev_style),
            f"{f.risk_score}/100",
            f.rule_name,
            file_loc,
            snippet,
        )

    console.print(table)
    console.print(f"\n[bold yellow][!] Toplam {summary.total_secrets_found} adet sızıntı tespit edildi. Acil müdahale önerilir![/bold yellow]\n")


def export_json_report(summary: ScanSummary, output_path: Path):
    """Exports scan results as JSON file."""
    data = summary.model_dump()
    with open(output_path, "w", encoding="utf-8") as f:
        json.dump(data, f, indent=2, ensure_ascii=False)
    console.print(f"[bold green]✓ JSON güvenlik raporu aktarıldı:[/bold green] {output_path}")


def export_markdown_report(summary: ScanSummary, output_path: Path):
    """Exports scan results as Markdown security audit document."""
    md_content = [
        "# Security Audit Report - Project T.O.K.E.R.\n",
        f"**Tarama Süresi:** {summary.duration_seconds}s",
        f"**Taranan Dosyalar:** {summary.total_files_scanned}",
        f"**Maksimum Risk Skoru:** {summary.max_risk_score}/100",
        f"**Toplam Sızıntı Sayısı:** {summary.total_secrets_found}\n",
        "## Tehdit Dağılımı",
        f"- **KRİTİK (CRITICAL):** {summary.critical_count}",
        f"- **YÜKSEK (HIGH):** {summary.high_count}",
        f"- **ORTA (MEDIUM):** {summary.medium_count}",
        f"- **DÜŞÜK (LOW):** {summary.low_count}\n",
        "## Taranan Dosyalar & Onay Durum Listesi\n",
        "| Dosya Yolu | Güvenlik Durumu | Sızıntı Sayısı |",
        "|---|---|---|",
    ]

    for fs in summary.file_statuses:
        status_str = "✅ Temiz (Onaylandı)" if fs.status == "CLEAN" else f"❌ {fs.secret_count} Sızıntı Var"
        md_content.append(f"| `{fs.file_path}` | {status_str} | {fs.secret_count} |")

    md_content.extend([
        "\n## Detaylı Güvenlik Bulguları\n",
        "| ID | Seviye | Risk | Sızıntı Türü | Konum | Kod Satırı | Tehdit Etkisi | Çözüm |",
        "|---|---|---|---|---|---|---|---|",
    ])

    for f in summary.findings:
        loc = f"`{f.file_path}:{f.line_number}`"
        snip = f"`{f.code_snippet}`"
        md_content.append(
            f"| `{f.id}` | `{f.severity.value}` | `{f.risk_score}/100` | {f.rule_name} | {loc} | {snip} | {f.exposure_impact} | {f.remediation_advice} |"
        )

    with open(output_path, "w", encoding="utf-8") as f:
        f.write("\n".join(md_content))
    console.print(f"[bold green]✓ Markdown güvenlik raporu aktarıldı:[/bold green] {output_path}")
