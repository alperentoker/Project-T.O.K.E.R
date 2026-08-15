"""
Command Line Interface (CLI) for Project T.O.K.E.R. using Typer.
"""

import sys
from pathlib import Path
from typing import Optional
import typer

from toker import __version__, __app_name__
from toker.core.scanner import SecretScanner
from toker.reporting.reporter import (
    render_scan_summary_table,
    export_json_report,
    export_markdown_report,
)
from toker.remediation.scrubber import scrub_secrets_in_files
from toker.remediation.hooks import install_git_pre_commit_hook

if sys.platform == "win32":
    try:
        sys.stdout.reconfigure(encoding="utf-8")
        sys.stderr.reconfigure(encoding="utf-8")
    except Exception:
        pass

app = typer.Typer(
    name="toker",
    help="Project T.O.K.E.R. - Threat & Over-privileged Key Exposure Recovery DevSecOps Sentinel",
    add_completion=False,
)


def version_callback(value: bool):
    if value:
        typer.echo(f"{__app_name__} v{__version__}")
        raise typer.Exit()


@app.callback()
def main(
    version: Optional[bool] = typer.Option(
        None, "--version", "-v", callback=version_callback, is_eager=True, help="Show version"
    )
):
    pass


@app.command(name="scan")
def scan_cmd(
    target: Path = typer.Argument(Path("."), help="Path to file or directory to scan"),
    entropy_threshold: float = typer.Option(4.5, "--entropy-threshold", "-e", help="Shannon Entropy cutoff score"),
    json_out: Optional[Path] = typer.Option(None, "--json-out", "-j", help="Path to export JSON report"),
    md_out: Optional[Path] = typer.Option(None, "--md-out", "-m", help="Path to export Markdown audit report"),
    exit_code_on_findings: bool = typer.Option(False, "--exit-code-on-findings", "-x", help="Return exit code 1 if exposures found"),
):
    """
    Scans a directory or file for exposed API keys, tokens, JWTs, and credentials.
    """
    if not target.exists():
        typer.secho(f"Error: Target path '{target}' does not exist.", fg=typer.colors.RED, err=True)
        raise typer.Exit(code=1)

    scanner = SecretScanner(target_path=target, entropy_threshold=entropy_threshold)
    summary = scanner.run_scan()

    render_scan_summary_table(summary)

    if json_out:
        export_json_report(summary, json_out)
    if md_out:
        export_markdown_report(summary, md_out)

    if exit_code_on_findings and summary.total_secrets_found > 0:
        raise typer.Exit(code=1)


def select_folder_dialog(initial_dir: Optional[Path] = None) -> Optional[Path]:
    """Opens a native Windows/OS GUI folder picker dialog."""
    try:
        import tkinter as tk
        from tkinter import filedialog
        root = tk.Tk()
        root.withdraw()
        root.attributes("-topmost", True)
        selected_dir = filedialog.askdirectory(
            title="Project T.O.K.E.R. - Taranacak Proje Klasörünü Seçin",
            initialdir=str(initial_dir or Path.home())
        )
        root.destroy()
        if selected_dir:
            return Path(selected_dir)
    except Exception:
        pass
    return None


@app.command(name="select")
def select_cmd():
    """
    Opens an interactive folder picker dialog to select any project directory on your computer.
    """
    selected = select_folder_dialog()
    if selected and selected.exists():
        typer.secho(f"✓ Seçilen Klasör: {selected}", fg=typer.colors.GREEN)
        from toker.tui.app import TokerApp
        app_tui = TokerApp(target_path=selected)
        app_tui.run()
    else:
        typer.secho("Klasör seçimi iptal edildi.", fg=typer.colors.YELLOW)


@app.command(name="tui")
def tui_cmd(
    target: Optional[Path] = typer.Argument(None, help="Path to file or directory to scan in TUI mode. If omitted, opens folder picker.")
):
    """
    Launches the interactive Cyberpunk Terminal Dashboard UI.
    """
    if target is None:
        target = select_folder_dialog()
        if not target:
            typer.secho("Klasör seçilmedi. Çıkılıyor.", fg=typer.colors.YELLOW)
            raise typer.Exit()

    if not target.exists():
        typer.secho(f"Error: Target path '{target}' does not exist.", fg=typer.colors.RED, err=True)
        raise typer.Exit(code=1)

    from toker.tui.app import TokerApp
    app_tui = TokerApp(target_path=target)
    app_tui.run()


@app.command(name="launch")
def launch_cmd(
    target: Optional[Path] = typer.Argument(None, help="Path to scan in separate window. If omitted, opens folder picker.")
):
    """
    Launches T.O.K.E.R. TUI in a brand new dedicated standalone Terminal window.
    """
    if target is None:
        target = select_folder_dialog()
        if not target:
            typer.secho("Klasör seçilmedi.", fg=typer.colors.YELLOW)
            raise typer.Exit()

    import subprocess
    target_abs = target.resolve()
    
    # Print Cyberpunk ASCII Banner in terminal before launching window
    render_scan_summary_table_banner_only = True
    from toker.reporting.reporter import print_cli_banner
    print_cli_banner()
    typer.secho(f"🚀 [T.O.K.E.R.] Ayrı terminal penceresi başlatılıyor: {target_abs}", fg=typer.colors.CYAN)

    if sys.platform == "win32":
        try:
            subprocess.run(f'start powershell -NoExit -Command "toker tui \'{target_abs}\'"', shell=True)
        except Exception:
            subprocess.run(f'start cmd /k "toker tui \'{target_abs}\'"', shell=True)
    else:
        typer.secho(f"TUI launched for {target_abs}", fg=typer.colors.GREEN)



@app.command(name="scrub")
def scrub_cmd(
    target: Path = typer.Argument(Path("."), help="Path to directory or file to sanitize"),
    no_backup: bool = typer.Option(False, "--no-backup", help="Skip creating .toker.bak backup files"),
):
    """
    Automatically redacts exposed secrets in files by replacing them with [REDACTED_BY_TOKER].
    """
    if not target.exists():
        typer.secho(f"Error: Target path '{target}' does not exist.", fg=typer.colors.RED, err=True)
        raise typer.Exit(code=1)

    scanner = SecretScanner(target_path=target)
    summary = scanner.run_scan()

    if not summary.findings:
        typer.secho("✓ No exposed secrets found to sanitize.", fg=typer.colors.GREEN)
        return

    count = scrub_secrets_in_files(summary.findings, root_path=target, create_backup=not no_backup)
    typer.secho(f"✓ Successfully redacted {count} secret exposure(s).", fg=typer.colors.GREEN)


@app.command(name="install-hook")
def install_hook_cmd(
    target: Path = typer.Argument(Path("."), help="Root path of Git repository")
):
    """
    Installs a Git pre-commit hook to block commits containing secret leaks.
    """
    success = install_git_pre_commit_hook(target)
    if success:
        typer.secho("✓ Git pre-commit hook installed successfully in .git/hooks/pre-commit", fg=typer.colors.GREEN)
    else:
        typer.secho("❌ Failed to install hook. Ensure target directory is a Git repository (.git exists).", fg=typer.colors.RED, err=True)
        raise typer.Exit(code=1)


@app.command(name="init")
def init_cmd(
    target: Path = typer.Argument(Path("."), help="Directory to place .tokerignore")
):
    """
    Generates a default .tokerignore configuration file.
    """
    ignore_file = target / ".tokerignore"
    if ignore_file.exists():
        typer.secho(f"Notice: '{ignore_file}' already exists.", fg=typer.colors.YELLOW)
        return

    content = """# Default .tokerignore for Project T.O.K.E.R.
.git
node_modules
__pycache__
.venv
venv
dist
build
*.min.js
*.svg
"""
    with open(ignore_file, "w", encoding="utf-8") as f:
        f.write(content)

    typer.secho(f"✓ Created default configuration file: {ignore_file}", fg=typer.colors.GREEN)


if __name__ == "__main__":
    app()
