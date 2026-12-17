"""CLI entry point"""

from __future__ import annotations

import asyncio
import base64
import getpass
import hashlib
import ipaddress
import os
import re
import subprocess
import sys
import webbrowser
from pathlib import Path

import typer
from dotenv import load_dotenv
from rich.console import Console

from .cache import CacheLayer
from .engine import ScanEngine, _decrypt_env_value, _fmt_results
from .models import EntityType

app = typer.Typer(
    name="osintsniper",
    help="Passive OSINT Aggregator - commands: scan, db, clear, help.",
    no_args_is_help=True,
)
console = Console()

_ENC_PREFIX = "ENC:"
_KEY_VARS = (
    "VIRUSTOTAL_API_KEY",
    "VT_API_KEY",
    "PDL_API_KEY",
    "GITHUB_API_KEY",
    "GRATARV_API_KEY",
)


def _version_callback(value: bool) -> None:
    if value:
        from . import __version__

        typer.echo(f"OsintSniper v{__version__}")
        raise typer.Exit()


def _env_file_path() -> Path:
    if getattr(sys, "frozen", False):
        return Path(sys.executable).resolve().parent / ".env"
    return Path.cwd() / ".env"


def _secret_key_path() -> Path:
    return _env_file_path().parent / ".osintsniper.key"


def _encrypt_env_value(plain: str) -> str:
    """Encrypt an API key for storage in .env."""
    if not plain or plain.startswith(_ENC_PREFIX):
        return plain
    try:
        from cryptography.fernet import Fernet

        key_path = _secret_key_path()
        if key_path.exists():
            key = key_path.read_bytes().strip()
        else:
            key = Fernet.generate_key()
            key_path.write_bytes(key)
        token = Fernet(key).encrypt(plain.encode("utf-8")).decode("ascii")
        return f"{_ENC_PREFIX}FERNET:{token}"
    except Exception:
        seed = f"{os.environ.get('COMPUTERNAME', '')}:{os.environ.get('USERNAME', '')}:osintsniper".encode("utf-8")
        digest = hashlib.sha256(seed).digest()
        raw = plain.encode("utf-8")
        xored = bytes(b ^ digest[i % len(digest)] for i, b in enumerate(raw))
        encoded = base64.urlsafe_b64encode(xored).decode("ascii")
        return f"{_ENC_PREFIX}XOR:{encoded}"


def _get_clipboard_text() -> str:
    """Read text from the clipboard without extra dependencies."""
    if sys.platform == "win32":
        try:
            res = subprocess.run(
                ["powershell", "-NoProfile", "-Command", "Get-Clipboard -Raw"],
                capture_output=True,
                text=True,
                timeout=5,
            )
            if res.returncode == 0 and res.stdout:
                return res.stdout.strip()
        except Exception:
            pass
    try:
        import tkinter as tk

        root = tk.Tk()
        root.withdraw()
        text = root.clipboard_get()
        root.destroy()
        return text.strip()
    except Exception:
        return ""


def _save_env_key(key_name: str, key_value: str) -> Path:
    env_path = _env_file_path()
    env_path.parent.mkdir(parents=True, exist_ok=True)
    encrypted = _encrypt_env_value(key_value.strip())
    lines: list[str] = []
    if env_path.exists():
        lines = [
            line
            for line in env_path.read_text(encoding="utf-8", errors="ignore").splitlines()
            if not line.startswith(f"{key_name}=")
        ]
    lines.append(f"{key_name}={encrypted}")
    env_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    os.environ[key_name] = key_value.strip()
    return env_path


def _load_and_decrypt_env() -> None:
    env_path = _env_file_path()
    if env_path.exists():
        load_dotenv(env_path, override=True)
    for k in _KEY_VARS:
        val = os.environ.get(k)
        if val and val.startswith(_ENC_PREFIX):
            decrypted = _decrypt_env_value(val, env_path.parent)
            if decrypted:
                os.environ[k] = decrypted


def _clear_saved_data(db_path: str = "") -> None:
    """Clear cached SQLite database entries and all saved API keys / key files."""
    for var in _KEY_VARS:
        os.environ.pop(var, None)

    env_dirs: list[Path] = [Path.cwd()]
    if getattr(sys, "frozen", False):
        env_dirs.append(Path(sys.executable).resolve().parent)
    else:
        env_dirs.append(Path(__file__).resolve().parents[2])

    seen_dirs: set[Path] = set()
    for base_dir in env_dirs:
        resolved_dir = base_dir.resolve()
        if resolved_dir in seen_dirs:
            continue
        seen_dirs.add(resolved_dir)

        key_file = resolved_dir / ".osintsniper.key"
        if key_file.exists():
            key_file.unlink()
            console.print(f"[green]Removed key file:[/green] {key_file}")

        env_file = resolved_dir / ".env"
        if env_file.exists():
            remaining = [
                line
                for line in env_file.read_text(encoding="utf-8", errors="ignore").splitlines()
                if line.strip()
                and not any(line.strip().startswith(f"{k}=") for k in _KEY_VARS)
            ]
            if remaining:
                env_file.write_text("\n".join(remaining) + "\n", encoding="utf-8")
            else:
                env_file.unlink()
            console.print(f"[green]Cleared saved API keys in:[/green] {env_file}")

    cache_dir = _resolve_cache_dir(db_path)
    for c_dir in {Path(".cache").resolve(), cache_dir.resolve()}:
        db_file = c_dir / "osintsniper.db"
        if db_file.exists():
            try:
                CacheLayer(str(db_file)).refresh_all()
            except Exception:
                pass
            db_file.unlink()
            console.print(f"[green]Cleared database:[/green] {db_file}")


def _prompt_vt_api_key() -> bool:
    """Prompt user when VirusTotal fails auth (401) or endpoint (404). Returns True to retry."""
    vt_url = "https://www.virustotal.com/gui/my-apikey"
    while True:
        console.print(
            "\n[yellow]VirusTotal returned an auth/lookup error (401/404) — check your VIRUSTOTAL_API_KEY.[/yellow]\n"
            "  [bold]1[/bold] - Paste key from clipboard\n"
            "  [bold]2[/bold] - Type/paste key manually (hidden)\n"
            "  [bold]3[/bold] - Get a free API key\n"
            "  [bold]4[/bold] - Exit / skip"
        )
        choice = input("Select an option (1/2/3/4): ").strip()

        if choice == "1":
            api_key = _get_clipboard_text()
            if api_key:
                saved_to = _save_env_key("VIRUSTOTAL_API_KEY", api_key)
                _save_env_key("VT_API_KEY", api_key)
                console.print(f"[green]Saved encrypted VIRUSTOTAL_API_KEY from clipboard to[/green] {saved_to}")
                return True
            console.print("[red]Clipboard is empty or could not be read.[/red]")
        elif choice == "2":
            api_key = getpass.getpass("Paste your VirusTotal API key (input hidden): ").strip()
            if api_key:
                saved_to = _save_env_key("VIRUSTOTAL_API_KEY", api_key)
                _save_env_key("VT_API_KEY", api_key)
                console.print(f"[green]Saved encrypted VIRUSTOTAL_API_KEY to[/green] {saved_to}")
                return True
            console.print("[red]No key entered.[/red]")
        elif choice == "3":
            console.print(f"\nSign in or create a free account at:\n  [cyan]{vt_url}[/cyan]")
            webbrowser.open(vt_url)
        elif choice == "4":
            return False
        else:
            console.print("[red]Please enter 1, 2, 3, or 4.[/red]")


def _detect_entity_type(target: str) -> EntityType:
    cleaned = target.strip()
    try:
        ipaddress.ip_address(cleaned)
        return EntityType.IP
    except ValueError:
        pass

    if re.fullmatch(r"[^@\s]+@[^@\s]+\.[^@\s]+", cleaned):
        return EntityType.EMAIL

    if "." in cleaned and re.fullmatch(r"[A-Za-z0-9.-]+", cleaned):
        return EntityType.DOMAIN

    return EntityType.USERNAME


def _resolve_cache_dir(db_path: str) -> Path:
    if not db_path:
        return Path(".cache")
    p = Path(db_path)
    if p.suffix == ".db":
        return p.parent if str(p.parent) else Path(".")
    return p


async def _execute_scan(
    target: str,
    plugins: list[str] | None,
    output: str,
    db_path: str,
    refresh_cache: bool,
) -> None:
    entity_type = _detect_entity_type(target)
    cache_dir = _resolve_cache_dir(db_path)
    cache_dir.mkdir(parents=True, exist_ok=True)
    db_file = cache_dir / "osintsniper.db"

    if refresh_cache and db_file.exists():
        CacheLayer(str(db_file)).refresh_all()

    engine = ScanEngine(target=target, cache_dir=cache_dir)
    await engine.start()
    try:
        if plugins:
            allowed = {item.strip() for slug in plugins for item in slug.split(",") if item.strip()}
            engine._modules = [m for m in engine.modules if getattr(m, "slug", None) in allowed]

        collector = await engine.run(target, entity_type)
    finally:
        await engine.stop()

    rendered = _fmt_results(collector, output)
    if output == "json":
        typer.echo(rendered)
    else:
        console.print(rendered)

    if any(
        "virus_total" in err and ("401" in err or "404" in err)
        for err in collector.errors
    ):
        if _prompt_vt_api_key():
            await _execute_scan(target, plugins, output, db_path, refresh_cache)


@app.callback()
def main(
    version: bool = typer.Option(False, "--version", callback=_version_callback, is_eager=True),
) -> None:
    """OsintSniper CLI."""


@app.command()
def scan(
    target: str = typer.Argument(..., help="IP address, email, domain, or username to investigate"),
    plugins: list[str] | None = typer.Option(None, "--plugins", "-p", help="Comma-separated module slugs to run (default=all)"),
    output: str = typer.Option("markdown", "--format", "-f", help="Output format (markdown or json)"),
    db_path: str = typer.Option("", "--db", help="SQLite database path or cache directory"),
    refresh_cache: bool = typer.Option(False, "--refresh", help="Purge all cached entries before scan"),
) -> None:
    """Run the full OSINT scan pipeline on *target*."""
    _load_and_decrypt_env()
    asyncio.run(_execute_scan(target, plugins, output, db_path, refresh_cache))


@app.command()
def db(
    action: str = typer.Argument(..., help="Database helper action (e.g. refresh or clear)"),
    db_path: str = typer.Option(".cache/osintsniper.db", "--db", help="SQLite database path"),
) -> None:
    """Database helpers."""
    cache = CacheLayer(db_path)
    if action in {"refresh", "clear"}:
        cache.refresh_all()
        console.print(f"[green]Refreshed cache timestamps in[/green] {db_path}")
    else:
        console.print(f"[yellow]Unknown db action:[/yellow] {action} (try 'refresh' or 'clear')")


@app.command()
def clear(
    db_path: str = typer.Option("", "--db", help="Optional SQLite database path or cache directory"),
) -> None:
    """Clear all saved database cache and saved API keys automatically."""
    _clear_saved_data(db_path)


@app.command(name="help")
def help_cmd() -> None:
    """Show available commands and usage."""
    console.print(
        "\n[bold]OsintSniper Commands[/bold]\n"
        "  [cyan]scan[/cyan] <target>   Scan an IP, email, domain, or username (--refresh, -p, -f, --db)\n"
        "  [cyan]db[/cyan] <action>     Manage SQLite cache (refresh / clear)\n"
        "  [cyan]clear[/cyan]           Clear all saved database cache and API keys automatically\n"
        "  [cyan]help[/cyan]            Show this command reference\n"
    )


if __name__ == "__main__":  # pragma: no cover
    app()