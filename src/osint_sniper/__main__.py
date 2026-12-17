"""main"""

from __future__ import annotations

import multiprocessing
import shlex
import sys

try:
    from .cli import app
except ImportError:
    from osint_sniper.cli import app


BANNER = r"""
  ____   _____ _____ _   _ _______  _____ _   _ _____ _____  ______ _____  
 / __ \ / ____|_   _| \ | |__   __|/ ____| \ | |_   _|  __ \|  ____|  __ \ 
| |  | | (___   | | |  \| |  | |  | (___ |  \| | | | | |__) | |__  | |__) |
| |  | |\___ \  | | | . ` |  | |   \___ \| . ` | | | |  ___/|  __| |  _  / 
| |__| |____) |_| |_| |\  |  | |   ____) | |\  |_| |_| |    | |____| | \ \ 
 \____/|_____/|_____|_| \_|  |_|  |_____/|_| \_|_____|_|    |______|_|  \_\

  OSINTSNIPER -- Passive OSINT Aggregator & Graph Explorer | Made by Terry Morgan
"""


def _quiet_or_json(argv: list[str]) -> bool:
    return any(flag in argv for flag in ("--json", "-j", "--quiet", "-q"))


def _show_banner() -> None:
    from rich.console import Console

    Console().print(BANNER, style="bold green", highlight=False)


def _shell() -> None:
    from rich.console import Console

    console = Console()
    _show_banner()
    console.print("[bold green]Interactive mode[/bold green] (`help` or `exit`)")
    console.print("Try: scan torvalds@linux-foundation.org | scan octocat | help | exit\n")

    while True:
        try:
            raw = input("sniper> ")
        except (EOFError, KeyboardInterrupt):
            break

        cmd = raw.strip()
        if not cmd:
            continue
        if cmd.lower() in {"exit", "quit", "q"}:
            break
        if cmd.lower() in {"help", "?"}:
            cmd = "--help"

        try:
            app(args=shlex.split(cmd), standalone_mode=False)
        except SystemExit:
            pass
        except Exception as err:
            print(f"Error: {err}")
        print()


def main() -> None:
    args = sys.argv[1:]
    if not args:
        _shell()
        return

    if not _quiet_or_json(args) and "--help" not in args and "-h" not in args:
        _show_banner()
    app()


if __name__ == "__main__":
    multiprocessing.freeze_support()
    main()