"""woah cool banner i totally didnt make this with ai"""

from __future__ import annotations

import os
from rich.console import Console

# 7-bit ASCII only so Windows CMD and PowerShell render cleanly
# without needing chcp 65001.
_ASCII_BANNER = [
    "  ___  ___ ___ _  _ _____   ___ _  _ ___ ___ ___ ___ ",
    " / _ \\/ __|_ _| \\| |_   _| / __| \\| |_ _| _ \\ __| _ \\",
    "| (_) \\__ \\| || .` | | |   \\__ \\ .` || ||  _/ _||   /",
    " \\___/|___/___|_\\_| |_|   |___/_\\_|___|_| |___|_|_\\",
]


def render_banner(plugin_count: int, suppress: bool = False) -> str:
    """Return the banner string (already styled).

    When *suppress* is ``True`` -- used by ``--json`` or ``--quiet`` -- an
    empty string is returned so machine-readable output stays clean.
    """
    if suppress:
        return ""

    import osint_sniper  # lazy import to avoid cost on pure-JSON runs

    console = Console()
    pad = "   "
    width = 58
    border = pad + "+" + ("-" * width) + "+"
    empty_row = pad + "|" + (" " * width) + "|"

    body_lines: list[str] = [empty_row]
    for row in _ASCII_BANNER:
        padded_row = row.ljust(width)[:width]
        body_lines.append(f"{pad}|[bold cyan]{padded_row}[/]|")

    body_lines.append(empty_row)

    status_plain = (
        f" v{osint_sniper.__version__} | Passive OSINT Aggregator | "
        f"OK Plugins: {plugin_count} loaded"
    )
    status_styled = (
        f" v{osint_sniper.__version__} | Passive OSINT Aggregator | "
        f"[green]OK[/] Plugins: {plugin_count} loaded"
    )
    right_pad = " " * max(0, width - len(status_plain))
    body_lines.append(f"{pad}|[bold white]{status_styled}[/]{right_pad}|")
    body_lines.append(empty_row)

    rendered = os.linesep.join([border, *body_lines, border]) + os.linesep
    console.print(rendered, highlight=False)
    return rendered


__all__ = ["render_banner"]