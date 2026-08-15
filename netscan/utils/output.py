"""
output.py
=========

Result data models and human-readable formatting for NetScan.

The dataclasses defined here are the single source of truth for scan results.
Both front-ends -- the CLI and the Tkinter GUI -- consume these same objects,
which is what lets one scanning engine drive two interfaces without duplicating
logic.

Colour output uses raw ANSI escape codes (no third-party ``colorama``
dependency). On Windows 10+ virtual-terminal processing is enabled at import
time so the same codes render correctly in ``cmd`` and PowerShell.
"""

from __future__ import annotations

import os
import sys
from dataclasses import dataclass, field
from typing import List, Optional


# ---------------------------------------------------------------------------
# Enable ANSI colours on Windows terminals (no-op elsewhere)
# ---------------------------------------------------------------------------
def _enable_windows_ansi() -> None:
    if os.name != "nt":
        return
    try:
        import ctypes

        kernel32 = ctypes.windll.kernel32
        # ENABLE_VIRTUAL_TERMINAL_PROCESSING = 0x0004
        kernel32.SetConsoleMode(kernel32.GetStdHandle(-11), 7)
    except Exception:
        pass  # colours simply won't show; not worth crashing over


_enable_windows_ansi()
_USE_COLOR = sys.stdout.isatty() or os.name == "nt"


class C:
    """ANSI colour codes, blanked out when colour is unavailable."""

    RESET = "\033[0m" if _USE_COLOR else ""
    BOLD = "\033[1m" if _USE_COLOR else ""
    RED = "\033[31m" if _USE_COLOR else ""
    GREEN = "\033[32m" if _USE_COLOR else ""
    YELLOW = "\033[33m" if _USE_COLOR else ""
    BLUE = "\033[34m" if _USE_COLOR else ""
    CYAN = "\033[36m" if _USE_COLOR else ""
    GREY = "\033[90m" if _USE_COLOR else ""


# ---------------------------------------------------------------------------
# Data models
# ---------------------------------------------------------------------------
@dataclass
class PortResult:
    """State of a single TCP port on a host."""
    port: int
    state: str                      # "open", "closed" or "filtered"
    service: str = ""               # e.g. "http"
    version: str = ""               # e.g. "Apache httpd 2.2.8"

    def is_open(self) -> bool:
        return self.state == "open"


@dataclass
class HostResult:
    """Everything the scanner learned about one host."""
    ip: str
    is_up: bool = False
    mac: str = ""                   # populated by ARP discovery when available
    vendor: str = ""                # NIC vendor, looked up from the MAC prefix
    latency_ms: Optional[float] = None  # round-trip time of the discovery probe
    os_guess: str = ""              # populated by OS fingerprinting
    os_confidence: int = 0          # 0-100
    ports: List[PortResult] = field(default_factory=list)

    def open_ports(self) -> List[PortResult]:
        return [p for p in self.ports if p.is_open()]


@dataclass
class ScanResult:
    """Top-level container for a full scan run."""
    hosts: List[HostResult] = field(default_factory=list)


# ---------------------------------------------------------------------------
# Formatting
# ---------------------------------------------------------------------------
def _banner_line(text: str) -> str:
    return f"{C.CYAN}{text}{C.RESET}"


def format_host(host: HostResult) -> str:
    """Render a single host's results as a coloured, aligned text block."""
    lines: List[str] = []
    header = f"Scan report for {C.BOLD}{host.ip}{C.RESET}"
    if host.mac:
        vendor = f" {C.YELLOW}{host.vendor}{C.RESET}" if host.vendor else ""
        header += f" {C.GREY}(MAC {host.mac}){C.RESET}{vendor}"
    lines.append(header)

    state = f"{C.GREEN}up{C.RESET}" if host.is_up else f"{C.RED}down{C.RESET}"
    latency = ""
    if host.is_up and host.latency_ms is not None:
        latency = f" {C.GREY}({host.latency_ms:.2f}ms latency){C.RESET}"
    lines.append(f"Host is {state}{latency}.")

    if host.os_guess:
        lines.append(
            f"OS guess: {C.YELLOW}{host.os_guess}{C.RESET} "
            f"{C.GREY}({host.os_confidence}% confidence){C.RESET}"
        )

    open_ports = host.open_ports()
    if open_ports:
        lines.append("")
        lines.append(f"{'PORT':<10}{'STATE':<10}{'SERVICE':<16}VERSION")
        for p in sorted(open_ports, key=lambda x: x.port):
            port_col = f"{p.port}/tcp"
            state_col = f"{C.GREEN}{p.state}{C.RESET}"
            # pad manually because ANSI codes throw off str.ljust width
            pad = " " * max(1, 10 - len(f"{p.state}"))
            lines.append(
                f"{port_col:<10}{state_col}{pad}{p.service:<16}{p.version}"
            )
    elif host.is_up:
        lines.append(f"{C.GREY}No open ports found in the scanned range.{C.RESET}")

    return "\n".join(lines)


def format_scan(result: ScanResult) -> str:
    """Render a full scan result."""
    up_hosts = [h for h in result.hosts if h.is_up]
    blocks = [format_host(h) for h in up_hosts]
    footer = _banner_line(
        f"\nDone: {len(up_hosts)} host(s) up, {len(result.hosts)} scanned."
    )
    return "\n\n".join(blocks) + "\n" + footer


def plain_scan(result: ScanResult) -> str:
    """Render a full scan result with no colour, for saving to a file."""
    saved = (C.RESET, C.BOLD, C.RED, C.GREEN, C.YELLOW, C.BLUE, C.CYAN, C.GREY)
    for attr in ("RESET", "BOLD", "RED", "GREEN", "YELLOW", "BLUE", "CYAN", "GREY"):
        setattr(C, attr, "")
    try:
        text = format_scan(result)
    finally:
        (C.RESET, C.BOLD, C.RED, C.GREEN, C.YELLOW, C.BLUE, C.CYAN, C.GREY) = saved
    return text
