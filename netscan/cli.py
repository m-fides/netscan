"""
cli.py
======

Command-line front-end for NetScan -- this is the "exe" users run.

The interface deliberately echoes Nmap's flag conventions so that anyone who
knows Nmap can drive this tool immediately:

    -sn        host discovery only (ping sweep)
    -sS / -sT  SYN scan / TCP connect scan
    -sV        service and version detection
    -O         OS fingerprinting
    -A         everything (equivalent to -sS -sV -O)
    -p         port specification (e.g. -p 22,80,443 or -p 1-1024)

The CLI only parses arguments and prints results; all real work happens in
``netscan.core.run_scan``.
"""

from __future__ import annotations

import argparse
import sys
import time
from typing import List, Optional

from . import __version__
from .core import run_scan
from .utils import logger
from .utils.output import C, format_scan, plain_scan


# ---------------------------------------------------------------------------
# Port specification parsing
# ---------------------------------------------------------------------------
def parse_ports(spec: Optional[str]) -> Optional[List[int]]:
    """Parse a port spec like ``22,80,443`` or ``1-1024`` into a list of ints."""
    if not spec:
        return None
    ports: List[int] = []
    for part in spec.split(","):
        part = part.strip()
        if "-" in part:
            start, end = part.split("-", 1)
            ports.extend(range(int(start), int(end) + 1))
        elif part:
            ports.append(int(part))
    # De-duplicate, keep sorted, and bound to the valid TCP range.
    return sorted({p for p in ports if 0 < p <= 65535})


# ---------------------------------------------------------------------------
# Progress display
# ---------------------------------------------------------------------------
class _Progress:
    """Simple single-line progress reporter for the terminal."""

    def __init__(self, quiet: bool = False) -> None:
        self.quiet = quiet
        self._last = 0.0

    def __call__(self, stage: str, done: int, total: int) -> None:
        if self.quiet:
            return
        now = time.time()
        if done < total and now - self._last < 0.1:
            return  # throttle redraws
        self._last = now
        bar_width = 24
        filled = int(bar_width * done / total) if total else bar_width
        bar = "#" * filled + "-" * (bar_width - filled)
        end = "\n" if done >= total else "\r"
        sys.stderr.write(f"{C.GREY}[{bar}] {stage}{C.RESET}    {end}")
        sys.stderr.flush()


# ---------------------------------------------------------------------------
# Argument parser
# ---------------------------------------------------------------------------
def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="netscan",
        description="NetScan -- a lightweight network scanner (Nmap-style).",
        epilog="Example: netscan 192.168.56.0/24 -A -p 1-1024",
    )
    parser.add_argument("target", nargs="?",
                        help="target IP, hostname or CIDR (e.g. 192.168.56.101 "
                             "or 192.168.56.0/24)")
    parser.add_argument("-p", "--ports", metavar="SPEC",
                        help="ports to scan, e.g. 22,80,443 or 1-1024 "
                             "(default: common ports)")

    scan = parser.add_argument_group("scan types")
    scan.add_argument("-sn", "--ping-only", action="store_true",
                      help="host discovery only, no port scan")
    scan.add_argument("-sS", "--syn", action="store_true",
                      help="SYN (half-open) scan -- needs privileges")
    scan.add_argument("-sT", "--connect", action="store_true",
                      help="TCP connect scan -- no privileges needed")
    scan.add_argument("-sV", "--version-detect", action="store_true",
                      help="detect service and version on open ports")
    scan.add_argument("-O", "--os-detect", action="store_true",
                      help="attempt OS fingerprinting")
    scan.add_argument("-A", "--aggressive", action="store_true",
                      help="enable -sS, -sV and -O together")

    misc = parser.add_argument_group("output and behaviour")
    misc.add_argument("-o", "--output", metavar="FILE",
                      help="save plain-text results to FILE")
    misc.add_argument("--timeout", type=float, default=2.0,
                      help="per-probe timeout in seconds (default: 2.0)")
    misc.add_argument("-q", "--quiet", action="store_true",
                      help="suppress the progress bar")
    misc.add_argument("-v", "--verbose", action="store_true",
                      help="verbose logging")
    misc.add_argument("--gui", action="store_true",
                      help="launch the graphical dashboard instead of the CLI")
    misc.add_argument("-V", "--version", action="version",
                      version=f"NetScan {__version__}")
    return parser


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------
def main(argv: Optional[List[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    # The GUI is a separate front-end; hand off before touching CLI logic.
    if args.gui:
        from .gui import launch
        launch()
        return 0

    if not args.target:
        parser.print_help()
        return 1

    logger.configure(verbose=args.verbose)

    # Translate the flags into capability toggles for the engine.
    if args.aggressive:
        args.syn = args.version_detect = args.os_detect = True

    if args.connect:
        method = "connect"
    elif args.syn:
        method = "syn"
    else:
        method = "auto"

    do_ports = not args.ping_only
    do_services = args.version_detect and do_ports
    do_os = args.os_detect and do_ports

    ports = parse_ports(args.ports)
    progress = _Progress(quiet=args.quiet)

    print(f"{C.CYAN}NetScan {__version__} -- scanning {args.target}{C.RESET}\n")
    start = time.time()
    try:
        result = run_scan(
            args.target, ports=ports,
            do_discovery=True, do_ports=do_ports,
            do_services=do_services, do_os=do_os,
            method=method, timeout=args.timeout,
            on_stage=progress,
        )
    except KeyboardInterrupt:
        print(f"\n{C.YELLOW}Scan interrupted by user.{C.RESET}")
        return 130
    except PermissionError:
        print(f"{C.RED}Raw-socket access denied. Re-run with sudo (Linux) or as "
              f"Administrator with Npcap (Windows), or use -sT.{C.RESET}")
        return 1

    print(format_scan(result))
    print(f"{C.GREY}Elapsed: {time.time() - start:.2f}s{C.RESET}")

    if args.output:
        try:
            with open(args.output, "w", encoding="utf-8") as fh:
                fh.write(plain_scan(result))
            print(f"{C.GREEN}Results saved to {args.output}{C.RESET}")
        except OSError as exc:
            print(f"{C.RED}Could not write {args.output}: {exc}{C.RESET}")

    return 0


if __name__ == "__main__":
    sys.exit(main())
