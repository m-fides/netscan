"""
services.py
===========

Service and version detection (Nmap's ``-sV``).

For each open port the scanner:

1. Looks up the port's *likely* service name from a port->service table
   (``data/services.csv``), giving a sensible default even for silent ports.
2. Attempts a **banner grab** -- connects to the port and, for protocols that
   need a nudge, sends a small probe (e.g. an HTTP ``GET``), then reads whatever
   the service announces about itself.
3. Runs a handful of **regular expressions** over the banner to pull out a
   clean product/version string.

This mirrors, in miniature, how Nmap matches service fingerprints -- probe,
capture response, match against patterns.
"""

from __future__ import annotations

import csv
import os
import re
import socket
from typing import Dict, List, Optional

from ..utils.logger import get_logger
from ..utils.output import PortResult

log = get_logger("services")

# ---------------------------------------------------------------------------
# Port -> service name table (loaded once from data/services.csv)
# ---------------------------------------------------------------------------
_PORT_TABLE: Dict[int, str] = {}


def _load_port_table() -> Dict[int, str]:
    global _PORT_TABLE
    if _PORT_TABLE:
        return _PORT_TABLE
    path = os.path.join(os.path.dirname(__file__), "..", "data", "services.csv")
    path = os.path.normpath(path)
    try:
        with open(path, newline="", encoding="utf-8") as fh:
            reader = csv.reader(fh)
            next(reader, None)  # skip header
            for row in reader:
                if len(row) >= 2 and row[0].strip().isdigit():
                    _PORT_TABLE[int(row[0])] = row[1].strip()
    except OSError as exc:
        log.debug("could not load service table: %s", exc)
    return _PORT_TABLE


def service_name(port: int) -> str:
    """Return the well-known service name for ``port`` (or ``"unknown"``)."""
    return _load_port_table().get(port, "unknown")


# ---------------------------------------------------------------------------
# Protocol-specific probes: what to send to coax a banner out of a port
# ---------------------------------------------------------------------------
_PROBES: Dict[int, bytes] = {
    80: b"GET / HTTP/1.0\r\n\r\n",
    8080: b"GET / HTTP/1.0\r\n\r\n",
    8000: b"GET / HTTP/1.0\r\n\r\n",
    443: b"GET / HTTP/1.0\r\n\r\n",
    25: b"",     # SMTP greets on connect
    110: b"",    # POP3 greets on connect
    21: b"",     # FTP greets on connect
    22: b"",     # SSH greets on connect
}

# Patterns to extract a tidy version string from a raw banner.
_VERSION_PATTERNS = [
    re.compile(r"Server:\s*([^\r\n]+)", re.IGNORECASE),        # HTTP Server header
    re.compile(r"SSH-[\d.]+-([^\r\n]+)", re.IGNORECASE),       # SSH banner
    re.compile(r"220[- ]([^\r\n]+)", re.IGNORECASE),           # FTP/SMTP greeting
    re.compile(r"([A-Za-z][\w .+/-]*\d[\w .+/-]*)"),           # generic product+digit
]


def grab_banner(host: str, port: int, timeout: float = 2.0) -> str:
    """Connect to ``host:port``, optionally probe, and return the raw banner."""
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.settimeout(timeout)
    try:
        sock.connect((host, port))
        probe = _PROBES.get(port)
        if probe is None and port not in _PROBES:
            probe = b""  # default: just listen for an on-connect greeting
        try:
            sock.sendall(probe)
        except OSError:
            pass
        data = sock.recv(1024)
        return data.decode("utf-8", errors="replace").strip()
    except (socket.timeout, OSError) as exc:
        log.debug("banner grab failed on %s:%d -> %s", host, port, exc)
        return ""
    finally:
        sock.close()


def _extract_version(banner: str) -> str:
    """Pull a concise version string out of a raw banner."""
    for pattern in _VERSION_PATTERNS:
        match = pattern.search(banner)
        if match:
            return match.group(1).strip()[:60]
    # Fall back to the first non-empty line, trimmed.
    first = banner.splitlines()[0].strip() if banner else ""
    return first[:60]


def detect_service(host: str, port: PortResult, timeout: float = 2.0) -> PortResult:
    """Populate ``service`` and ``version`` fields on an open ``PortResult``."""
    port.service = service_name(port.port)
    banner = grab_banner(host, port.port, timeout=timeout)
    if banner:
        version = _extract_version(banner)
        if version:
            port.version = version
    return port


def detect_services(host: str, ports: List[PortResult],
                    timeout: float = 2.0) -> List[PortResult]:
    """Run service/version detection on every open port in ``ports``."""
    for port in ports:
        if port.is_open():
            detect_service(host, port, timeout=timeout)
    return ports
