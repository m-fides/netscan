"""
portscan.py
===========

Port-scanning engine.

Two techniques are implemented, mirroring Nmap:

* **SYN scan** (``-sS`` in Nmap) -- the default when the tool has raw-socket
  privileges. A lone SYN is sent to each port; a SYN/ACK reply means *open*, a
  RST means *closed*, and silence means *filtered*. Because the handshake is
  never completed ("half-open"), it is fast and comparatively quiet.

* **TCP connect scan** (``-sT`` in Nmap) -- the automatic fallback when raw
  sockets are unavailable (e.g. no privileges, or Windows without Npcap). It
  uses the OS ``connect()`` call, so it needs no special permissions but is
  slower and more visible.

The public entry point ``scan_ports`` picks the best available method and hides
this decision from callers.
"""

from __future__ import annotations

import random
import select
import socket
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import Callable, Dict, List, Optional

from ..utils import network
from ..utils.logger import get_logger
from ..utils.output import PortResult

log = get_logger("portscan")

# A compact default port set (well-known + commonly exposed services), used
# when the user does not specify a range. Roughly analogous to Nmap's
# "top ports" idea, kept short so a default scan stays fast.
DEFAULT_PORTS: List[int] = [
    21, 22, 23, 25, 53, 80, 110, 111, 135, 139, 143, 443, 445, 993, 995,
    1433, 1723, 2049, 3306, 3389, 5432, 5900, 6000, 8000, 8080, 8443,
]

ProgressCallback = Optional[Callable[[int, int], None]]


# ---------------------------------------------------------------------------
# TCP connect scan (no privileges required)
# ---------------------------------------------------------------------------
def _connect_probe(host: str, port: int, timeout: float) -> PortResult:
    """Probe a single port with a normal TCP connect."""
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.settimeout(timeout)
    try:
        result = sock.connect_ex((host, port))
        if result == 0:
            return PortResult(port=port, state="open")
        return PortResult(port=port, state="closed")
    except socket.timeout:
        return PortResult(port=port, state="filtered")
    except OSError as exc:
        log.debug("connect probe error on %s:%d -> %s", host, port, exc)
        return PortResult(port=port, state="filtered")
    finally:
        sock.close()


def connect_scan(host: str, ports: List[int], timeout: float = 1.0,
                 workers: int = 100,
                 progress: ProgressCallback = None) -> List[PortResult]:
    """Scan ``ports`` on ``host`` using threaded TCP connect calls."""
    results: List[PortResult] = []
    done = 0
    total = len(ports)
    with ThreadPoolExecutor(max_workers=workers) as pool:
        futures = {pool.submit(_connect_probe, host, p, timeout): p for p in ports}
        for future in as_completed(futures):
            results.append(future.result())
            done += 1
            if progress:
                progress(done, total)
    return results


# ---------------------------------------------------------------------------
# SYN scan (raw sockets, requires privileges)
# ---------------------------------------------------------------------------
def syn_scan(host: str, ports: List[int], timeout: float = 2.0,
             progress: ProgressCallback = None) -> List[PortResult]:
    """Half-open SYN scan of ``ports`` on ``host`` using raw sockets.

    Raises ``PermissionError`` / ``OSError`` if raw sockets cannot be opened, so
    the caller can fall back to :func:`connect_scan`.
    """
    src_ip = network.get_source_ip(host)
    src_port = random.randint(20000, 65000)

    # One socket to send crafted IP+TCP packets, one to receive TCP responses.
    send_sock = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_RAW)
    send_sock.setsockopt(socket.IPPROTO_IP, socket.IP_HDRINCL, 1)
    recv_sock = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_TCP)
    recv_sock.setblocking(False)

    states: Dict[int, str] = {p: "filtered" for p in ports}  # default: no reply
    total = len(ports)

    try:
        # Send a SYN to every target port.
        for i, port in enumerate(ports, start=1):
            packet = network.build_syn_packet(src_ip, host, src_port, port)
            try:
                send_sock.sendto(packet, (host, 0))
            except OSError as exc:
                log.debug("send error on port %d -> %s", port, exc)
            if progress:
                progress(i, total)

        # Collect replies until the timeout window expires.
        deadline = time.time() + timeout
        pending = set(ports)
        while pending and time.time() < deadline:
            ready, _, _ = select.select([recv_sock], [], [], deadline - time.time())
            if not ready:
                break
            try:
                packet, _addr = recv_sock.recvfrom(65535)
            except OSError:
                continue

            ip = network.parse_ip_header(packet)
            if ip is None or ip.src_ip != host:
                continue
            tcp = network.parse_tcp_header(packet, ip.header_len)
            if tcp is None or tcp.dst_port != src_port:
                continue
            if tcp.src_port not in states:
                continue

            if tcp.is_syn_ack:
                states[tcp.src_port] = "open"
            elif tcp.is_rst:
                states[tcp.src_port] = "closed"
            pending.discard(tcp.src_port)
    finally:
        send_sock.close()
        recv_sock.close()

    return [PortResult(port=p, state=s) for p, s in states.items()]


# ---------------------------------------------------------------------------
# Public entry point
# ---------------------------------------------------------------------------
def scan_ports(host: str, ports: Optional[List[int]] = None,
               method: str = "auto", timeout: float = 2.0,
               progress: ProgressCallback = None) -> List[PortResult]:
    """Scan ``ports`` on ``host``, choosing the best available method.

    ``method`` may be ``"syn"``, ``"connect"`` or ``"auto"`` (default). ``auto``
    attempts a SYN scan and transparently falls back to a connect scan if raw
    sockets are unavailable.
    """
    ports = ports or DEFAULT_PORTS

    if method == "connect":
        return connect_scan(host, ports, timeout=timeout, progress=progress)

    if method in ("syn", "auto"):
        try:
            return syn_scan(host, ports, timeout=timeout, progress=progress)
        except (PermissionError, OSError) as exc:
            if method == "syn":
                raise
            log.info("SYN scan unavailable (%s); falling back to connect scan.", exc)
            return connect_scan(host, ports, timeout=1.0, progress=progress)

    raise ValueError(f"Unknown scan method: {method!r}")
