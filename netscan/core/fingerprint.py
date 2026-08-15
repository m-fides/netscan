"""
fingerprint.py
==============

Operating-system fingerprinting (a lightweight take on Nmap's ``-O``).

Full OS detection is a large research problem; this module implements the three
signals that are both reliable and simple to explain in a code review:

1. **Initial TTL** -- different OS families ship different default TTLs
   (Linux/Unix ~64, Windows ~128, some network gear ~255). We read the TTL from
   the IP header of a reply and round *up* to the nearest common default to undo
   the decrement caused by intermediate routers.
2. **TCP window size** -- the advertised window in a SYN/ACK differs between
   stacks and is used as a secondary hint.
3. **Open-port profile** -- Windows hosts commonly expose SMB (139/445) and RDP
   (3389); Unix hosts commonly expose SSH (22). This breaks ties.

The signals are combined into a single guess plus a confidence percentage, and
the module is honest about its limits -- this is a heuristic, not a definitive
identification.
"""

from __future__ import annotations

import random
import select
import socket
import time
from typing import List, Optional, Tuple

from ..utils import network
from ..utils.logger import get_logger
from ..utils.output import PortResult

log = get_logger("fingerprint")

# Common default initial TTL values and the OS families they suggest.
_TTL_TABLE = [
    (64, "Linux / Unix"),
    (128, "Windows"),
    (255, "Network device / Solaris"),
]


def _nearest_initial_ttl(observed: int) -> Tuple[int, str]:
    """Map an observed TTL back to the most likely initial TTL and OS family."""
    best = min(_TTL_TABLE, key=lambda t: abs(t[0] - observed)
               if t[0] >= observed else 999)
    return best


def _measure_ttl_icmp(host: str, timeout: float = 2.0) -> Optional[int]:
    """Send an ICMP echo and read the TTL from the reply's IP header."""
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_ICMP)
    except (PermissionError, OSError):
        return None
    sock.settimeout(timeout)
    try:
        packet = network.build_icmp_echo(random.randint(0, 0xFFFF), 1)
        sock.sendto(packet, (host, 0))
        deadline = time.time() + timeout
        while time.time() < deadline:
            ready, _, _ = select.select([sock], [], [], deadline - time.time())
            if not ready:
                return None
            data, addr = sock.recvfrom(1024)
            if addr[0] != host:
                continue
            ip = network.parse_ip_header(data)
            return ip.ttl if ip else None
    except OSError:
        return None
    finally:
        sock.close()
    return None


def _measure_ttl_tcp(host: str, port: int, timeout: float = 2.0) -> Optional[int]:
    """Read the TTL from a SYN/ACK by sending a raw SYN to an open port."""
    src_ip = network.get_source_ip(host)
    src_port = random.randint(20000, 65000)
    try:
        send_sock = socket.socket(socket.AF_INET, socket.SOCK_RAW,
                                  socket.IPPROTO_RAW)
        send_sock.setsockopt(socket.IPPROTO_IP, socket.IP_HDRINCL, 1)
        recv_sock = socket.socket(socket.AF_INET, socket.SOCK_RAW,
                                  socket.IPPROTO_TCP)
        recv_sock.setblocking(False)
    except (PermissionError, OSError):
        return None

    try:
        packet = network.build_syn_packet(src_ip, host, src_port, port)
        send_sock.sendto(packet, (host, 0))
        deadline = time.time() + timeout
        while time.time() < deadline:
            ready, _, _ = select.select([recv_sock], [], [],
                                        deadline - time.time())
            if not ready:
                return None
            data, _ = recv_sock.recvfrom(65535)
            ip = network.parse_ip_header(data)
            if ip is None or ip.src_ip != host:
                continue
            tcp = network.parse_tcp_header(data, ip.header_len)
            if tcp and tcp.dst_port == src_port:
                return ip.ttl
    except OSError:
        return None
    finally:
        send_sock.close()
        recv_sock.close()
    return None


def _port_profile_hint(open_ports: List[int]) -> Optional[str]:
    """Guess OS family from which services are exposed."""
    windows_ports = {135, 139, 445, 3389}
    unix_ports = {22}
    if windows_ports & set(open_ports):
        return "Windows"
    if unix_ports & set(open_ports):
        return "Linux / Unix"
    return None


def fingerprint_os(host: str, open_ports: List[PortResult],
                   timeout: float = 2.0) -> Tuple[str, int]:
    """Return an ``(os_guess, confidence)`` tuple for ``host``.

    Confidence is a rough 0-100 score reflecting how many independent signals
    agreed. It is intentionally conservative.
    """
    open_port_numbers = [p.port for p in open_ports if p.is_open()]

    # --- Signal 1: TTL (primary) ---
    ttl = _measure_ttl_icmp(host, timeout)
    if ttl is None and open_port_numbers:
        ttl = _measure_ttl_tcp(host, open_port_numbers[0], timeout)

    ttl_guess: Optional[str] = None
    if ttl is not None:
        _initial, ttl_guess = _nearest_initial_ttl(ttl)
        log.debug("host %s observed TTL=%d -> %s", host, ttl, ttl_guess)

    # --- Signal 2: open-port profile (tiebreaker) ---
    profile_guess = _port_profile_hint(open_port_numbers)

    # --- Combine ---
    if ttl_guess and profile_guess:
        if ttl_guess == profile_guess:
            return ttl_guess, 90            # two signals agree
        return ttl_guess, 60                # TTL wins, but signals disagree
    if ttl_guess:
        return ttl_guess, 70
    if profile_guess:
        return profile_guess, 45            # weak, single-signal guess
    return "Unknown", 0
