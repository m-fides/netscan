"""
discovery.py
============

Host discovery ("is this machine alive?"), equivalent to Nmap's ping-sweep
(``-sn``).

Three techniques are provided, tried in order of reliability for a local
subnet:

1. **ARP scan** (Linux only) -- operates at layer 2, so a host firewall cannot
   silently drop it the way it can drop ICMP. This is the most reliable method
   on a LAN and is why a firewalled Windows target still shows up. It also
   yields each host's MAC address, from which the NIC vendor is looked up.
2. **ICMP echo (ping)** -- the classic method; may be blocked by host firewalls.
3. **TCP ping** -- a SYN to a common port; if anything comes back (SYN/ACK or
   RST) the host is alive. Works without raw sockets, so it is the universal
   fallback.

Each successful probe is timed to report a round-trip latency, and MAC
addresses are resolved to a vendor via ``data/oui.csv`` -- both mirror what
Nmap shows on a local ping sweep.

The public entry point ``ping_sweep`` expands a CIDR range and returns the live
hosts it finds.
"""

from __future__ import annotations

import csv
import errno
import ipaddress
import os
import random
import select
import socket
import struct
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import Dict, List, Optional, Tuple

from ..utils import network
from ..utils.logger import get_logger
from ..utils.output import HostResult

log = get_logger("discovery")


# ---------------------------------------------------------------------------
# MAC -> vendor lookup (loaded once from data/oui.csv)
# ---------------------------------------------------------------------------
_OUI_TABLE: Dict[str, str] = {}


def _load_oui() -> Dict[str, str]:
    global _OUI_TABLE
    if _OUI_TABLE:
        return _OUI_TABLE
    path = os.path.normpath(
        os.path.join(os.path.dirname(__file__), "..", "data", "oui.csv"))
    try:
        with open(path, newline="", encoding="utf-8") as fh:
            reader = csv.reader(fh)
            next(reader, None)  # header
            for row in reader:
                if len(row) >= 2:
                    _OUI_TABLE[row[0].strip().upper()] = row[1].strip()
    except OSError as exc:
        log.debug("could not load OUI table: %s", exc)
    return _OUI_TABLE


def mac_vendor(mac: str) -> str:
    """Return the NIC vendor for a MAC address, or '' if unknown."""
    if not mac:
        return ""
    prefix = mac.upper().replace(":", "").replace("-", "")[:6]
    return _load_oui().get(prefix, "")


# ---------------------------------------------------------------------------
# Range expansion
# ---------------------------------------------------------------------------
def expand_targets(target: str) -> List[str]:
    """Expand a single IP or CIDR (e.g. ``192.168.56.0/24``) into host IPs."""
    try:
        net = ipaddress.ip_network(target, strict=False)
    except ValueError:
        # Not a network -- treat as a single host / resolvable name.
        try:
            return [socket.gethostbyname(target)]
        except socket.gaierror:
            return [target]
    if net.num_addresses == 1:
        return [str(net.network_address)]
    return [str(ip) for ip in net.hosts()]


# ---------------------------------------------------------------------------
# TCP ping (universal fallback, no privileges) -- returns (alive, latency_ms)
# ---------------------------------------------------------------------------
def _tcp_ping(host: str, ports: Tuple[int, ...] = (80, 443, 22, 445),
              timeout: float = 1.0) -> Tuple[bool, Optional[float]]:
    """Return (alive, latency_ms). A refused connection still means 'alive'."""
    for port in ports:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(timeout)
        start = time.perf_counter()
        try:
            code = sock.connect_ex((host, port))
            # 0 == open; ECONNREFUSED == closed port but host is alive.
            if code == 0 or code == errno.ECONNREFUSED:
                return True, (time.perf_counter() - start) * 1000.0
        except OSError:
            pass
        finally:
            sock.close()
    return False, None


# ---------------------------------------------------------------------------
# ICMP ping (requires raw socket privileges) -- returns (alive, latency_ms)
# ---------------------------------------------------------------------------
def _icmp_ping(host: str, timeout: float = 1.0) -> Tuple[bool, Optional[float]]:
    """Return (alive, latency_ms) for an ICMP echo request/reply."""
    sock = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_ICMP)
    sock.settimeout(timeout)
    ident = random.randint(0, 0xFFFF)
    packet = network.build_icmp_echo(ident, 1)
    start = time.perf_counter()
    try:
        sock.sendto(packet, (host, 0))
        deadline = time.time() + timeout
        while time.time() < deadline:
            ready, _, _ = select.select([sock], [], [], deadline - time.time())
            if not ready:
                return False, None
            data, addr = sock.recvfrom(1024)
            if addr[0] == host:
                return True, (time.perf_counter() - start) * 1000.0
        return False, None
    except OSError:
        return False, None
    finally:
        sock.close()


# ---------------------------------------------------------------------------
# ARP scan (Linux only, layer 2) -- returns {ip: (mac, latency_ms)}
# ---------------------------------------------------------------------------
def arp_scan(target: str, timeout: float = 2.0) -> Dict[str, Tuple[str, float]]:
    """Discover live hosts on the local subnet via ARP.

    Returns ``{ip: (mac, latency_ms)}``. Only works on Linux (uses
    ``AF_PACKET``); returns an empty dict on any other platform or on error so
    callers can fall back gracefully.
    """
    if not hasattr(socket, "AF_PACKET"):
        return {}  # not Linux

    hosts = expand_targets(target)
    src_ip = network.get_source_ip(hosts[0] if hosts else "8.8.8.8")

    try:
        sock = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(0x0003))
        sock.settimeout(timeout)
        iface = _guess_interface()
        if iface is None:
            return {}
        sock.bind((iface, 0))
        src_mac = sock.getsockname()[4]
    except (PermissionError, OSError) as exc:
        log.debug("ARP scan unavailable: %s", exc)
        return {}

    found: Dict[str, Tuple[str, float]] = {}
    sent_at: Dict[str, float] = {}
    try:
        for ip in hosts:
            frame = _build_arp_request(src_mac, src_ip, ip)
            try:
                sent_at[ip] = time.perf_counter()
                sock.send(frame)
            except OSError:
                continue

        deadline = time.time() + timeout
        while time.time() < deadline:
            ready, _, _ = select.select([sock], [], [], deadline - time.time())
            if not ready:
                break
            try:
                frame = sock.recv(65535)
            except OSError:
                continue
            parsed = _parse_arp_reply(frame)
            if parsed:
                ip, mac = parsed
                if ip in found:
                    continue
                start = sent_at.get(ip)
                latency = (time.perf_counter() - start) * 1000.0 if start else 0.0
                found[ip] = (mac, latency)
    finally:
        sock.close()
    return found


def _guess_interface() -> Optional[str]:
    """Best-effort guess of the primary non-loopback interface name (Linux)."""
    try:
        with open("/proc/net/route") as fh:
            for line in fh.readlines()[1:]:
                fields = line.strip().split()
                # Destination 00000000 == default route
                if fields[1] == "00000000":
                    return fields[0]
    except OSError:
        pass
    return None


def _build_arp_request(src_mac: bytes, src_ip: str, dst_ip: str) -> bytes:
    """Build an Ethernet frame carrying an ARP 'who-has' request."""
    broadcast = b"\xff\xff\xff\xff\xff\xff"
    eth = struct.pack("!6s6sH", broadcast, src_mac, 0x0806)  # EtherType ARP
    arp = struct.pack(
        "!HHBBH6s4s6s4s",
        1,                                  # hardware type: Ethernet
        0x0800,                             # protocol type: IPv4
        6, 4,                               # hw/proto address lengths
        1,                                  # opcode: request
        src_mac, socket.inet_aton(src_ip),
        b"\x00" * 6, socket.inet_aton(dst_ip),
    )
    return eth + arp


def _parse_arp_reply(frame: bytes) -> Optional[Tuple[str, str]]:
    """Parse an ARP reply frame; return (ip, mac) or None."""
    if len(frame) < 42:
        return None
    eth_type = struct.unpack("!H", frame[12:14])[0]
    if eth_type != 0x0806:
        return None
    opcode = struct.unpack("!H", frame[20:22])[0]
    if opcode != 2:  # only interested in replies
        return None
    sender_mac = ":".join(f"{b:02x}" for b in frame[22:28])
    sender_ip = socket.inet_ntoa(frame[28:32])
    return sender_ip, sender_mac


# ---------------------------------------------------------------------------
# Public entry point
# ---------------------------------------------------------------------------
def ping_sweep(target: str, timeout: float = 1.0,
               workers: int = 100) -> List[HostResult]:
    """Discover live hosts in ``target`` (IP or CIDR).

    Tries ARP first (best on a LAN), then falls back to ICMP, then TCP ping.
    Populates each host's MAC, vendor and latency where available.
    """
    hosts = expand_targets(target)
    results: Dict[str, HostResult] = {ip: HostResult(ip=ip) for ip in hosts}

    # 1) ARP -- fast, reliable, layer 2 (Linux + privileges only).
    arp_hits = arp_scan(target, timeout=max(timeout, 2.0))
    for ip, (mac, latency) in arp_hits.items():
        if ip in results:
            results[ip].is_up = True
            results[ip].mac = mac
            results[ip].vendor = mac_vendor(mac)
            results[ip].latency_ms = latency

    # Hosts still unconfirmed after ARP get an active probe.
    remaining = [ip for ip, h in results.items() if not h.is_up]
    if remaining:
        _probe_remaining(remaining, results, timeout, workers)

    return list(results.values())


def _probe_remaining(remaining: List[str], results: Dict[str, HostResult],
                     timeout: float, workers: int) -> None:
    """Probe hosts not found by ARP, using ICMP if possible else TCP ping."""
    icmp_ok = True
    try:
        test = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_ICMP)
        test.close()
    except (PermissionError, OSError):
        icmp_ok = False
        log.info("ICMP ping unavailable; using TCP ping for host discovery.")

    def probe(ip: str) -> Tuple[str, bool, Optional[float]]:
        if icmp_ok:
            try:
                alive, latency = _icmp_ping(ip, timeout)
                return ip, alive, latency
            except (PermissionError, OSError):
                alive, latency = _tcp_ping(ip, timeout=timeout)
                return ip, alive, latency
        alive, latency = _tcp_ping(ip, timeout=timeout)
        return ip, alive, latency

    with ThreadPoolExecutor(max_workers=workers) as pool:
        futures = [pool.submit(probe, ip) for ip in remaining]
        for future in as_completed(futures):
            ip, alive, latency = future.result()
            if alive:
                results[ip].is_up = True
                results[ip].latency_ms = latency
