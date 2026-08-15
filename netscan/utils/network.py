"""
network.py
==========

Low-level networking helpers for NetScan.

This module contains the "from scratch" parts of the tool: manual construction
and parsing of IP, TCP, ICMP and ARP packets, plus the checksum routine they all
rely on. Keeping this logic in one place means the scanner modules
(``portscan``, ``discovery``, ``fingerprint``) stay readable and only deal with
*scanning logic*, not byte layout.

Nothing here needs a third-party library -- everything is built on the Python
standard library (``socket`` and ``struct``). Raw-socket operations require
elevated privileges (``sudo`` on Linux, Administrator + Npcap on Windows).
"""

from __future__ import annotations

import random
import socket
import struct
from dataclasses import dataclass
from typing import Optional


# ---------------------------------------------------------------------------
# Checksum
# ---------------------------------------------------------------------------
def checksum(data: bytes) -> int:
    """Compute the 16-bit one's-complement checksum used by IP/TCP/ICMP.

    The algorithm sums the data in 16-bit words, folds any carry bits back in,
    and returns the one's complement of the result.
    """
    if len(data) % 2:
        data += b"\x00"  # pad to an even number of bytes
    total = 0
    for i in range(0, len(data), 2):
        word = (data[i] << 8) + data[i + 1]
        total += word
        total = (total & 0xFFFF) + (total >> 16)  # fold carries
    return ~total & 0xFFFF


# ---------------------------------------------------------------------------
# Local address discovery
# ---------------------------------------------------------------------------
def get_source_ip(target: str = "8.8.8.8") -> str:
    """Return the local IP the OS would use to reach ``target``.

    Uses a UDP socket that is never actually sent on -- ``connect`` on a
    datagram socket only sets the default route, so this is a cheap and
    reliable way to learn our own outbound address without hard-coding it.
    """
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        sock.connect((target, 80))
        return sock.getsockname()[0]
    except OSError:
        return "127.0.0.1"
    finally:
        sock.close()


# ---------------------------------------------------------------------------
# IP header
# ---------------------------------------------------------------------------
def build_ip_header(src_ip: str, dst_ip: str, payload_len: int,
                    proto: int = socket.IPPROTO_TCP, ttl: int = 64) -> bytes:
    """Build a 20-byte IPv4 header (no options)."""
    version_ihl = (4 << 4) | 5          # IPv4, header length = 5 * 32-bit words
    tos = 0
    total_length = 20 + payload_len
    identification = random.randint(0, 0xFFFF)
    flags_fragment = 0
    header_checksum = 0                  # computed with the field zeroed
    src = socket.inet_aton(src_ip)
    dst = socket.inet_aton(dst_ip)

    header = struct.pack(
        "!BBHHHBBH4s4s",
        version_ihl, tos, total_length, identification,
        flags_fragment, ttl, proto, header_checksum, src, dst,
    )
    header_checksum = checksum(header)
    return struct.pack(
        "!BBHHHBBH4s4s",
        version_ihl, tos, total_length, identification,
        flags_fragment, ttl, proto, header_checksum, src, dst,
    )


# ---------------------------------------------------------------------------
# TCP header (SYN)
# ---------------------------------------------------------------------------
def build_tcp_syn(src_ip: str, dst_ip: str, src_port: int, dst_port: int) -> bytes:
    """Build a 20-byte TCP header with only the SYN flag set.

    The TCP checksum is computed over a *pseudo-header* (source/destination IP,
    protocol and TCP length) followed by the TCP header itself, as required by
    RFC 793.
    """
    seq = random.randint(0, 0xFFFFFFFF)
    ack = 0
    data_offset = (5 << 4)              # 5 * 32-bit words, no options
    flags = 0x02                        # SYN
    window = socket.htons(5840)
    tcp_checksum = 0
    urg_ptr = 0

    tcp_header = struct.pack(
        "!HHLLBBHHH",
        src_port, dst_port, seq, ack,
        data_offset, flags, window, tcp_checksum, urg_ptr,
    )

    # Pseudo-header for checksum calculation
    pseudo = struct.pack(
        "!4s4sBBH",
        socket.inet_aton(src_ip), socket.inet_aton(dst_ip),
        0, socket.IPPROTO_TCP, len(tcp_header),
    )
    tcp_checksum = checksum(pseudo + tcp_header)

    return struct.pack(
        "!HHLLBBHHH",
        src_port, dst_port, seq, ack,
        data_offset, flags, window, tcp_checksum, urg_ptr,
    )


def build_syn_packet(src_ip: str, dst_ip: str, src_port: int, dst_port: int) -> bytes:
    """Return a complete IP + TCP SYN packet ready to send on a raw socket."""
    tcp = build_tcp_syn(src_ip, dst_ip, src_port, dst_port)
    ip = build_ip_header(src_ip, dst_ip, payload_len=len(tcp))
    return ip + tcp


# ---------------------------------------------------------------------------
# Parsing
# ---------------------------------------------------------------------------
@dataclass
class IPPacket:
    """Parsed fields from an IPv4 header that the scanner cares about."""
    ttl: int
    protocol: int
    src_ip: str
    dst_ip: str
    header_len: int


def parse_ip_header(packet: bytes) -> Optional[IPPacket]:
    """Parse the leading IPv4 header of ``packet``; return ``None`` if invalid."""
    if len(packet) < 20:
        return None
    version_ihl = packet[0]
    ihl = (version_ihl & 0x0F) * 4
    ttl = packet[8]
    protocol = packet[9]
    src_ip = socket.inet_ntoa(packet[12:16])
    dst_ip = socket.inet_ntoa(packet[16:20])
    return IPPacket(ttl=ttl, protocol=protocol, src_ip=src_ip,
                    dst_ip=dst_ip, header_len=ihl)


@dataclass
class TCPResponse:
    """Parsed TCP header fields used to decide a port's state."""
    src_port: int
    dst_port: int
    flags: int
    window: int

    @property
    def is_syn_ack(self) -> bool:
        # SYN (0x02) + ACK (0x10) both set -> port is open
        return (self.flags & 0x12) == 0x12

    @property
    def is_rst(self) -> bool:
        # RST (0x04) set -> port is closed
        return (self.flags & 0x04) != 0


def parse_tcp_header(packet: bytes, ip_header_len: int) -> Optional[TCPResponse]:
    """Parse the TCP header that follows the IP header in ``packet``."""
    tcp_start = ip_header_len
    if len(packet) < tcp_start + 20:
        return None
    src_port, dst_port, _seq, _ack, offset_reserved, flags, window = struct.unpack(
        "!HHLLBBH", packet[tcp_start:tcp_start + 16]
    )
    return TCPResponse(src_port=src_port, dst_port=dst_port,
                       flags=flags, window=window)


# ---------------------------------------------------------------------------
# ICMP echo (used by ping sweep and TTL-based OS detection)
# ---------------------------------------------------------------------------
def build_icmp_echo(identifier: int, sequence: int, payload: bytes = b"netscan") -> bytes:
    """Build an ICMP echo-request (type 8) packet."""
    icmp_type = 8
    code = 0
    chk = 0
    header = struct.pack("!BBHHH", icmp_type, code, chk, identifier, sequence)
    chk = checksum(header + payload)
    header = struct.pack("!BBHHH", icmp_type, code, chk, identifier, sequence)
    return header + payload
