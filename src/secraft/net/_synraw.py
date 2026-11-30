"""Raw packet layer: build IP/TCP by hand, no scapy.

Three jobs only: compute checksums, build the SYN, parse what comes back.
Windows has no usable raw socket from plain Python (Npcap is a driver plus DLL,
not BSD socket semantics), so only Linux's SOCK_RAW path is implemented; the
caller is told why when that is not available.
"""

from __future__ import annotations

import os
import random
import select
import socket
import struct
import sys
import time
from typing import Dict, List, Optional, Tuple

__all__ = [
    "checksum", "build_tcp_syn", "build_ipv4", "build_syn_packet",
    "parse_ipv4_tcp", "verdict", "local_ip", "raw_available",
    "raw_scan", "unavailable_reason",
]

SYN = 0x02
ACK = 0x10
RST = 0x04


# --------------------------------------------------------------- building
def checksum(data: bytes) -> int:
    """RFC 1071 one's-complement checksum."""
    if len(data) & 1:
        data += b"\x00"
    total = 0
    for index in range(0, len(data), 2):
        total += (data[index] << 8) + data[index + 1]
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return (~total) & 0xFFFF


def build_tcp_syn(src_ip: str, dst_ip: str, sport: int, dport: int,
                  seq: Optional[int] = None, window: int = 64240) -> bytes:
    """Build a bare TCP SYN segment, checksum included."""
    seq = random.getrandbits(32) if seq is None else seq
    src = socket.inet_aton(src_ip)
    dst = socket.inet_aton(dst_ip)
    body = struct.pack(
        "!HHIIBBHHH", sport, dport, seq, 0, 5 << 4, SYN, window, 0, 0
    )
    pseudo = src + dst + struct.pack("!BBH", 0, 6, len(body))
    csum = checksum(pseudo + body)
    return struct.pack(
        "!HHIIBBHHH", sport, dport, seq, 0, 5 << 4, SYN, window, csum, 0
    )


def build_ipv4(src_ip: str, dst_ip: str, payload: bytes, ttl: int = 64,
               ident: Optional[int] = None) -> bytes:
    """Wrap a payload in an IPv4 header (protocol 6, TCP), checksum included."""
    ident = random.getrandbits(16) if ident is None else ident
    total_len = 20 + len(payload)
    src = socket.inet_aton(src_ip)
    dst = socket.inet_aton(dst_ip)
    header = struct.pack(
        "!BBHHHBBH4s4s", 0x45, 0, total_len, ident, 0x4000, ttl, 6, 0, src, dst
    )
    csum = checksum(header)
    header = struct.pack(
        "!BBHHHBBH4s4s", 0x45, 0, total_len, ident, 0x4000, ttl, 6, csum, src, dst
    )
    return header + payload


def build_syn_packet(src_ip: str, dst_ip: str, sport: int, dport: int,
                     ttl: int = 64) -> bytes:
    """Build a complete IPv4 + TCP SYN packet, ready for sendto."""
    return build_ipv4(src_ip, dst_ip, build_tcp_syn(src_ip, dst_ip, sport, dport),
                      ttl=ttl)


# --------------------------------------------------------------- parsing
def parse_ipv4_tcp(data: bytes) -> Optional[dict]:
    """Parse IPv4 + TCP; return None on a malformed packet instead of raising."""
    if len(data) < 20:
        return None
    if data[0] >> 4 != 4:
        return None
    ihl = (data[0] & 0x0F) * 4
    if ihl < 20 or len(data) < ihl + 20:
        return None
    if data[9] != 6:  # protocol 6 is TCP
        return None
    total_len = struct.unpack("!H", data[2:4])[0]
    if total_len and total_len < ihl + 20:
        return None
    tcp = data[ihl: ihl + 20]
    sport, dport, seq, ack = struct.unpack("!HHII", tcp[:12])
    flags = tcp[13]
    return {
        "src": socket.inet_ntoa(data[12:16]),
        "dst": socket.inet_ntoa(data[16:20]),
        "sport": sport,
        "dport": dport,
        "seq": seq,
        "ack": ack,
        "flags": flags,
    }


def verdict(flags: int) -> str:
    """Map TCP flags to a port state: SYN+ACK is open, RST is closed, else ""."""
    if flags & (SYN | ACK) == (SYN | ACK):
        return "open"
    if flags & RST:
        return "closed"
    return ""


# --------------------------------------------------------------- environment
def local_ip(dst_ip: str) -> str:
    """Return the local address the kernel would use to reach dst_ip."""
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        sock.connect((dst_ip, 9))
        return sock.getsockname()[0]
    finally:
        sock.close()


def unavailable_reason() -> str:
    """Return why raw sockets are unavailable, or "" when they are."""
    if not sys.platform.startswith("linux"):
        return (
            "not running on Linux: a native SYN scan needs raw sockets, "
            "which Windows/macOS don't expose (that needs the Npcap driver layer)"
        )
    try:
        if os.geteuid() != 0:
            return "SYN scanning needs root on Linux"
    except AttributeError:  # pragma: no cover
        return "this platform has no os.geteuid"
    return ""


def raw_available() -> bool:
    """True when a raw-socket scan can actually run here."""
    return not unavailable_reason()


# --------------------------------------------------------------- scanning
def _pick_sport(used: Dict[int, int]) -> int:
    while True:
        port = random.randint(20000, 65000)
        if port not in used:
            return port


def raw_scan(ip: str, ports: List[int], timeout: float) -> Tuple[List[int], List[int]]:
    """Send SYNs and collect the replies; returns (open, closed) ports."""
    reason = unavailable_reason()
    if reason:
        raise PermissionError(reason)

    src_ip = local_ip(ip)
    sender = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_TCP)
    sender.setsockopt(socket.IPPROTO_IP, socket.IP_HDRINCL, 1)
    recver = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_TCP)
    recver.setblocking(False)

    probes: Dict[int, int] = {}
    try:
        for port in ports:
            sport = _pick_sport(probes)
            probes[sport] = port
            packet = build_syn_packet(src_ip, ip, sport, port)
            try:
                sender.sendto(packet, (ip, 0))
            except OSError:
                probes.pop(sport, None)

        opened: List[int] = []
        closed: List[int] = []
        deadline = time.time() + max(timeout, 0.1)
        while probes:
            remain = deadline - time.time()
            if remain <= 0:
                break
            readable, _, _ = select.select([recver], [], [], min(0.2, remain))
            if not readable:
                continue
            try:
                data, _addr = recver.recvfrom(65535)
            except OSError:
                continue
            parsed = parse_ipv4_tcp(data)
            if not parsed or parsed["src"] != ip:
                continue
            target_port = probes.pop(parsed["dport"], None)
            if target_port is None:
                continue
            state = verdict(parsed["flags"])
            if state == "open":
                opened.append(target_port)
            elif state == "closed":
                closed.append(target_port)
        return sorted(opened), sorted(closed)
    finally:
        for sock in (sender, recver):
            try:
                sock.close()
            except OSError:
                pass
