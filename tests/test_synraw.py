import socket
import struct

import pytest

from secraft.net import _synraw as sr


def test_checksum_of_valid_header_is_zero():
    packet = sr.build_ipv4("192.168.1.1", "192.168.1.2", b"x" * 20)
    assert sr.checksum(packet[:20]) == 0


def test_tcp_checksum_is_valid():
    src, dst = "10.0.0.1", "10.0.0.2"
    tcp = sr.build_tcp_syn(src, dst, 40000, 80, seq=12345)
    pseudo = (
        socket.inet_aton(src) + socket.inet_aton(dst)
        + struct.pack("!BBH", 0, 6, len(tcp))
    )
    assert sr.checksum(pseudo + tcp) == 0


def test_build_syn_packet_layout():
    pkt = sr.build_syn_packet("10.0.0.1", "10.0.0.2", 40000, 443, ttl=32)
    assert len(pkt) == 40
    assert pkt[0] >> 4 == 4
    assert pkt[8] == 32          # ttl
    assert pkt[9] == 6           # TCP
    assert pkt[20:22] == struct.pack("!H", 40000)
    assert pkt[22:24] == struct.pack("!H", 443)
    assert pkt[33] & sr.SYN      # 标志位里有 SYN


def test_parse_roundtrip():
    pkt = sr.build_syn_packet("10.0.0.1", "10.0.0.2", 40001, 22)
    parsed = sr.parse_ipv4_tcp(pkt)
    assert parsed["src"] == "10.0.0.1"
    assert parsed["dst"] == "10.0.0.2"
    assert parsed["sport"] == 40001
    assert parsed["dport"] == 22
    assert sr.verdict(parsed["flags"]) == ""


def test_parse_rejects_malformed():
    assert sr.parse_ipv4_tcp(b"") is None
    assert sr.parse_ipv4_tcp(b"\x45") is None
    assert sr.parse_ipv4_tcp(b"\x45" + b"\x00" * 18) is None
    # 版本不是 4
    assert sr.parse_ipv4_tcp(b"\x65" + b"\x00" * 39) is None
    # 不是 TCP（protocol=17）
    bad = bytearray(sr.build_syn_packet("10.0.0.1", "10.0.0.2", 1, 2))
    bad[9] = 17
    assert sr.parse_ipv4_tcp(bytes(bad)) is None


def test_verdict():
    assert sr.verdict(sr.SYN | sr.ACK) == "open"
    assert sr.verdict(sr.RST) == "closed"
    assert sr.verdict(sr.RST | sr.ACK) == "closed"
    assert sr.verdict(0) == ""
    assert sr.verdict(sr.SYN) == ""


def test_available_matches_platform():
    if not sr.raw_available():
        assert sr.unavailable_reason()
    else:
        assert sr.unavailable_reason() == ""


def test_scan_without_privilege_raises(monkeypatch):
    if sr.raw_available():
        pytest.skip("当前环境是 root，无法测这条")
    with pytest.raises(PermissionError):
        sr.raw_scan("127.0.0.1", [80], timeout=0.1)
