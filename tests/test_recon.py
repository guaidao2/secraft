import socket
import struct

import pytest

import secraft as sec
from secraft.recon import dns as dnsmod
from secraft.result import Result


def _fake_response() -> bytes:
    question = dnsmod._encode_name("example.com") + struct.pack(">HH", 1, 1)
    header = struct.pack(">HHHHHH", 0x1234, 0x8180, 1, 2, 0, 0)
    # 答案 1：A 记录，名字用压缩指针指回 question
    a = b"\xc0\x0c" + struct.pack(">HHIH", 1, 1, 60, 4) + socket.inet_aton("1.2.3.4")
    # 答案 2：CNAME，名字也压缩，rdata 里是完整名字
    cname_rdata = dnsmod._encode_name("alias.example.com")
    cname = b"\xc0\x0c" + struct.pack(">HHIH", 5, 1, 60, len(cname_rdata)) + cname_rdata
    return header + question + a + cname


def test_encode_name():
    assert dnsmod._encode_name("a.com") == b"\x01a\x03com\x00"
    assert dnsmod._encode_name("a.com.") == b"\x01a\x03com\x00"
    assert dnsmod._encode_name("") == b"\x00"


def test_build_query_header():
    packet, txid = dnsmod.build_query("example.com", 1)
    assert struct.unpack(">H", packet[:2])[0] == txid
    assert struct.unpack(">H", packet[2:4])[0] == 0x0100
    assert struct.unpack(">H", packet[4:6])[0] == 1  # qdcount
    assert packet.endswith(struct.pack(">HH", 1, 1))


def test_parse_with_compression():
    parsed = dnsmod._parse(_fake_response())
    assert parsed["rcode"] == 0
    assert len(parsed["answers"]) == 2
    assert parsed["answers"][0]["data"] == "1.2.3.4"
    assert parsed["answers"][0]["type"] == "A"
    assert parsed["answers"][1]["type"] == "CNAME"
    assert parsed["answers"][1]["data"] == "alias.example.com"


def test_parse_txt_record():
    question = dnsmod._encode_name("x.com") + struct.pack(">HH", 16, 1)
    header = struct.pack(">HHHHHH", 1, 0x8180, 1, 1, 0, 0)
    rdata = b"\x03abc\x02de"
    answer = b"\xc0\x0c" + struct.pack(">HHIH", 16, 1, 60, len(rdata)) + rdata
    parsed = dnsmod._parse(header + question + answer)
    assert parsed["answers"][0]["data"] == "abcde"


def test_parse_truncated_is_safe():
    with pytest.raises(ValueError):
        dnsmod._parse(b"\x00")


def test_resolve_unknown_type():
    r = sec.dns.resolve("example.com", "NOPE")
    assert r.failed
    assert "unsupported" in r.error


def test_resolve_empty_name():
    r = sec.dns.resolve("")
    assert r.failed


def test_resolve_real_domain():
    if sec.dns.default_server() is None:
        pytest.skip("当前环境没有可用的 DNS 服务器")
    r = sec.dns.resolve("example.com", "A")
    assert isinstance(r, Result)
    if r.ok:
        assert r.found
        for row in r.data:
            assert row["type"] == "A"
    else:
        assert r.failed and r.error


def test_subdomain_runs():
    if sec.dns.default_server() is None:
        pytest.skip("当前环境没有可用的 DNS 服务器")
    r = sec.subdomain("example.com", words=["www", "definitely-not-here-xyz"],
                      workers=2, timeout=3.0, check_wildcard=False)
    assert isinstance(r, Result)
    assert not r.failed


def test_subdomain_empty_domain():
    r = sec.subdomain("")
    assert r.failed


def test_subdomain_missing_wordlist():
    r = sec.subdomain("example.com", wordlist="./no-such-file.txt")
    assert r.failed
