import socket

import pytest

import secraft as sec
from secraft.net.portscan import parse_ports


def _closed_port() -> int:
    sock = socket.socket()
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
    sock.close()
    return port


def test_parse_ports():
    assert parse_ports(80) == [80]
    assert parse_ports("80,443") == [80, 443]
    assert parse_ports("1-3") == [1, 2, 3]
    assert parse_ports([443, 80, 80]) == [80, 443]
    assert parse_ports("all")[0] == 1 and len(parse_ports("all")) == 65535
    assert 22 in parse_ports(None)
    with pytest.raises(ValueError):
        parse_ports("abc")


def test_portscan_finds_open_port(http_server):
    _base, port = http_server
    r = sec.portscan("127.0.0.1", ports=[port], timeout=1.0)
    assert r.ok and r.found
    assert port in r.ports
    assert r.engine == "connect"


def test_portscan_closed_port_is_empty_not_error():
    # 注意：这台机器上连本机关闭端口会被静默丢包（返回超时而不是 RST），
    # 所以这里只断言"不是错误、没有端口"，具体措辞交给 _describe 的单测。
    port = _closed_port()
    r = sec.portscan("127.0.0.1", ports=[port], timeout=0.5)
    assert r.ok
    assert r.empty
    assert r.ports == []
    assert r.message in ("host is up, but no port is open",
                         "no response from target")


def test_describe_three_way_classification():
    from secraft.net.portscan import _describe

    status, message, _reason, _hint = _describe(
        {"open": [], "closed": 5, "filtered": 0}, 5)
    assert status == "empty" and "is up" in message

    status, message, _reason, hint = _describe(
        {"open": [], "closed": 0, "filtered": 5}, 5)
    assert status == "empty" and "no response" in message
    assert "down" in hint or "firewall" in hint

    status, message, _reason, _hint = _describe(
        {"open": [22, 80], "closed": 3, "filtered": 0}, 5)
    assert status == "ok" and "2 port(s) open" in message


def test_portscan_bad_host_is_error():
    r = sec.portscan("no-such-host.invalid", ports=[80], timeout=0.3)
    assert r.failed
    assert "resolve" in r.error


def test_portscan_empty_target():
    r = sec.portscan("")
    assert r.failed


def test_portscan_bad_ports():
    r = sec.portscan("127.0.0.1", ports="abc")
    assert r.failed


def test_portscan_bad_timeout():
    r = sec.portscan("127.0.0.1", ports=[80], timeout=0)
    assert r.failed


def test_banner_on_open_port(http_server):
    _base, port = http_server
    r = sec.banner("127.0.0.1", ports=[port], timeout=1.0)
    assert r.ok
    assert any(row["port"] == port for row in r.data)


def test_synscan_falls_back_gracefully(http_server):
    _base, port = http_server
    r = sec.synscan("127.0.0.1", ports=[port], timeout=1.0, fallback=True)
    assert isinstance(r.ok, bool)
    from secraft.net import _synraw

    if not _synraw.raw_available():
        assert "fallback" in r.engine


def test_synscan_without_fallback_is_error_on_unsupported():
    from secraft.net import _synraw

    if _synraw.raw_available():
        pytest.skip("当前环境支持原生 SYN")
    r = sec.synscan("127.0.0.1", ports=[80], fallback=False)
    assert r.failed
    assert r.error



def test_banner_reads_greeting_before_probing():
    """服务端先说话的协议（SMTP/SSH/POP3）必须能抓到，不能被探测报文打断。"""
    import threading
    import time

    srv = socket.socket()
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", 0))
    srv.listen(5)
    port = srv.getsockname()[1]

    def serve():
        while True:
            try:
                conn, _ = srv.accept()
            except OSError:
                return
            try:
                conn.sendall(b"220 mail.test ESMTP ready\r\n")
                time.sleep(0.2)
            except OSError:
                pass
            finally:
                conn.close()

    threading.Thread(target=serve, daemon=True).start()
    try:
        r = sec.banner("127.0.0.1", ports=[port], timeout=1.5)
        assert r.found, r
        assert "ESMTP" in r.data[0]["banner"]
    finally:
        srv.close()


def test_banner_plaintext_service_on_tls_port(monkeypatch):
    """TLS 白名单端口上跑明文 HTTP 时，TLS 失败后必须换新连接再探，不能空手而归。"""
    import http.server
    import socketserver
    import threading

    import importlib

    bannermod = importlib.import_module("secraft.net.banner")

    class Quiet(http.server.SimpleHTTPRequestHandler):
        def log_message(self, *a):
            pass

    srv = socketserver.TCPServer(("127.0.0.1", 0), Quiet)
    port = srv.server_address[1]
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    monkeypatch.setattr(bannermod, "_TLS_PORTS", {port})
    try:
        r = sec.banner("127.0.0.1", ports=[port], timeout=1.5)
        assert r.found, r
        assert "HTTP/" in r.data[0]["banner"]
    finally:
        srv.shutdown()
        srv.server_close()


def test_common_ports_are_tcp_only():
    from secraft.net.portscan import COMMON_PORTS

    udp_only = {67, 69, 161, 162, 623}
    assert not (udp_only & set(COMMON_PORTS)), udp_only & set(COMMON_PORTS)
    assert 161 not in sec.parse_ports(None)


def test_ipv6_only_target_is_reported(monkeypatch):
    import importlib

    ps = importlib.import_module("secraft.net.portscan")

    def fake_getaddrinfo(host, *args, **kwargs):
        if host == "v6only.example":
            return [(socket.AF_INET6, socket.SOCK_STREAM, 6, "", ("::1", 0, 0, 0))]
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", 0))]

    monkeypatch.setattr(ps.socket, "getaddrinfo", fake_getaddrinfo)
    r = sec.portscan("v6only.example", ports=[80], timeout=0.2)
    assert r.failed
    assert "IPv6" in r.error
