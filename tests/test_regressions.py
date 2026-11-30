"""review 里查出来的每个 bug，各配一条回归测试。"""

import importlib
import socket
import threading
import time

import pytest

import secraft as sec
from secraft.recon import dns as dnsmod
submod = importlib.import_module("secraft.recon.subdomain")


# ------------------------------------------------------------------ 工具
def _listener(payload: bytes = b"", hold: float = 3.0, read_first: bool = True):
    srv = socket.socket()
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", 0))
    srv.listen(1)
    port = srv.getsockname()[1]

    def run():
        try:
            conn, _ = srv.accept()
        except OSError:
            return
        try:
            if read_first:
                conn.recv(4096)
            if payload:
                conn.sendall(payload)
            time.sleep(hold)
        except OSError:
            pass
        finally:
            conn.close()

    threading.Thread(target=run, daemon=True).start()
    return srv, port


# ------------------------------------------------------------------ P0
def test_cidr_huge_is_rejected_fast():
    start = time.time()
    r = sec.portscan("10.0.0.0/8", ports=[80])
    elapsed = time.time() - start
    assert r.failed
    assert "at most" in r.error
    assert elapsed < 1.0, f"拒绝大网段花了 {elapsed:.1f}s，说明还在展开"


def test_raw_ignores_fake_content_length_header():
    payload = (
        b"HTTP/1.1 200 OK\r\n"
        b"X-Content-Length: 0\r\n"
        b"Content-Length: 11\r\n"
        b"\r\n"
        b"hello world"
    )
    srv, port = _listener(payload, hold=0.5)
    try:
        pkt = sec.raw.build("GET", "/", host="127.0.0.1")
        r = sec.raw.send("127.0.0.1", port, pkt, timeout=2.0)
        assert r.ok
        assert r.data["length"] == 11
        assert r.text == "hello world"
        assert r.status_code == 200
    finally:
        srv.close()


# ------------------------------------------------------------------ P1
def test_timeout_zero_returns_result():
    assert sec.http.get("http://127.0.0.1:1/", timeout=0).failed
    assert sec.http_basic("http://127.0.0.1:1/", timeout=0).failed






def test_subdomain_all_fail_is_error(monkeypatch):
    monkeypatch.setattr(submod, "default_server", lambda *a, **k: "1.1.1.1")

    def boom(*args, **kwargs):
        raise OSError("dns down")

    monkeypatch.setattr(submod, "query", boom)
    r = sec.subdomain("example.com", words=["www", "mail"], workers=2,
                      check_wildcard=False)
    assert r.failed
    assert "all 2 queries failed" in r.error


def test_param_validation_returns_result():
    assert sec.banner("127.0.0.1", ports="abc").failed
    assert sec.ssh("127.0.0.1", port="abc", password="x").failed
    assert sec.raw.send("127.0.0.1", 70000, b"GET / HTTP/1.0\r\n\r\n").failed
    assert sec.raw.request("http://127.0.0.1:abc/", "GET / HTTP/1.0\r\n\r\n").failed
    assert sec.fuzz(None).failed


def test_portscan_string_timeout_ok():
    # "3" 应该当成 3 秒，而不是 TypeError
    r = sec.portscan("127.0.0.1", ports=[1], timeout="0.3")
    assert isinstance(r.failed, bool)


def test_dns_servfail_is_error(monkeypatch):
    monkeypatch.setattr(
        dnsmod, "query",
        lambda *a, **k: {"rcode": 2, "answers": [], "truncated": False},
    )
    r = sec.dns.resolve("example.com")
    assert r.failed
    assert "SERVFAIL" in r.error


def test_default_server_does_not_cache_failure(monkeypatch):
    dnsmod._server_cache.pop("server", None)
    monkeypatch.setattr(dnsmod, "_system_servers", lambda: [])
    monkeypatch.setattr(dnsmod, "_probe", lambda *a, **k: False)
    assert dnsmod.default_server() is None
    monkeypatch.setattr(dnsmod, "_probe", lambda *a, **k: True)
    assert dnsmod.default_server() is not None


# ------------------------------------------------------------------ P2
def test_banner_silent_port_is_empty():
    srv, port = _listener(b"", hold=0.3)
    try:
        r = sec.banner("127.0.0.1", ports=[port], timeout=0.5)
        assert r.ok
        assert r.empty
        assert r.data == []
    finally:
        srv.close()


def test_ssh_max_tries_zero_is_error():
    r = sec.ssh("127.0.0.1", port=1, user="root", password="x", max_tries=0)
    assert r.failed
    assert "max_tries" in r.error


def test_synscan_fallback_emits_once(http_server):
    _base, port = http_server
    sec.clear_log()
    sec.synscan("127.0.0.1", ports=[port], timeout=0.5)
    assert len(sec.records()) == 1


def test_codec_hexd_bytes_non_ascii():
    with pytest.raises(ValueError):
        sec.codec.hexd(b"\xff")


def test_wordlist_gbk(tmp_path):
    path = tmp_path / "gbk.txt"
    path.write_bytes("admin\n密码\n123456\n".encode("gbk"))
    assert sec.wordlist.load(str(path)) == ["admin", "密码", "123456"]


def test_raw_chunked_does_not_wait_for_timeout():
    payload = (b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n"
               b"5\r\nhello\r\n0\r\n\r\n")
    srv, port = _listener(payload, hold=3.0)
    try:
        pkt = sec.raw.build("GET", "/", host="127.0.0.1")
        start = time.time()
        r = sec.raw.send("127.0.0.1", port, pkt, timeout=3.0)
        elapsed = time.time() - start
        assert r.ok
        assert r.text == "hello"
        assert elapsed < 1.5, f"chunked 响应白等了 {elapsed:.1f}s"
    finally:
        srv.close()


def test_ftp_empty_password_list_does_not_become_anonymous():
    r = sec.ftp("127.0.0.1", port=1, user="u", passwords=[], timeout=0.5)
    assert r.failed
    assert "password" in r.error




def test_raw_bad_content_length_keeps_body():
    """头里 Content-Length 写坏了，也不能把正文截掉。"""
    payload = (b"HTTP/1.1 200 OK\r\nContent-Length: 11x\r\n\r\n" + b"hello world")
    srv, port = _listener(payload, hold=0.3)
    try:
        pkt = sec.raw.build("GET", "/", host="127.0.0.1")
        r = sec.raw.send("127.0.0.1", port, pkt, timeout=1.0)
        assert r.ok
        assert r.text == "hello world"
    finally:
        srv.close()


def test_ssh_all_protocol_errors_is_error():
    """对端不是 SSH：一次认证都没发生，必须是 ERROR 而不是"没撞出来"。"""
    srv = socket.socket()
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", 0))
    srv.listen(1)
    port = srv.getsockname()[1]

    def run():
        try:
            conn, _ = srv.accept()
            conn.sendall(b"hello-not-ssh\r\n")
            time.sleep(0.5)
            conn.close()
        except OSError:
            pass

    threading.Thread(target=run, daemon=True).start()
    try:
        r = sec.ssh("127.0.0.1", port=port, user="root", password="x",
                    timeout=0.5, max_tries=1)
        assert r.failed, r
        assert "errored" in r.error
    finally:
        srv.close()


def test_guard_reports_right_target():
    r = sec.http.get("http://127.0.0.1:1/", timeout=0)
    assert r.failed
    assert r.target == "http://127.0.0.1:1/", r.target


def test_raw_request_port_zero_is_rejected():
    r = sec.raw.request("http://127.0.0.1:0/", "GET / HTTP/1.0\r\n\r\n")
    assert r.failed


def test_banner_emits_only_one_record(http_server):
    _base, port = http_server
    sec.clear_log()
    sec.banner("127.0.0.1", ports=[port], timeout=1.0)
    assert [x.action for x in sec.records()] == ["banner"]


def test_ssh_max_tries_string_ok():
    r = sec.ssh("127.0.0.1", port=1, user="root", password="x",
                max_tries="2", timeout=0.5)
    assert isinstance(r.failed, bool)


def test_numeric_params_reject_floats_and_nan():
    assert sec.portscan("127.0.0.1", ports=[22], timeout=float("nan")).failed
    assert sec.portscan("127.0.0.1", ports=[22], timeout=float("inf")).failed
    assert sec.ssh("127.0.0.1", port=22.9, password="x").failed


def test_fuzz_empty_payloads_is_error(http_server):
    base, _ = http_server
    r = sec.fuzz(base + "/fuzz?id=FUZZ", payloads=[])
    assert r.failed
    assert "empty" in r.error


def test_string_passwords_not_split():
    from secraft.brute._helper import load_passwords

    assert load_passwords(passwords="abc") == ["abc"]
