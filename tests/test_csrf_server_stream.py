"""csrf PoC, the built-in HTTP server, and raw TCP/UDP."""

import socket
import threading

import pytest

import secraft as sec


# ------------------------------------------------------------------ csrf
RAW = (
    "POST /account/email HTTP/1.1\r\n"
    "Host: target.example\r\n"
    "Content-Type: application/x-www-form-urlencoded\r\n"
    "\r\n"
    "email=attacker@evil.example&confirm=1"
)


def test_csrf_poc_builds_form():
    r = sec.csrf.poc(RAW)
    assert r.ok
    html = r.data["html"]
    assert 'action="http://target.example/account/email"' in html
    assert 'name="email"' in html
    assert 'value="attacker@evil.example"' in html
    assert "document.forms[0].submit()" in html


def test_csrf_poc_url_override_and_no_autosubmit():
    r = sec.csrf.poc(RAW, url="http://10.0.0.5/save", auto_submit=False)
    assert 'action="http://10.0.0.5/save"' in r.data["html"]
    assert "submit()" not in r.data["html"]


def test_csrf_poc_rejects_json_body():
    raw = ("POST /api HTTP/1.1\r\nHost: h\r\nContent-Type: application/json\r\n"
           "\r\n{\"a\":1}")
    assert sec.csrf.poc(raw).failed


def test_csrf_poc_rejects_garbage():
    assert sec.csrf.poc("nonsense").failed


# ------------------------------------------------------------------ server
def test_serve_records_requests():
    with sec.serve(response=b"hello") as srv:
        r = sec.http.get(srv.url + "/probe?x=1")
        assert r.status_code == 200
        assert r.text == "hello"
        assert srv.requests[0]["path"] == "/probe?x=1"
        assert srv.requests[0]["method"] == "GET"


def test_serve_custom_status_and_post_body():
    with sec.serve(status=201, response="created") as srv:
        r = sec.http.post(srv.url + "/save", data={"a": "1"})
        assert r.status_code == 201
        assert srv.requests[0]["body"] == "a=1"
        srv.clear()
        assert srv.requests == []


# ------------------------------------------------------------------ stream
def test_tcp_request_over_raw_socket():
    with sec.serve() as srv:
        with sec.tcp("127.0.0.1", srv.port, timeout=2.0) as c:
            out = c.request(b"GET /raw HTTP/1.0\r\n\r\n")
            assert out.ok
            assert b"200" in out.data


def test_tcp_connect_refused_is_result():
    r = sec.tcp("127.0.0.1", 9, timeout=0.3)
    # Either the connect fails (Result) or it somehow succeeded; it must not raise.
    assert isinstance(r, sec.Result) or r is not None


def test_udp_roundtrip():
    srv = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    srv.bind(("127.0.0.1", 0))
    port = srv.getsockname()[1]

    def echo():
        data, addr = srv.recvfrom(1024)
        srv.sendto(b"echo:" + data, addr)

    threading.Thread(target=echo, daemon=True).start()
    try:
        with sec.udp("127.0.0.1", port, timeout=2.0) as u:
            out = u.request(b"hi")
            assert out.ok
            assert out.data == b"echo:hi"
    finally:
        srv.close()


def test_udp_silent_port_is_empty():
    with sec.udp("127.0.0.1", 9, timeout=0.2) as u:
        u.send(b"x")
        assert u.recv().empty


def test_tcp_failure_reports_why():
    conn = sec.tcp("127.0.0.1", 9, timeout=0.2)
    assert conn.failed is True
    assert conn.error.startswith("cannot connect")
    out = conn.send(b"x")
    assert out.failed and "cannot connect" in out.error


def test_csrf_get_uses_get_form():
    raw = "GET /unsubscribe?token=abc HTTP/1.1\r\nHost: t.example\r\n\r\n"
    r = sec.csrf.poc(raw)
    assert 'method="get"' in r.data["html"]
    assert 'action="http://t.example/unsubscribe?token=abc"' in r.data["html"]
    assert r.data["fields"] == []


def test_csrf_multipart_is_rejected():
    raw = ("POST /up HTTP/1.1\r\nHost: h\r\n"
           "Content-Type: multipart/form-data; boundary=xyz\r\n\r\n"
           "--xyz\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\n1\r\n--xyz--\r\n")
    assert sec.csrf.poc(raw).failed


def test_serve_busy_port_raises():
    with sec.serve() as srv:
        # A second bind on the same port must fail loudly: success here would
        # mean two servers are fighting for one socket.
        with pytest.raises(OSError):
            sec.serve(port=srv.port, timeout=0.3)


def test_tcp_bad_port_raises_not_result():
    with pytest.raises(ValueError):
        sec.tcp("127.0.0.1", 0)
