"""Regressions for the fourth review round."""

import base64
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

import secraft as sec
from secraft.brute import redis_telnet


def _serve(handler_cls):
    srv = ThreadingHTTPServer(("127.0.0.1", 0), handler_cls)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv, f"http://127.0.0.1:{srv.server_port}/"


# ---------------------------------------------------------------- http_basic
class _BasicNoContent(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def do_GET(self):  # noqa: N802
        expected = "Basic " + base64.b64encode(b"admin:123456").decode()
        if self.headers.get("Authorization") == expected:
            self.send_response(204)          # success, but no body at all
        else:
            self.send_response(401)
            self.send_header("WWW-Authenticate", 'Basic realm="x"')
        self.send_header("Content-Length", "0")
        self.end_headers()

    def log_message(self, *a):
        pass


def test_http_basic_counts_204_as_success():
    srv, url = _serve(_BasicNoContent)
    try:
        r = sec.http_basic(url, user="admin", passwords=["123456"])
        assert r.found, r
        assert r.data[0]["password"] == "123456"

        bad = sec.http_basic(url, user="admin", passwords=["wrong"])
        assert bad.empty
    finally:
        srv.shutdown()
        srv.server_close()


def test_http_basic_validates_params_before_probing(http_server):
    base, _ = http_server          # this server answers 200 to everything
    r = sec.http_basic(base + "/", password="x", max_tries=0)
    assert r.failed
    assert "max_tries" in r.error

    r = sec.http_basic(base + "/", password="x", delay=-1)
    assert r.failed
    assert "delay" in r.error


# ---------------------------------------------------------------- http_form
class _NotFound(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def do_GET(self):  # noqa: N802
        self._send(404)

    def do_POST(self):  # noqa: N802
        self._send(404)

    def _send(self, code):
        self.send_response(code)
        self.send_header("Content-Length", "0")
        self.end_headers()

    def log_message(self, *a):
        pass


def test_http_form_404_is_error():
    srv, url = _serve(_NotFound)
    try:
        r = sec.http_form(url, password="x")
        assert r.failed
        assert "404" in r.error
    finally:
        srv.shutdown()
        srv.server_close()


# ---------------------------------------------------------------- redis
class _FakeSock:
    def __init__(self, reply: bytes):
        self.reply = reply

    def sendall(self, data):
        pass

    def recv(self, size):
        return self.reply

    def close(self):
        pass


def _redis_reply(reply: bytes, monkeypatch):
    monkeypatch.setattr(redis_telnet.socket, "create_connection",
                        lambda *a, **k: _FakeSock(reply))
    return sec.redis("127.0.0.1", port=6379, passwords=["x"], timeout=0.5)


def test_redis_unexpected_err_is_environment_error(monkeypatch):
    r = _redis_reply(b"-ERR max number of clients reached\r\n", monkeypatch)
    assert r.failed, r


def test_redis_auth_disabled_err_is_environment_error(monkeypatch):
    r = _redis_reply(b"-ERR unknown command 'AUTH'\r\n", monkeypatch)
    assert r.failed, r


def test_redis_wrong_password_is_empty(monkeypatch):
    r = _redis_reply(b"-ERR invalid password\r\n", monkeypatch)
    assert r.empty, r


def test_redis_wrongpass_is_empty(monkeypatch):
    r = _redis_reply(
        b"-WRONGPASS invalid username-password pair or user is disabled.\r\n",
        monkeypatch)
    assert r.empty, r


# ---------------------------------------------------------------- crypto
def test_crypto_accepts_n_e_pair(weak_key):
    r = sec.crypto.audit_key((weak_key["n"], weak_key["e"]), effort="quick")
    assert r.ok
    assert r.data["n_bits"] < 1024


def test_crypto_small_exponent_detected_with_pair(weak_key):
    """e=3 must be flagged; passing only n would silently assume 65537."""
    r = sec.crypto.audit_key((weak_key["n"], 3), effort="quick")
    assert r.ok
    ids = {f["id"] for f in r.data["findings"]}
    assert "small_exponent" in ids, ids


def test_crypto_fingerprint_differs_for_different_e(weak_key):
    a = sec.crypto.fingerprint((weak_key["n"], 65537))
    b = sec.crypto.fingerprint((weak_key["n"], 3))
    assert a.message != b.message


@pytest.mark.parametrize("pair", [(0, 3), (1, 3), (65537, 0), (65537, -3),
                                  (65537, 4)])
def test_crypto_rejects_invalid_n_e_pair(pair):
    r = sec.crypto.audit_key(pair, effort="quick")
    assert r.failed
    r = sec.crypto.fingerprint(pair)
    assert r.failed
