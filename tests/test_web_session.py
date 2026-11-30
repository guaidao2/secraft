"""Tests for web.session and web.diff."""

import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

import secraft as sec


class _CookieHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def do_GET(self):  # noqa: N802
        if self.path.startswith("/set"):
            body = b"cookie set"
            self.send_response(200)
            self.send_header("Set-Cookie", "sid=abc123; Path=/")
        elif self.path.startswith("/who"):
            cookie = self.headers.get("Cookie") or "none"
            body = f"cookie={cookie}".encode()
            self.send_response(200)
        elif self.path.startswith("/missing"):
            body = b"not found"
            self.send_response(404)
        else:
            body = b"hello"
            self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self):  # noqa: N802
        length = int(self.headers.get("Content-Length") or 0)
        self.rfile.read(length)
        body = b"posted"
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *a):
        pass


@pytest.fixture()
def cookie_server():
    srv = ThreadingHTTPServer(("127.0.0.1", 0), _CookieHandler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{srv.server_port}"
    srv.shutdown()
    srv.server_close()


def test_session_keeps_cookies(cookie_server):
    s = sec.web.session(cookie_server)
    try:
        assert s.get("/set").ok
        who = s.get("/who")
        assert "sid=abc123" in who.text
        assert s.cookies.get("sid") == "abc123"

        # A one-shot request must not inherit the session's cookie.
        fresh = sec.http.get(cookie_server + "/who")
        assert "sid=abc123" not in fresh.text
    finally:
        s.close()


def test_session_relative_urls(cookie_server):
    s = sec.web.session(cookie_server)
    try:
        r = s.get("set")          # no leading slash either
        assert r.ok
        assert "abc123" in s.get("/who").text
    finally:
        s.close()


def test_session_context_manager_and_post(cookie_server):
    with sec.web.session(cookie_server) as s:
        assert s.post("/anything", data={"a": 1}).text == "posted"
    # close is idempotent
    s.close()
    s.close()


def test_session_set_cookie_manually(cookie_server):
    s = sec.web.session(cookie_server)
    try:
        s.set_cookie("sid", "manual")
        assert "sid=manual" in s.get("/who").text
        s.clear_cookies()
        assert "sid=manual" not in s.get("/who").text
    finally:
        s.close()


def test_diff_identical(cookie_server):
    a = sec.http.get(cookie_server + "/")
    b = sec.http.get(cookie_server + "/")
    d = sec.web.diff(a, b)
    assert d.ok
    assert d.data["changed"] is False
    assert d.data["similarity"] == 1.0


def test_diff_status_change(cookie_server):
    ok = sec.http.get(cookie_server + "/")
    missing = sec.http.get(cookie_server + "/missing")
    d = sec.web.diff(ok, missing)
    assert d.data["changed"] is True
    assert "status" in d.data["why"]


def test_diff_accepts_raw_bodies():
    d = sec.web.diff("hello world", "hello world")
    assert d.data["changed"] is False

    d2 = sec.web.diff(b"a" * 100, b"a" * 100 + b"b" * 50)
    assert d2.data["changed"] is True
    assert "size" in d2.data["why"]


def test_diff_rejects_bad_input():
    r = sec.web.diff(123, "x")
    assert r.failed


def test_session_rejects_bad_timeout_up_front(cookie_server):
    with pytest.raises(ValueError):
        sec.web.session(cookie_server, timeout=0)
