"""Tests for host discovery (sec.ping)."""

import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

import secraft as sec


class _Server(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def do_GET(self):  # noqa: N802
        self.send_response(200)
        self.send_header("Content-Length", "2")
        self.end_headers()
        self.wfile.write(b"ok")

    def log_message(self, *a):
        pass


@pytest.fixture()
def live_port():
    srv = ThreadingHTTPServer(("127.0.0.1", 0), _Server)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield srv.server_port
    srv.shutdown()
    srv.server_close()


def test_ping_alive_on_open_port(live_port):
    r = sec.ping("127.0.0.1", ports=[live_port], timeout=0.5)
    assert r.ok
    assert r.data["alive"] is True
    assert "accepted a connection" in r.data["evidence"]


def test_ping_silent_port_is_not_decided():
    # Platform-dependent by design: Linux answers a closed port with RST
    # (host is up), Windows may drop it (silence, cannot tell). Both are
    # honest; what must never happen is "down".
    r = sec.ping("127.0.0.1", ports=[9], timeout=0.3)
    if r.status == "ok":
        assert "RST" in r.data["evidence"]
    else:
        assert r.empty
        assert "filtered or down" in r.message or "no answer" in r.message


def test_ping_batch(live_port):
    b = sec.ping(["127.0.0.1", "127.0.0.2"], ports=[live_port], timeout=0.5)
    assert isinstance(b, sec.Batch)
    assert b.targets == ["127.0.0.1", "127.0.0.2"]
    assert b.counts["ok"] >= 1


def test_ping_bad_host_is_error():
    r = sec.ping("no-such-host.invalid", ports=[80], timeout=0.3)
    assert r.failed


def test_ping_empty_target():
    r = sec.ping("   ")
    assert r.failed
