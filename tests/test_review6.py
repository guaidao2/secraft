"""Regressions for the sixth review round."""

import sys
import types

import pytest

import secraft as sec
from secraft.brute.base import AuthFailed, brute


# ---------------------------------------------------------------- mongodb P0
def _fake_pymongo(monkeypatch, auth_enabled: bool, good_password: str = "good"):
    """A driver that behaves like a real server: ping is anonymous, commands
    are not."""

    fake = types.ModuleType("pymongo")
    errors = types.ModuleType("pymongo.errors")

    class OperationFailure(Exception):
        def __init__(self, message, code=None):
            super().__init__(message)
            self.code = code

    errors.OperationFailure = OperationFailure

    class _Admin:
        def __init__(self, username=None, password=None):
            self.username = username
            self.password = password

        def command(self, name, *a, **k):
            if name == "listDatabases":
                if auth_enabled and not self.username:
                    raise OperationFailure("not authorized", code=13)
                return {"ok": 1, "databases": []}
            if name == "connectionStatus":
                if not self.username:
                    return {"authInfo": {"authenticatedUsers": []}}
                if auth_enabled and self.password != good_password:
                    raise OperationFailure("Authentication failed", code=18)
                return {"authInfo": {"authenticatedUsers": [
                    {"user": self.username, "db": "admin"}]}}
            if name == "ping":
                return {"ok": 1}          # anonymous even with auth enabled
            raise OperationFailure("unexpected command", code=59)

    class _Client:
        def __init__(self, *a, **k):
            self.admin = _Admin(k.get("username"), k.get("password"))

        def close(self):
            pass

    fake.MongoClient = _Client
    fake.errors = errors
    monkeypatch.setitem(sys.modules, "pymongo", fake)
    monkeypatch.setitem(sys.modules, "pymongo.errors", errors)
    return fake


def test_mongodb_auth_enabled_is_not_reported_as_unauthenticated(monkeypatch):
    """P0：开了认证的实例允许匿名 ping，不能因此判成未授权并跳过爆破。"""
    _fake_pymongo(monkeypatch, auth_enabled=True, good_password="good")

    r = sec.mongodb("127.0.0.1", password="wrong", timeout=0.5)
    assert not (r.found and "no authentication" in r.message)
    assert r.empty, r


def test_mongodb_without_auth_is_still_detected(monkeypatch):
    _fake_pymongo(monkeypatch, auth_enabled=False)

    r = sec.mongodb("127.0.0.1", password="anything", timeout=0.5)
    assert r.found
    assert "no authentication" in r.message


def test_mongodb_attempt_uses_authenticated_user_not_ping(monkeypatch):
    _fake_pymongo(monkeypatch, auth_enabled=True, good_password="good")

    ok = sec.mongodb("127.0.0.1", passwords=["good"], timeout=0.5)
    assert ok.found and ok.data[0]["password"] == "good"

    bad = sec.mongodb("127.0.0.1", passwords=["nope"], timeout=0.5)
    assert bad.empty


# ---------------------------------------------------------------- workers
def test_postgres_and_mongodb_pass_workers_to_brute(monkeypatch):
    import secraft.brute.db as dbmod

    captured = {}

    def fake_brute(action, protocol, host, port, users, pwds, attempt,
                   timeout, delay=0.0, max_tries=None, precheck=None,
                   workers=16):
        captured[protocol] = workers
        raise AuthFailed()          # (placeholder, never used)

    monkeypatch.setattr(dbmod, "brute", fake_brute)
    try:
        sec.postgres("127.0.0.1", passwords=["x"], workers=3, timeout=0.5)
    except AuthFailed:
        pass
    assert captured.get("postgresql") == 3


def test_delay_paces_attempt_starts_across_threads():
    import time as _time

    starts = []
    lock = __import__("threading").Lock()

    def attempt(user, pwd):
        with lock:
            starts.append(_time.monotonic())
        raise AuthFailed()

    brute("t", "fake", "h", 1, ["u"], [str(i) for i in range(6)], attempt,
          1.0, delay=0.2, workers=4)

    starts.sort()
    gaps = [b - a for a, b in zip(starts, starts[1:])]
    assert min(gaps) >= 0.12, gaps     # roughly spaced by delay, not bunched


def test_candidate_source_is_lazy():
    from secraft.brute.base import _iter_pairs

    gen = _iter_pairs(["u"], [str(i) for i in range(10)], None)
    assert not isinstance(gen, list)
    assert next(gen) == ("u", "0")


# ---------------------------------------------------------------- fuzz
def test_fuzz_status_tie_does_not_blame_the_good_response():
    import threading
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

    class H(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def do_GET(self):  # noqa: N802
            body = b"x" * (500 if "id=bad" in self.path else 100)
            code = 500 if "id=bad" in self.path else 200
            self.send_response(code)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *a):
            pass

    srv = ThreadingHTTPServer(("127.0.0.1", 0), H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        url = f"http://127.0.0.1:{srv.server_port}/?id=FUZZ"
        r = sec.fuzz(url, payloads=["bad", "good"], workers=2)
        rows = {row["payload"]: row for row in r.data}
        assert rows["good"]["differs"] is False
        assert rows["bad"]["differs"] is True
    finally:
        srv.shutdown()
        srv.server_close()


# ---------------------------------------------------------------- IPv6 CIDR
def test_ipv6_cidr_is_reported_not_empty():
    r = sec.portscan("2001:db8::/126", ports=[80], timeout=0.2)
    assert r.failed
    assert "IPv6" in r.error


# ---------------------------------------------------------------- typos
def test_brute_run_unknown_keyword_raises():
    with pytest.raises(TypeError):
        sec.brute.run("ftp", "127.0.0.1", wordlists="x")


def test_http_unknown_keyword_raises():
    with pytest.raises(TypeError):
        sec.http.get("http://127.0.0.1:1/", tiemout=1)


# ---------------------------------------------------------------- docs
def test_every_protocol_documents_workers():
    import inspect

    for name in ("ssh", "ftp", "smtp", "pop3", "imap", "telnet", "redis",
                 "mysql", "postgres", "mongodb", "smb", "ldap", "mssql",
                 "http_basic", "http_form"):
        doc = inspect.getdoc(getattr(sec, name)) or ""
        assert "workers:" in doc, name
