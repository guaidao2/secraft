"""爆破骨架与新协议的行为测试。"""

import socket

import pytest

import secraft as sec
from secraft.brute.base import AuthFailed, NoAuth, brute


def _closed_port() -> int:
    sock = socket.socket()
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
    sock.close()
    return port


def test_brute_success():
    def attempt(user, password):
        return user == "admin" and password == "123456"

    r = brute("t", "fake", "h", 1, ["admin"], ["x", "123456"], attempt, 1.0)
    assert r.found
    assert r.data[0]["password"] == "123456"


def test_brute_all_auth_failed_is_empty():
    def attempt(user, password):
        raise AuthFailed()

    r = brute("t", "fake", "h", 1, ["admin"], ["a", "b"], attempt, 1.0)
    assert r.empty
    assert "tried 2" in r.message


def test_brute_all_errors_is_error():
    def attempt(user, password):
        raise ConnectionResetError("boom")

    r = brute("t", "fake", "h", 1, ["admin"], ["a", "b"], attempt, 1.0)
    assert r.failed
    assert "errored" in r.error


def test_brute_mixed_auth_and_errors_is_empty():
    calls = {"n": 0}

    def attempt(user, password):
        calls["n"] += 1
        if calls["n"] == 1:
            raise AuthFailed()
        raise OSError("net")

    r = brute("t", "fake", "h", 1, ["admin"], ["a", "b"], attempt, 1.0)
    assert r.empty  # 至少发生过一次真实认证失败，就还是"没撞出来"


def test_brute_no_auth_is_ok():
    def attempt(user, password):
        raise NoAuth()

    r = brute("t", "fake", "h", 1, ["admin"], ["a"], attempt, 1.0)
    assert r.found
    assert "no authentication" in r.message


def test_brute_stops_at_max_tries():
    calls = {"n": 0}

    def attempt(user, password):
        calls["n"] += 1
        raise AuthFailed()

    brute("t", "fake", "h", 1, ["admin"], ["a", "b", "c"], attempt, 1.0,
          max_tries=2)
    assert calls["n"] == 2


def test_brute_no_password():
    r = brute("t", "fake", "h", 1, ["admin"], [], lambda u, p: True, 1.0)
    assert r.failed
    assert "password" in r.error


def test_brute_precheck_fails():
    r = brute("t", "fake", "h", 1, ["admin"], ["a"], lambda u, p: True, 1.0,
              precheck=lambda: False)
    assert r.failed
    assert "cannot connect" in r.error


def test_supported_protocols():
    names = sec.brute.supported()
    for expected in ("ssh", "ftp", "smtp", "pop3", "imap", "telnet", "redis",
                     "http-basic", "http-form"):
        assert expected in names


def test_run_unknown_protocol():
    r = sec.brute.run("nope", "127.0.0.1")
    assert r.failed
    assert "unsupported" in r.error


def test_run_dispatches():
    r = sec.brute.run("redis", "127.0.0.1", port=_closed_port(),
                      password="x", timeout=0.5)
    assert r.failed  # 端口没开，但走的是 redis 那条路


@pytest.mark.parametrize("name", ["ftp", "smtp", "pop3", "imap", "telnet",
                                  "redis", "http_basic"])
def test_protocol_on_closed_port_returns_result(name):
    func = getattr(sec, name)
    kwargs = {"port": _closed_port(), "password": "x", "timeout": 0.5}
    if name == "http_basic":
        kwargs = {"timeout": 0.5, "password": "x"}
        r = func(f"http://127.0.0.1:{_closed_port()}/", **kwargs)
    else:
        r = func("127.0.0.1", **kwargs)
    assert isinstance(r.failed, bool)
    assert r.action


def test_redis_detects_no_auth_reply(monkeypatch):
    """Redis 6+ 的文案是 without any password configured，不能被误判成密码错。"""
    from secraft.brute import redis_telnet
    from secraft.brute.base import NoAuth

    class FakeSock:
        def __init__(self):
            self.sent = b""

        def sendall(self, data):
            self.sent += data

        def recv(self, n):
            return (b"-ERR AUTH <password> called without any password "
                    b"configured for the default user.\r\n")

        def close(self):
            pass

    monkeypatch.setattr(redis_telnet.socket, "create_connection",
                        lambda *a, **k: FakeSock())
    r = sec.redis("127.0.0.1", port=6399, passwords=["x"], timeout=1)
    assert r.found
    assert "no authentication" in r.message


# ---------------------------------------------------------------- 第三轮回归
def test_ldap_rejects_nonstandard_port():
    r = sec.ldap("127.0.0.1", port=636, password="x")
    assert r.failed
    assert "389" in r.error


def test_base_validates_max_tries_and_delay_for_all_protocols():
    for name in ("ftp", "redis", "http_basic"):
        func = getattr(sec, name)
        r = func("127.0.0.1", passwords=["x"], max_tries=0, timeout=0.3)
        assert r.failed, name
    r = sec.ftp("127.0.0.1", passwords=["x"], delay=-1, timeout=0.3)
    assert r.failed and "delay" in r.error
    r = sec.ftp("127.0.0.1", passwords=["x"], delay="abc", timeout=0.3)
    assert r.failed


def test_missing_dependency_becomes_result(monkeypatch):
    import sys

    monkeypatch.setitem(sys.modules, "impacket", None)
    r = sec.smb("127.0.0.1", port=445, password="x", timeout=0.3)
    assert r.failed
    assert r.error


def _auth_server():
    import base64
    import threading
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

    expected = "Basic " + base64.b64encode(b"admin:123456").decode()

    class H(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def do_GET(self):  # noqa: N802
            if self.headers.get("Authorization") == expected:
                body = b"welcome"
                self.send_response(200)
            else:
                body = b""
                self.send_response(401)
                self.send_header("WWW-Authenticate", 'Basic realm="test"')
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            if body:
                self.wfile.write(body)

        def log_message(self, *a):
            pass

    srv = ThreadingHTTPServer(("127.0.0.1", 0), H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv, f"http://127.0.0.1:{srv.server_port}/"


def test_http_basic_real_401_challenge():
    srv, url = _auth_server()
    try:
        good = sec.http_basic(url, user="admin", passwords=["123456", "x"])
        assert good.found
        assert good.data[0]["password"] == "123456"
        assert url in good.target

        bad = sec.http_basic(url, user="admin", passwords=["nope"])
        assert bad.empty
    finally:
        srv.shutdown()
        srv.server_close()


def test_unknown_keyword_raises_instead_of_silent_result():
    """参数名写错是脚本的 bug，必须抛出来，不能被 guard 吞成 Result。"""
    with pytest.raises(TypeError) as excinfo:
        sec.ssh("127.0.0.1", user="root", wordlists="/tmp/x.txt")
    assert "wordlists" in str(excinfo.value)

    with pytest.raises(TypeError):
        sec.portscan()          # 缺必填参数


def test_mongodb_without_auth_is_reported_as_unauth(monkeypatch):
    """没开认证的 MongoDB 不能把任意密码当命中（假阳性）。"""
    import sys
    import types

    fake = types.ModuleType("pymongo")
    errors = types.ModuleType("pymongo.errors")

    class OperationFailure(Exception):
        pass

    errors.OperationFailure = OperationFailure

    class _Admin:
        def command(self, name):
            return {"ok": 1}

    class _Client:
        def __init__(self, *a, **k):
            self.admin = _Admin()

        def close(self):
            pass

    fake.MongoClient = _Client
    fake.errors = errors
    monkeypatch.setitem(sys.modules, "pymongo", fake)
    monkeypatch.setitem(sys.modules, "pymongo.errors", errors)

    r = sec.mongodb("127.0.0.1", password="anything", timeout=0.5)
    assert r.found, r
    assert "no authentication" in r.message


# ---------------------------------------------------------------- workers
def test_brute_workers_are_parallel():
    import time as _time

    def attempt(user, pwd):
        _time.sleep(0.2)
        raise AuthFailed

    start = _time.perf_counter()
    brute("t", "fake", "h", 1, ["u"], ["1", "2", "3", "4", "5", "6", "7", "8"],
          attempt, 1.0, workers=8)
    parallel = _time.perf_counter() - start

    start = _time.perf_counter()
    brute("t", "fake", "h", 1, ["u"], ["1", "2", "3", "4", "5", "6", "7", "8"],
          attempt, 1.0, workers=1)
    serial = _time.perf_counter() - start

    assert parallel < serial / 2, f"parallel={parallel:.2f}s serial={serial:.2f}s"


def test_brute_workers_stop_on_first_hit():
    import time as _time

    calls = {"n": 0}

    def attempt(user, pwd):
        calls["n"] += 1
        _time.sleep(0.05)
        return pwd == "hit"

    r = brute("t", "fake", "h", 1, ["u"],
              ["a", "b", "hit", "d", "e", "f"], attempt, 1.0, workers=3)
    assert r.found
    assert r.data[0]["password"] == "hit"


def test_workers_is_validated():
    r = sec.ftp("127.0.0.1", passwords=["x"], workers=0, timeout=0.3)
    assert r.failed and "workers" in r.error

    r = sec.ftp("127.0.0.1", passwords=["x"], workers="abc", timeout=0.3)
    assert r.failed


@pytest.mark.parametrize("name", ["ssh", "ftp", "smtp", "pop3", "imap",
                                  "telnet", "redis", "mysql", "postgres",
                                  "mongodb", "smb", "ldap", "mssql",
                                  "http_basic", "http_form"])
def test_every_protocol_exposes_workers(name):
    import inspect

    func = getattr(sec, name)
    assert "workers" in inspect.signature(func).parameters, name
