import json

import pytest

import secraft as sec
from secraft.result import Result, Status


def test_result_three_states():
    ok = Result(action="a", target="t", status=Status.OK, data=[1])
    empty = Result(action="a", target="t", status=Status.EMPTY, data=[])
    err = Result(action="a", target="t", status=Status.ERROR, error="boom")

    assert ok.ok and ok.found and not ok.empty and not ok.failed
    assert empty.ok and empty.empty and not empty.failed
    assert err.failed and not err.ok
    assert not bool(err)
    assert bool(ok) and bool(empty)
    assert "failed" in str(err)
    assert "empty" in str(empty)


def test_result_contains_and_ports():
    r = Result(action="portscan", target="x", data=[
        {"port": 22, "state": "open", "service": "ssh"},
        {"port": 80, "state": "open", "service": "http"},
        {"port": 3306, "state": "closed"},
    ])
    assert r.ports == [22, 80]
    assert 22 in r
    assert 3306 in r  # in 判定看所有值，不只看 open
    assert 9999 not in r
    assert len(r) == 3


def test_result_empty_summary_says_none():
    r = Result(action="portscan", target="x", status=Status.EMPTY, data=[])
    assert "none" in str(r)
    assert r.summary == "none"


def test_result_raw_delegation():
    class FakeResp:
        status_code = 201
        text = "hello"
        content = b"hello"

        def json(self):
            return {"a": 1}

        def custom(self):
            return "x"

    r = Result(action="http", target="u", data={}, raw=FakeResp())
    assert r.status_code == 201
    assert r.text == "hello"
    assert r.content == b"hello"
    assert r.json() == {"a": 1}
    assert r.custom() == "x"

    with pytest.raises(AttributeError):
        r.not_exist


def test_result_to_dict_serializable():
    r = Result(action="a", target="t", data=[{"port": 22}])
    payload = r.to_dict()
    assert json.dumps(payload)  # 不抛异常即可
    assert payload["action"] == "a"


def test_ledger_log_and_report(capsys):
    sec.clear_log()
    sec.portscan("127.0.0.1", ports=[1], timeout=0.2, workers=1)
    text = sec.log()
    out = capsys.readouterr().out
    assert "portscan" in text
    assert "portscan" in out

    md = sec.report()
    assert md.startswith("# secraft scan report")
    assert "## Calls" in md


def test_codec_roundtrip():
    c = sec.codec
    assert c.b64d(c.b64e("你好abc")) == "你好abc"
    assert c.b64url_d(c.b64url_e("a?b")) == "a?b"
    assert c.hexd(c.hexe(b"\x00\xff")) == "\x00\ufffd"
    assert c.urld(c.urle("a b&c")) == "a b&c"
    assert c.md5("a") == "0cc175b9c0f1b6a831c399e269772661"
    assert c.sha256("abc").startswith("ba7816bf")
    assert c.crc32("abc") == "352441c2"

    with pytest.raises(ValueError):
        c.hexd("zz")
    with pytest.raises(ValueError):
        c.b64d("!!!!")


def test_text_extract():
    t = sec.text
    blob = (
        "访问 http://evil.com/a?x=1 和 https://1.2.3.4/b ，"
        "邮箱 admin@example.com，坏 IP 999.1.1.1"
    )
    assert "1.2.3.4" in t.ips(blob)
    assert "999.1.1.1" not in t.ips(blob)
    assert "http://evil.com/a?x=1" in t.urls(blob)
    assert "example.com" in t.domains(blob)
    assert "admin@example.com" in t.emails(blob)
    assert t.title("<title> Hi\nthere </title>") == "Hi there"


def test_wordlist(tmp_path):
    path = tmp_path / "w.txt"
    path.write_text("admin\n# 注释\n\nroot\n", encoding="utf-8")
    assert sec.wordlist.load(str(path)) == ["admin", "root"]
    assert sec.wordlist.cartesian(["a", "b"], ["1", "2"]) == ["a1", "a2", "b1", "b2"]
    assert sec.wordlist.merge(["a", "b"], ["b", "c"]) == ["a", "b", "c"]

    with pytest.raises(OSError):
        sec.wordlist.load(str(tmp_path / "nope.txt"))


def test_as_list_accepts_path_text_and_iterables(tmp_path):
    path = tmp_path / "w.txt"
    path.write_text("a\nb\n", encoding="utf-8")

    assert sec.wordlist.as_list(str(path)) == ["a", "b"]
    assert sec.wordlist.as_list("one") == ["one"]          # 不拆字符
    assert sec.wordlist.as_list("x\ny\n") == ["x", "y"]
    assert sec.wordlist.as_list(["p", "q"]) == ["p", "q"]
    assert sec.wordlist.as_list(None) == []
    assert sec.wordlist.as_list("") == []


def test_fuzz_accepts_wordlist_path(http_server, tmp_path):
    import threading
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

    class H(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def do_GET(self):  # noqa: N802
            body = b"x" * (500 if "id=odd" in self.path else 100)
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *a):
            pass

    srv = ThreadingHTTPServer(("127.0.0.1", 0), H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        words = tmp_path / "p.txt"
        words.write_text("a\nodd\nb\n", encoding="utf-8")
        r = sec.fuzz(f"http://127.0.0.1:{srv.server_port}/?id=FUZZ",
                     payloads=str(words), workers=2)
        assert r.ok
        assert [row["payload"] for row in r.data] == ["a", "odd", "b"]
        assert {row["payload"]: row["differs"] for row in r.data}["odd"] is True
    finally:
        srv.shutdown()
        srv.server_close()
