import pytest

import secraft as sec


def test_http_get(http_server):
    base, _port = http_server
    r = sec.http.get(base + "/")
    assert r.ok
    assert r.status_code == 200
    assert "Hello" in r.text
    assert r.data["title"] == "Hello"
    assert r.raw is not None


def test_http_post(http_server):
    base, _port = http_server
    r = sec.http.post(base + "/api", json={"a": 1})
    assert r.status_code == 200
    assert r.json() == {"ok": True}


def test_http_404_is_still_a_result(http_server):
    base, _port = http_server
    r = sec.http.get(base + "/missing")
    assert r.ok            # 请求本身通了
    assert r.status_code == 404
    assert "404" in r.message


def test_http_bad_url():
    r = sec.http.get("not-a-url")
    assert r.failed
    assert "scheme" in r.hint or "URL" in r.error


def test_http_connection_error():
    r = sec.http.get("http://127.0.0.1:1/", timeout=0.3)
    assert r.failed


def test_raw_send(http_server):
    base, port = http_server
    pkt = sec.raw.build("GET", "/", host=f"127.0.0.1:{port}")
    assert b"GET / HTTP/1.1" in pkt
    r = sec.raw.send("127.0.0.1", port, pkt, timeout=1.0)
    assert r.ok
    assert r.status_code == 200
    assert "Hello" in r.text


def test_raw_request_by_url(http_server):
    base, _port = http_server
    port = base.rsplit(":", 1)[1]
    pkt = sec.raw.build("GET", "/", host=f"127.0.0.1:{port}")
    r = sec.raw.request(base + "/", pkt, timeout=1.0)
    assert r.status_code == 200


def test_raw_empty_data(http_server):
    _base, port = http_server
    r = sec.raw.send("127.0.0.1", port, b"")
    assert r.failed


def test_raw_bad_url_scheme():
    r = sec.raw.request("ftp://x/", "GET / HTTP/1.1\r\n\r\n")
    assert r.failed


def test_fuzz_marks_different_responses(http_server):
    base, _port = http_server
    # 基线是控制请求（marker 换成 "1"）；测试服务器对 id=1 返回短页。
    r = sec.fuzz(base + "/fuzz?id=FUZZ",
                 payloads=["1", "payloadpayloadpayload", "another"], workers=2)
    assert r.ok
    assert len(r.data) == 3
    assert r.data[0]["payload"] == "1"
    assert r.data[0]["status"] == 200
    assert r.data[0]["differs"] is False          # 和控制请求一模一样
    assert r.data[1]["differs"] is True           # 长页，尺寸不同
    assert r.data[2]["differs"] is True


def test_fuzz_requires_marker(http_server):
    base, _port = http_server
    r = sec.fuzz(base + "/fuzz?id=1")
    assert r.failed
    assert "FUZZ" in r.error


def test_fuzz_in_data():
    import threading

    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

    seen = {"bodies": []}

    class H(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def do_POST(self):  # noqa: N802
            length = int(self.headers.get("Content-Length") or 0)
            body = self.rfile.read(length).decode()
            seen["bodies"].append(body)
            self.send_response(200)
            self.send_header("Content-Length", "2")
            self.end_headers()
            self.wfile.write(b"ok")

        def log_message(self, *a):
            pass

    srv = ThreadingHTTPServer(("127.0.0.1", 0), H)
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    try:
        url = f"http://127.0.0.1:{srv.server_port}/"
        r = sec.fuzz(url, payloads=["abc"], method="POST",
                     data={"name": "FUZZ"}, workers=1)
        assert r.ok
        # 控制请求（baseline）也会打一次，payload 那次必须在里面
        assert "name=abc" in seen["bodies"]
    finally:
        srv.shutdown()
        srv.server_close()



def test_fuzz_baseline_uses_median_not_first():
    """第一个 payload 撞上异常页时，不能把后面的正常响应全判成"不同"。"""
    import threading
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

    class H(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def do_GET(self):  # noqa: N802
            if "id=first" in self.path:
                body = b"x" * 999          # outlier, happens to be payload #1
            else:
                body = b"y" * 100
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *a):
            pass

    srv = ThreadingHTTPServer(("127.0.0.1", 0), H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        url = f"http://127.0.0.1:{srv.server_port}/?id=FUZZ"
        r = sec.fuzz(url, payloads=["first", "a", "b", "c"], workers=2)
        assert r.ok
        rows = {row["payload"]: row for row in r.data}
        assert rows["first"]["differs"] is True     # the outlier is flagged
        assert rows["a"]["differs"] is False        # normal ones are not
        assert rows["c"]["differs"] is False
    finally:
        srv.shutdown()
        srv.server_close()


def test_fuzz_baseline_none_falls_back_to_statistics(http_server):
    base, _port = http_server
    r = sec.fuzz(base + "/fuzz?id=FUZZ",
                 payloads=["a", "b", "c"], workers=2, baseline=None)
    assert r.ok
    assert "compared payloads" in r.reason


def test_fuzz_control_request_uses_baseline_value():
    import threading
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

    class H(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def do_GET(self):  # noqa: N802
            if "id=42" in self.path or "id=7" in self.path:
                body = b"ok"
            else:
                body = b"x" * 200          # 异常页，尺寸明显不同
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *a):
            pass

    srv = ThreadingHTTPServer(("127.0.0.1", 0), H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        url = f"http://127.0.0.1:{srv.server_port}/?id=FUZZ"
        r = sec.fuzz(url, payloads=["7", "999"], workers=2, baseline="42")
        rows = {row["payload"]: row for row in r.data}
        assert rows["7"]["differs"] is False     # 和控制请求一样
        assert rows["999"]["differs"] is True    # 掉到异常页
    finally:
        srv.shutdown()
        srv.server_close()


def test_fuzz_body_is_opt_in(http_server):
    base, _port = http_server
    r = sec.fuzz(base + "/fuzz?id=FUZZ", payloads=["a", "b", "c"], workers=2)
    assert all("body" not in row for row in r.data)

    r2 = sec.fuzz(base + "/fuzz?id=FUZZ", payloads=["a"], workers=1,
                  include_body=True)
    assert all("body" in row for row in r2.data)


def test_fuzz_payload_equal_to_baseline_is_not_reflection():
    """payload 等于控制值时，回显不是"新出现的"证据。"""
    import threading
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

    class H(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def do_GET(self):  # noqa: N802
            body = self.path.encode()          # echoes the query string
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *a):
            pass

    srv = ThreadingHTTPServer(("127.0.0.1", 0), H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        url = f"http://127.0.0.1:{srv.server_port}/?id=FUZZ"
        r = sec.fuzz(url, payloads=["1"], workers=1, baseline="1")
        assert r.data[0]["differs"] is False, r.data[0]

        r2 = sec.fuzz(url, payloads=["zzz"], workers=1, baseline="1")
        assert r2.data[0]["differs"] is True
        assert "reflection" in r2.data[0]["why"]
    finally:
        srv.shutdown()
        srv.server_close()
