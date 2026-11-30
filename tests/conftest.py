import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest


class _Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def _send(self, code: int, body: bytes, ctype: str = "text/html") -> None:
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Server", "secraft-test")
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):  # noqa: N802
        if self.path.startswith("/missing"):
            self._send(404, b"<html><title>Not Found</title>nope</html>")
            return
        if "/fuzz" in self.path:
            # 让 id=1 的响应明显短于其它 payload，便于测差异检测
            if "id=1&" in self.path or self.path.endswith("id=1"):
                self._send(200, b"<html><title>short</title>ok</html>")
            else:
                self._send(200, b"<html><title>long</title>" + b"x" * 200 + b"</html>")
            return
        if self.path.startswith("/poc"):
            self._send(200, b"<html><title>POC-HIT</title>root:x:0:0</html>")
            return
        self._send(200, b"<html><title>Hello</title><body>ok</body></html>")

    def do_POST(self):  # noqa: N802
        length = int(self.headers.get("Content-Length") or 0)
        _ = self.rfile.read(length)
        self._send(200, b'{"ok": true}', "application/json")

    def log_message(self, *args):  # noqa: D102
        pass


@pytest.fixture(scope="session")
def http_server():
    server = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    base = f"http://127.0.0.1:{server.server_port}"
    yield base, server.server_port
    server.shutdown()
    server.server_close()


@pytest.fixture(scope="session")
def weak_key():
    """A deliberately weak RSA key, shared by the crypto tests."""
    cryptoexp = pytest.importorskip("cryptoexp")
    return cryptoexp.keygen(bits=512)
