"""A throwaway HTTP server for callbacks and self-tests.

You need this more often than it sounds: to prove an SSRF or a blind XXE you
need something on your side that records the hit; to test a web primitive you
need a target that answers the way you expect.

    with sec.web.serve(port=0) as srv:
        sec.http.get(srv.url + "/x")
        srv.requests          # [{'method': 'GET', 'path': '/x', ...}]
"""

from __future__ import annotations

import socket
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, List, Optional

from .._guard import as_int, as_timeout, guard
from ..result import Result, Status

__all__ = ["Server", "serve"]


class _Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def _handle(self) -> None:
        srv = self.server  # type: ignore[assignment]
        length = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(length) if length else b""
        record = {
            "method": self.command,
            "path": self.path,
            "headers": dict(self.headers),
            "body": body.decode("utf-8", "replace"),
            "time": time.time(),
        }
        srv.requests.append(record)                    # type: ignore[attr-defined]
        response = srv.response                        # type: ignore[attr-defined]
        payload = response.encode() if isinstance(response, str) else response
        self.send_response(srv.status)                 # type: ignore[attr-defined]
        self.send_header("Content-Type", "text/plain; charset=utf-8")
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(payload)

    do_GET = _handle
    do_POST = _handle
    do_PUT = _handle
    do_DELETE = _handle
    do_HEAD = _handle

    def log_message(self, *args: Any) -> None:
        pass


class _Server(ThreadingHTTPServer):
    # On Windows SO_REUSEADDR lets two servers bind the same port, which
    # hides "port already in use" and produces two processes fighting for
    # the socket. Exclusive binding makes the bind fail as it should.
    allow_reuse_address = False

    def server_bind(self) -> None:
        if hasattr(socket, "SO_EXCLUSIVEADDRUSE"):
            self.socket.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE,
                                   1)
        super().server_bind()


class Server:
    """A running HTTP server; call stop() or use it as a context manager."""

    def __init__(self, host: str, port: int, response: Any, status: int):
        self._httpd = _Server((host, port), _Handler)
        self._httpd.daemon_threads = True
        self._httpd.response = response      # type: ignore[attr-defined]
        self._httpd.status = status          # type: ignore[attr-defined]
        self._httpd.requests = []            # type: ignore[attr-defined]
        self._thread = threading.Thread(target=self._httpd.serve_forever,
                                        daemon=True)
        self._thread.start()

    @property
    def port(self) -> int:
        return self._httpd.server_address[1]

    @property
    def host(self) -> str:
        return self._httpd.server_address[0]

    @property
    def url(self) -> str:
        host = "127.0.0.1" if self.host in ("0.0.0.0", "::") else self.host
        return f"http://{host}:{self.port}"

    @property
    def requests(self) -> List[dict]:
        """Every request received, in order."""
        return self._httpd.requests          # type: ignore[attr-defined]

    def clear(self) -> None:
        self._httpd.requests.clear()         # type: ignore[attr-defined]

    def stop(self) -> None:
        try:
            self._httpd.shutdown()
        finally:
            self._httpd.server_close()

    def __enter__(self) -> "Server":
        return self

    def __exit__(self, *exc_info: Any) -> None:
        self.stop()

    def __repr__(self) -> str:
        return f"Server(url={self.url!r}, requests={len(self.requests)})"


def serve(host: str = "127.0.0.1", port: int = 0, response: Any = b"ok",
          status: int = 200, timeout: float = 10.0) -> Server:
    """Start an HTTP server in a background thread.

    Args:
        host: interface to bind; 127.0.0.1 keeps it local, 0.0.0.0 exposes it
            to the network (only on hosts you control).
        port: port to bind; 0 picks a free one, read it back from srv.port.
        response: body to return for every request; bytes or str.
        status: status code to return, default 200.
        timeout: how long to wait for the bind before giving up, default 10.

    Returns:
        A Server with .url, .port, .requests and .stop(). Use it as a context
        manager to close it automatically. Unlike the action functions this
        raises OSError when the port cannot be bound: there is no Result to
        return, and a half-started server would be worse than an error.

    Example:
        >>> with sec.web.serve() as srv:
        ...     sec.http.get(srv.url + "/probe")
        ...     print(srv.requests[0]["path"])
        /probe
    """
    timeout = as_timeout(timeout, "timeout", 10.0)
    port = as_int(port, "port", 0, 65535)
    status = as_int(status, "status", 100, 599)
    deadline = time.time() + timeout
    last_error: Optional[Exception] = None
    while time.time() < deadline:
        try:
            return Server(host, port, response, status)
        except OSError as exc:     # port busy or not bindable yet
            last_error = exc
            time.sleep(0.05)
    raise OSError(f"could not start the server: {last_error}")
