"""Send raw HTTP bytes, bypassing requests' urge to fix malformed input.

requests normalises and validates what you give it, which is exactly what you
do not want when the thing you are testing is a malformed or non-conforming
request. This module writes the bytes to a socket and hands back whatever came
out of it, parsed only as far as needed to find the status line and headers.
"""

from __future__ import annotations

import re
import socket
import ssl
import time
from typing import Dict, Optional, Tuple
from urllib.parse import urlsplit

from .._guard import as_port, as_timeout, guard
from ..ledger import emit
from ..result import Result, Status

__all__ = ["send", "request", "build"]

DEFAULT_UA = "Mozilla/5.0 (compatible; secraft/0.1)"


def build(method: str = "GET", path: str = "/", host: str = "",
          headers: Optional[dict] = None, body: bytes = b"") -> bytes:
    """Build one raw HTTP/1.1 request as bytes.

    Args:
        method: HTTP method, default "GET".
        path: request target, default "/". Query strings belong here too.
        host: value for the Host header; required by HTTP/1.1.
        headers: extra headers as a dict. If you supply your own "Host", the
            default one is dropped instead of being sent twice.
        body: request body, str or bytes. Default empty.

    Returns:
        The complete request as bytes, header block and body, ready for
        sec.raw.send or a plain socket.

    Example:
        >>> pkt = sec.raw.build("GET", "/index.php?id=1'", host="example.com")
        >>> pkt.split(b"\\r\\n")[0]
        b"GET /index.php?id=1' HTTP/1.1"

    Note:
        Connection: close is set on purpose: this module reads until the
        server closes, and keep-alive would make that a timeout wait.
    """
    lines = [f"{method.upper()} {path} HTTP/1.1"]
    final = {"Host": host, "User-Agent": DEFAULT_UA, "Connection": "close"}
    if headers:
        final.update(headers)
        # A caller-supplied Host wins; sending two Host headers is worse than
        # sending the "wrong" one.
        if any(k.lower() == "host" for k in headers):
            final.pop("Host", None)
    for key, value in final.items():
        if value is None:
            continue
        lines.append(f"{key}: {value}")
    head = ("\r\n".join(lines) + "\r\n\r\n").encode("utf-8", "replace")
    if isinstance(body, str):
        body = body.encode("utf-8", "replace")
    return head + (body or b"")


def _parse_head(buf: bytes) -> Tuple[int, Dict[str, str]]:
    """Return (offset just past the header block, header dict).

    (-1, {}) means the header block is not complete yet.
    """
    index = buf.find(b"\r\n\r\n")
    if index < 0:
        return -1, {}
    lines = buf[:index].decode("iso-8859-1", "replace").split("\r\n")
    headers: Dict[str, str] = {}
    for line in lines[1:]:
        if ":" not in line:
            continue
        key, _, value = line.partition(":")
        key = key.strip().lower()
        if not key:
            continue
        value = value.strip()
        # Repeated headers are joined with a comma, as HTTP specifies
        headers[key] = f"{headers[key]}, {value}" if key in headers else value
    return index, headers


_STATUS_RE = re.compile(r"^HTTP/\d(?:\.\d)?\s+(\d{3})")


def _parse_status(first_line: str) -> Optional[int]:
    match = _STATUS_RE.match(first_line.strip())
    return int(match.group(1)) if match else None


def _chunked_complete(body: bytes) -> bool:
    pos = 0
    while True:
        end = body.find(b"\r\n", pos)
        if end < 0:
            return False
        try:
            size = int(body[pos:end].split(b";")[0].strip(), 16)
        except ValueError:
            return False
        if size == 0:
            return body[end:end + 4] == b"\r\n\r\n"
        pos = end + 2 + size + 2
        if pos > len(body):
            return False


def _response_complete(buf: bytes) -> bool:
    index, headers = _parse_head(buf)
    if index < 0:
        return False
    body = buf[index + 4:]
    encoding = headers.get("transfer-encoding", "").lower()
    if "chunked" in encoding:
        return _chunked_complete(body)
    length = headers.get("content-length")
    if length is not None:
        try:
            need = int(length.split(",")[0].strip())
        except (ValueError, IndexError):
            return False  # Bad header value: read on to EOF rather than cut the body
        return len(body) >= need
    # Neither length nor chunked: wait for the peer to close, or time out
    return False


def _read_response(sock: socket.socket, limit: int = 1024 * 512) -> bytes:
    buf = b""
    while len(buf) < limit:
        try:
            chunk = sock.recv(4096)
        except (socket.timeout, TimeoutError):
            break
        if not chunk:
            break
        buf += chunk
        if _response_complete(buf):
            break
    return buf


def _parse_response(raw: bytes) -> Tuple[Optional[int], Dict[str, str], bytes]:
    if not raw:
        return None, {}, b""
    index, headers = _parse_head(raw)
    if index < 0:
        # No parseable header block: treat the whole reply as the body
        first_line = raw.split(b"\r\n", 1)[0].decode("iso-8859-1", "replace")
        return _parse_status(first_line), {}, raw
    first_line = raw[:index].split(b"\r\n", 1)[0].decode("iso-8859-1", "replace")
    return _parse_status(first_line), headers, raw[index + 4:]


def _decode_body(headers: Dict[str, str], body: bytes) -> bytes:
    """Undo chunked transfer-encoding; other bodies are returned unchanged."""
    encoding = headers.get("transfer-encoding", "").lower()
    if "chunked" not in encoding:
        return body
    out = b""
    pos = 0
    while pos < len(body):
        end = body.find(b"\r\n", pos)
        if end < 0:
            break
        try:
            size = int(body[pos:end].split(b";")[0].strip(), 16)
        except ValueError:
            break
        if size == 0:
            break
        start = end + 2
        out += body[start:start + size]
        pos = start + size + 2
    return out


@guard("raw")
def send(host: str, port: int, data: bytes, tls: bool = False,
         timeout: float = 5.0) -> Result:
    """Send raw bytes to host:port and parse whatever HTTP reply comes back.

    Args:
        host: IP or hostname. Used as given for the connection; no URL parsing
            happens here.
        port: TCP port, 1-65535.
        data: the bytes to send, usually from sec.raw.build. Must not be empty.
        tls: wrap the connection in TLS before sending. Default False; the
            server certificate is not verified, so self-signed lab targets work.
        timeout: seconds to wait, default 5.

    Returns:
        A Result. r.found means a reply arrived - r.data holds status, headers,
        length and text, and r.raw is the undecoded reply bytes. r.empty means
        the connection was accepted and the peer said nothing at all.
        r.failed means connect, TLS or send failed, with r.hint explaining.

    Example:
        >>> r = sec.raw.send("192.168.1.10", 6379, b"PING\\r\\n")
        >>> r.text
        '+PONG\\r\\n'

    Note:
        Reading stops when the reply looks complete (Content-Length satisfied
        or the chunked terminator seen), when the peer closes, or at the
        timeout. A service that just keeps the socket open costs you the full
        timeout before an answer comes back.
    """
    started = time.perf_counter()
    action = "raw"
    target = f"{host}:{port}"
    port = as_port(port)
    timeout = as_timeout(timeout, "timeout", 5.0)

    if not host:
        return emit(Result(action=action, target=target, status=Status.ERROR,
                           error="host is empty",
                           elapsed=time.perf_counter() - started))
    if not isinstance(data, (bytes, bytearray)) or not data:
        return emit(Result(action=action, target=target, status=Status.ERROR,
                           error="request payload is empty", engine="socket",
                           elapsed=time.perf_counter() - started))

    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.settimeout(timeout)
    try:
        sock.connect((host, port))
        if tls:
            context = ssl.create_default_context()
            context.check_hostname = False
            context.verify_mode = ssl.CERT_NONE
            sock = context.wrap_socket(sock, server_hostname=host)
        sock.sendall(bytes(data))
        raw = _read_response(sock)
    except (socket.timeout, TimeoutError):
        return emit(Result(action=action, target=target, status=Status.ERROR,
                           error="timed out: the request went out but nothing came back",
                           hint="check the port and protocol (HTTP on 80, HTTPS needs tls=True)",
                           engine="socket", elapsed=time.perf_counter() - started))
    except ConnectionRefusedError:
        return emit(Result(action=action, target=target, status=Status.ERROR,
                           error="target refused the connection",
                           hint="the port is probably closed; scan it first",
                           engine="socket",
                           elapsed=time.perf_counter() - started))
    except ssl.SSLError as exc:
        return emit(Result(action=action, target=target, status=Status.ERROR,
                           error=f"TLS failed: {exc}",
                           hint="this port is not HTTPS, or the cert chain is incomplete",
                           engine="socket", elapsed=time.perf_counter() - started))
    except OSError as exc:
        return emit(Result(action=action, target=target, status=Status.ERROR,
                           error=f"send failed: {exc}", engine="socket",
                           elapsed=time.perf_counter() - started))
    finally:
        try:
            sock.close()
        except OSError:
            pass

    if not raw:
        return emit(Result(action=action, target=target, status=Status.EMPTY,
                           data={"status": None, "headers": {}, "text": ""},
                           message="target said nothing at all",
                           reason="it closed right after connect; typical of "
                                  "a service that is not HTTP",
                           engine="socket", raw=b"",
                           elapsed=time.perf_counter() - started))

    status, headers, body = _parse_response(raw)
    body = _decode_body(headers, body)
    text = body.decode("utf-8", "replace")
    return emit(Result(
        action=action, target=target, status=Status.OK,
        data={"status": status, "headers": headers, "length": len(body),
              "text": text},
        raw=raw,
        message=f"HTTP {status}" if status else "got a reply (not valid HTTP)",
        engine="socket", elapsed=time.perf_counter() - started,
    ))


@guard("raw")
def request(url: str, request_text: str, timeout: float = 5.0) -> Result:
    """Send a raw request to the host, port and scheme taken from a URL.

    Args:
        url: an http:// or https:// URL. The scheme picks TLS and the default
            port (80 or 443); an explicit :port in the URL wins.
        request_text: the raw request to send, as str (UTF-8 encoded) or bytes.
            Usually produced by sec.raw.build.
        timeout: seconds to wait, default 5.

    Returns:
        The same Result that sec.raw.send returns. A URL without http/https is
        reported as a normal failure, not an exception.

    Example:
        >>> pkt = sec.raw.build("GET", "/index.php?id=1'", host="example.com")
        >>> r = sec.raw.request("http://example.com/", pkt)
        >>> r.ok
        True

    Note:
        Only the HTTP/HTTPS schemes are supported here; anything else is
        refused before a socket is opened.
    """
    timeout = as_timeout(timeout, "timeout", 5.0)
    parts = urlsplit(url)
    if parts.scheme not in ("http", "https"):
        return emit(Result(
            action="raw", target=str(url), status=Status.ERROR,
            error=f"unsupported URL scheme: {parts.scheme or 'none'}",
            hint="start with http:// or https://",
        ))
    host = parts.hostname or ""
    tls = parts.scheme == "https"
    try:
        port = parts.port if parts.port is not None else (443 if tls else 80)
    except ValueError:
        return emit(Result(
            action="raw", target=str(url), status=Status.ERROR,
            error="the port in the URL is not a number",
            hint="write it as http://host:8080/path",
        ))
    if isinstance(request_text, str):
        data = request_text.encode("utf-8", "replace")
    else:
        data = request_text
    if not host:
        return emit(Result(action="raw", target=str(url), status=Status.ERROR,
                           error="the URL has no hostname"))
    return send(host, port, data, tls=tls, timeout=timeout)
