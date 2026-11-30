"""banner —— poke an open port and read what it says about itself.

Order matters: many services (SSH, SMTP, POP3, IMAP, FTP, Telnet, MySQL)
speak first. Sending an HTTP request before reading makes them hang up, and
the banner is lost. So: read passively first, and only probe when the service
stays silent and the port looks like HTTP(S).
"""

from __future__ import annotations

import os
import socket
import ssl
import time
from concurrent.futures import ThreadPoolExecutor
from typing import Any

from .._guard import as_timeout, as_workers, guard
from ..batch import Batch, expand_targets, is_multi, record
from ..ledger import emit
from ..result import Result, Status
from .portscan import _scan_core, _service_name, parse_ports
from .fingerprint import identify

__all__ = ["banner"]

_HTTP_PROBE = b"HEAD / HTTP/1.0\r\nHost: {host}\r\nUser-Agent: secraft/0.1\r\n\r\n"
_HTTP_PORTS = {80, 81, 443, 3000, 5000, 8000, 8008, 8009, 8080, 8081, 8088,
               8443, 8888, 9000, 9090, 7001}
_TLS_PORTS = {443, 8443, 465, 993, 995, 636}


def _read(sock: socket.socket, deadline: float, limit: int = 4096) -> bytes:
    """Read until the deadline, EOF, a reset, or enough bytes."""
    chunks = []
    total = 0
    while total < limit:
        remain = deadline - time.time()
        if remain <= 0:
            break
        try:
            sock.settimeout(remain)
            data = sock.recv(2048)
        except (socket.timeout, TimeoutError):
            break
        except ConnectionResetError:
            break          # peer hung up: keep whatever we already have
        except OSError:
            break
        if not data:
            break
        chunks.append(data)
        total += len(data)
        if total >= 512:
            break
    return b"".join(chunks)


def _textish(data: bytes) -> bool:
    """Keep human-readable banners; drop binary protocol noise."""
    if not data:
        return False
    printable = sum(1 for b in data[:512] if 32 <= b < 127 or b in (9, 10, 13))
    return printable >= max(8, int(len(data[:512]) * 0.8))


def _connect(ip: str, port: int, timeout: float) -> socket.socket:
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.settimeout(timeout)
    sock.connect((ip, port))
    return sock


def _close(sock) -> None:
    try:
        sock.close()
    except OSError:
        pass


def _passive_read(ip: str, port: int, timeout: float) -> bytes:
    """Read without saying anything: greet-first services answer immediately."""
    window = min(timeout, 1.0)
    try:
        sock = _connect(ip, port, timeout)
    except OSError:
        return b""
    try:
        return _read(sock, time.time() + window)
    finally:
        _close(sock)


def _http_probe(ip: str, port: int, timeout: float) -> bytes:
    """Fresh connection, plain HTTP request (no TLS)."""
    window = min(timeout, 1.0)
    try:
        sock = _connect(ip, port, timeout)
    except OSError:
        return b""
    try:
        sock.sendall(_HTTP_PROBE.replace(b"{host}", ip.encode()))
        return _read(sock, time.time() + window)
    except OSError:
        return b""
    finally:
        _close(sock)


def _tls_probe(ip: str, port: int, timeout: float) -> bytes:
    """Fresh connection wrapped in TLS, then an HTTP request."""
    window = min(timeout, 1.0)
    try:
        raw = _connect(ip, port, timeout)
    except OSError:
        return b""
    sock = raw
    try:
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        sock = ctx.wrap_socket(raw, server_hostname=ip)
        sock.sendall(_HTTP_PROBE.replace(b"{host}", ip.encode()))
        return _read(sock, time.time() + window)
    except (ssl.SSLError, OSError):
        return b""
    finally:
        _close(sock)
        if sock is not raw:
            _close(raw)


def _grab(ip: str, port: int, timeout: float) -> str:
    data = _passive_read(ip, port, timeout)
    if not _textish(data) and port in _TLS_PORTS:
        # A fresh connection each time: a failed TLS handshake leaves the
        # previous socket unusable for a plaintext probe.
        data = _tls_probe(ip, port, timeout)
    if not _textish(data):
        data = _http_probe(ip, port, timeout)
    if not _textish(data):
        return ""
    return data.decode("utf-8", "replace").strip()


def _banner_one(target: str, ports: object = None, timeout: float = 2.0,
                emit_result: bool = True) -> Result:
    """Grab banners from one target (the old single-target body).

    ``emit_result=False`` is used by the batch path: the Batch records each
    item exactly once, so this must not record it again.
    """
    started = time.perf_counter()
    action = "banner"
    target = str(target or "").strip()
    timeout = as_timeout(timeout, "timeout", 2.0)

    def _out(result: Result) -> Result:
        return emit(result) if emit_result else result

    if not target:
        return _out(Result(action=action, target=target, status=Status.ERROR,
                           error="target is empty",
                           elapsed=time.perf_counter() - started))

    try:
        ip = socket.gethostbyname(target)
    except socket.gaierror as exc:
        return _out(Result(action=action, target=target, status=Status.ERROR,
                           error=f"cannot resolve {target}: {exc}",
                           elapsed=time.perf_counter() - started))

    port_list = parse_ports(ports)
    scan = _scan_core(target, port_list, min(timeout, 1.0), 50)
    if scan.failed:
        return _out(Result(
            action=action, target=target, status=Status.ERROR,
            data=[], message=scan.message, reason=scan.reason,
            error=scan.error, engine="banner",
            elapsed=time.perf_counter() - started,
        ))
    if not scan.ports:
        return _out(Result(
            action=action, target=target, status=Status.EMPTY, data=[],
            message="no open port, nothing to grab", reason=scan.reason,
            engine="banner", elapsed=time.perf_counter() - started,
        ))

    data = []
    for port in scan.ports:
        text = _grab(ip, port, timeout)
        if not text:
            continue  # open but silent is not a banner
        data.append({
            "port": port,
            "state": "open",
            "service": _service_name(port),
            "banner": text[:200],
            "fingerprint": identify(text, _service_name(port)),
        })

    if data:
        return _out(Result(
            action=action, target=target, status=Status.OK, data=data,
            message=f"grabbed banners from {len(data)} port(s)",
            engine="banner",
            elapsed=time.perf_counter() - started,
        ))
    return _out(Result(
        action=action, target=target, status=Status.EMPTY, data=[],
        message="ports are open but say nothing",
        reason=f"{len(scan.ports)} open port(s), all silent to "
               f"a passive read and an HTTP probe",
        hint="these services don't greet and aren't HTTP; "
             "use a protocol-specific client",
        engine="banner", elapsed=time.perf_counter() - started,
    ))


@guard("banner")
def banner(target: Any, ports: object = None, timeout: float = 2.0,
           hosts_at_once: int = 4):
    """Grab the banner each open port advertises.

    Args:
        target: an IP or hostname, a CIDR block, an address range
            ("10.0.0.5-20"), a list of any of those, or a file with one per
            line. Ports are scanned first, so this is one call instead of
            scan-then-grab. Many targets return a Batch.
        ports: the ports to try - same syntax as sec.portscan, default the
            common port list. Only open ports yield a banner.
        timeout: seconds per port, default 2.
        hosts_at_once: how many targets to grab in parallel, default 4.

    Returns:
        A Result for one target: r.data is a list of {"port", "state",
        "service", "banner", "fingerprint"} dicts (state is always "open";
        fingerprint holds product/version/os parsed from the banner). A Batch
        for many targets, with the same per-host Results in b.items. r.empty
        means the ports were open but said nothing (or nothing open at all).

    Example:
        >>> r = sec.banner("192.168.1.1", ports=[22, 80])
        >>> for item in r.data:
        ...     print(item["port"], item["banner"].splitlines()[0])
        >>> b = sec.banner(["192.168.1.1", "192.168.1.2"])

    Note:
        This is a heuristic. Services that greet on connect (SSH, SMTP, POP3,
        IMAP, FTP, Telnet, MySQL) are read passively; a port that stays
        silent is then probed as plain HTTP, and as TLS when the port is
        usually TLS. A service that needs a protocol-specific request before
        saying anything will look silent, and a banner is self-reported - it
        can be wrong or deliberately fake.
    """
    timeout = as_timeout(timeout, "timeout", 2.0)
    hosts_at_once = as_workers(hosts_at_once, 4, 64)

    if not is_multi(target):
        return _banner_one(target.strip(), ports, timeout)

    targets = expand_targets(target)
    explicit_batch = not isinstance(target, str) or os.path.isfile(
        target.strip())
    if len(targets) == 1 and not explicit_batch:
        # A /32 or a one-address range is still one target: answer with a
        # Result, not with a Batch of one.
        return _banner_one(targets[0], ports, timeout)
    started = time.perf_counter()

    def grab(host: str) -> Result:
        return _banner_one(host, ports, timeout, emit_result=False)

    with ThreadPoolExecutor(max_workers=hosts_at_once) as pool:
        items = list(pool.map(grab, targets))
    return record(Batch("banner", items, started), {"ports": ports})
