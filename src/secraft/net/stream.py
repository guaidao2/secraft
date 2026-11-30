"""Raw TCP and UDP: talk to a service that has no client in this library.

Most protocols already have a function here, but the moment a banner says
something unusual you need bytes on a socket. These are the smallest useful
wrappers around that, with the same Result shape as everything else.

    with sec.tcp("10.0.0.5", 6379) as c:
        c.send(b"PING\\r\\n")
        print(c.recv().data)      # b'+PONG\\r\\n'
"""

from __future__ import annotations

import socket
from typing import Any, Optional

from .._guard import as_int, as_port, as_timeout
from ..result import Result, Status

__all__ = ["TCP", "UDP", "tcp", "udp"]


def _result(action: str, target: str, status: str, data: Any = None,
            message: str = "", error: str = "",
            hint: str = "") -> Result:
    return Result(action=action, target=target, status=status, data=data,
                  message=message, error=error, hint=hint,
                  engine="socket")


class _Socket:
    kind = "tcp"

    def __init__(self, host: str, port: int, timeout: float):
        self.host = host
        self.port = port
        self.timeout = timeout
        self._sock: Optional[socket.socket] = None
        # The Result of the last connect: a caller must be able to see why a
        # socket is not usable instead of getting a silent "not connected".
        self.connect_result: Optional[Result] = None

    @property
    def target(self) -> str:
        return f"{self.host}:{self.port}"

    @property
    def connected(self) -> bool:
        return self._sock is not None

    @property
    def status(self) -> str:
        return self.connect_result.status if self.connect_result else ""

    @property
    def failed(self) -> bool:
        # Not `bool(self.connect_result and ...)`: Result.__bool__ is False on
        # exactly the state we are asking about, so that would always be False.
        return (self.connect_result is not None
                and self.connect_result.status == Status.ERROR)

    @property
    def ok(self) -> bool:
        return (self.connect_result is not None
                and self.connect_result.status == Status.OK)

    @property
    def error(self) -> str:
        return self.connect_result.error if self.connect_result is not None else ""

    @property
    def hint(self) -> str:
        return self.connect_result.hint if self.connect_result is not None else ""

    def _not_connected(self, action: str) -> Result:
        return _result(action, self.target, Status.ERROR,
                       error=self.error or "not connected",
                       hint=self.hint or "open the socket with sec.tcp() first")

    def close(self) -> None:
        if self._sock is not None:
            try:
                self._sock.close()
            finally:
                self._sock = None

    def __enter__(self) -> "_Socket":
        return self

    def __exit__(self, *exc_info: Any) -> None:
        self.close()

    def __repr__(self) -> str:
        state = "open" if self._sock else "closed"
        return f"{self.kind.upper()}({self.target}, {state})"


class TCP(_Socket):
    """A connected TCP socket."""

    kind = "tcp"

    def _connect(self) -> Result:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(self.timeout)
        try:
            sock.connect((self.host, self.port))
        except OSError as exc:
            sock.close()
            self.connect_result = _result(
                "tcp", self.target, Status.ERROR,
                error=f"cannot connect: {exc}",
                hint="check the port is open; sec.portscan first")
            return self.connect_result
        self._sock = sock
        self.connect_result = _result("tcp", self.target, Status.OK,
                                      message=f"connected to {self.target}")
        return self.connect_result

    def send(self, data: Any) -> Result:
        """Write bytes/str to the socket."""
        if self._sock is None:
            return self._not_connected("tcp.send")
        payload = data.encode() if isinstance(data, str) else bytes(data)
        try:
            sent = self._sock.sendall(payload)
            return _result("tcp.send", self.target, Status.OK,
                           data={"sent": len(payload)},
                           message=f"sent {len(payload)} byte(s)")
        except OSError as exc:
            return _result("tcp.send", self.target, Status.ERROR,
                           error=f"send failed: {exc}")

    def recv(self, size: int = 4096, timeout: Optional[float] = None) -> Result:
        """Read up to ``size`` bytes."""
        if self._sock is None:
            return self._not_connected("tcp.recv")
        size = as_int(size, "size", 1, 10 ** 7)
        if timeout is not None:
            self._sock.settimeout(as_timeout(timeout, "timeout", self.timeout))
        try:
            data = self._sock.recv(size)
        except socket.timeout:
            return _result("tcp.recv", self.target, Status.EMPTY,
                           message="nothing came back before the timeout",
                           hint="the service may wait for a specific request")
        except OSError as exc:
            return _result("tcp.recv", self.target, Status.ERROR,
                           error=f"receive failed: {exc}")
        if not data:
            return _result("tcp.recv", self.target, Status.EMPTY,
                           message="the peer closed the connection", data=b"")
        return _result("tcp.recv", self.target, Status.OK, data=data,
                       message=f"received {len(data)} byte(s)")

    def request(self, data: Any, size: int = 4096,
                timeout: Optional[float] = None) -> Result:
        """send() then recv() in one call."""
        sent = self.send(data)
        if sent.failed:
            return sent
        return self.recv(size, timeout)


class UDP(_Socket):
    """A UDP socket (connectionless: no connect needed)."""

    kind = "udp"

    def _connect(self) -> Result:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.settimeout(self.timeout)
        try:
            # connect() on UDP does not handshake, but it lets the OS deliver
            # the ICMP port-unreachable as an error on the next receive.
            sock.connect((self.host, self.port))
        except OSError as exc:
            sock.close()
            self.connect_result = _result(
                "udp", self.target, Status.ERROR,
                error=f"cannot prepare the socket: {exc}")
            return self.connect_result
        self._sock = sock
        self.connect_result = _result(
            "udp", self.target, Status.OK,
            message=f"udp socket ready for {self.target}")
        return self.connect_result

    def send(self, data: Any) -> Result:
        if self._sock is None:
            return self._not_connected("udp.send")
        payload = data.encode() if isinstance(data, str) else bytes(data)
        try:
            self._sock.send(payload)
        except OSError as exc:
            return _result("udp.send", self.target, Status.ERROR,
                           error=f"send failed: {exc}")
        return _result("udp.send", self.target, Status.OK,
                       data={"sent": len(payload)},
                       message=f"sent {len(payload)} byte(s)")

    def recv(self, size: int = 4096, timeout: Optional[float] = None) -> Result:
        if self._sock is None:
            return self._not_connected("udp.recv")
        size = as_int(size, "size", 1, 10 ** 7)
        if timeout is not None:
            self._sock.settimeout(as_timeout(timeout, "timeout", self.timeout))
        try:
            data = self._sock.recv(size)
        except socket.timeout:
            return _result("udp.recv", self.target, Status.EMPTY,
                           message="no reply before the timeout",
                           hint="UDP has no delivery guarantee; a silent port "
                                "and a filtered one look the same")
        except (ConnectionResetError, ConnectionRefusedError):
            # ICMP port unreachable arrived: that is an answer, and it means
            # the host is up with the port closed (Linux and Windows differ on
            # which exception it surfaces as).
            return _result("udp.recv", self.target, Status.EMPTY,
                           message="port unreachable (ICMP)",
                           hint="the host is up and the port is closed")
        except OSError as exc:
            return _result("udp.recv", self.target, Status.ERROR,
                           error=f"receive failed: {exc}")
        return _result("udp.recv", self.target, Status.OK, data=data,
                       message=f"received {len(data)} byte(s)")

    def request(self, data: Any, size: int = 4096,
                timeout: Optional[float] = None) -> Result:
        sent = self.send(data)
        if sent.failed:
            return sent
        return self.recv(size, timeout)


def tcp(host: str, port: int = 80, timeout: float = 5.0) -> TCP:
    """Open a TCP connection.

    Args:
        host: IP or hostname.
        port: port to connect to.
        timeout: seconds for connect and for each receive, default 5.

    Returns:
        A connected TCP object (``send``, ``recv``, ``request``, ``close``),
        usable as a context manager. On failure the object is returned with
        ``.failed`` True and ``.error``/``.hint`` explaining why; ``send`` and
        ``recv`` then return that same reason as a Result.

    Example:
        >>> with sec.tcp("10.0.0.5", 25) as c:
        ...     print(c.recv().data[:20])
        b'220 mail.example.com'
    """
    port = as_port(port)
    timeout = as_timeout(timeout, "timeout", 5.0)
    conn = TCP(str(host), port, timeout)
    conn._connect()
    return conn


def udp(host: str, port: int = 53, timeout: float = 2.0) -> UDP:
    """Open a UDP socket (no handshake, so this cannot fail on a closed port).

    Args:
        host: IP or hostname.
        port: destination port.
        timeout: seconds per receive, default 2.

    Returns:
        A UDP object with ``send``, ``recv``, ``request`` and ``close``.
    """
    port = as_port(port)
    timeout = as_timeout(timeout, "timeout", 2.0)
    conn = UDP(str(host), port, timeout)
    conn._connect()
    return conn
