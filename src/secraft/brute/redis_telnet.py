"""Redis and Telnet: no authentication, or the simplest possible handshake.

Redis has a real protocol but only one auth command; Telnet has no standard
authentication at all. Both are handled with a small amount of raw socket code
and clearly marked as best effort.
"""

from __future__ import annotations

import socket
import time
from typing import Iterable, Optional

from .._guard import as_port, as_timeout, guard
from ..batch import multi_target
from ._helper import load_credentials
from .base import DEFAULT_WORKERS, AuthFailed, NoAuth, brute

__all__ = ["redis", "telnet"]


_REDIS_NOAUTH = (
    b"no password is set",               # Redis <= 5
    b"without any password configured",  # Redis 6+
    b"no password configured",
)

# Only these replies mean "wrong password". Any other -ERR is an environment
# problem (wrong protocol, connection limit, AUTH disabled...).
_REDIS_BAD_CRED = (
    b"-WRONGPASS",
    b"invalid password",
    b"Client sent AUTH",
    b"invalid username-password pair",
)


@multi_target
@guard("redis.brute", target_index=0)
def redis(host: str, port: int = 6379, user="default",
          password: Optional[str] = None, wordlist: Optional[str] = None,
          passwords: Optional[Iterable[str]] = None, timeout: float = 5.0,
          delay: float = 0.0, max_tries: Optional[int] = None,
          workers: int = DEFAULT_WORKERS):
    """Try the Redis AUTH password, and report an unprotected server.

    Args:
        host: IP or hostname of the Redis server.
        port: Redis port, default 6379.
        user: ignored by design - Redis AUTH takes a password only before ACL
            (Redis 6). Kept so the signature matches the other protocols.
        password: a single candidate password.
        wordlist: path to a wordlist file, one candidate per line.
        passwords: an iterable of candidates; wins over password/wordlist.
        timeout: seconds per connection attempt, default 5.
        delay: minimum seconds between attempt starts, globally. Default 0.
        max_tries: stop after this many attempts; None means try every pair.
        workers: parallel attempts, default 16.

    Returns:
        A Result. r.found with a password means AUTH succeeded; r.found with
        an empty password means the server needs no authentication at all
        (unauthenticated access) and r.message says so; r.empty means every
        password was rejected with -WRONGPASS; r.failed means the replies did
        not look like Redis at all.

    Example:
        >>> r = sec.redis("192.168.1.10", wordlist="pass.txt")
        >>> print(r)

    Note:
        Redis 6 ACL users (ACL SETUSER) need "user password" in one AUTH
        command; that form is not sent here, so a password that works in
        redis-cli may be reported as rejected. Only use this on hosts you own
        or are authorized to test.
    """
    port = as_port(port)
    timeout = as_timeout(timeout, "timeout", 5.0)
    users, pwds = load_credentials(user, password, wordlist, passwords)

    def attempt(username: str, pwd: str) -> bool:
        sock = socket.create_connection((host, port), timeout=timeout)
        try:
            sock.sendall(b"AUTH " + pwd.encode("utf-8") + b"\r\n")
            reply = sock.recv(1024)
            if reply.startswith(b"+OK"):
                return True
            if any(mark in reply for mark in _REDIS_NOAUTH):
                raise NoAuth()
            if any(mark in reply for mark in _REDIS_BAD_CRED):
                raise AuthFailed()
            # Any other -ERR (or an empty / non-Redis reply) is an env problem
            raise OSError(f"unexpected Redis reply: {reply[:60]!r}")
        finally:
            sock.close()

    return brute("redis.brute", "redis", host, port, users or ["default"],
                 pwds, attempt, timeout, delay, max_tries, workers=workers)


_TELNET_PROMPTS = (b"login:", b"username:", b"user:", b"login as:")
_TELNET_FAIL_WORDS = (b"incorrect", b"invalid", b"failed", b"denied",
                      b"again")
_TELNET_OK_WORDS = (b"$", b"#", b">", b"%", b"welcome", b"last login")


def _read_until(sock: socket.socket, deadline: float,
                patterns=None) -> bytes:
    """Read until the deadline, EOF, or one of the patterns shows up."""
    sock.settimeout(0.4)
    buf = b""
    while time.time() < deadline and len(buf) < 8192:
        try:
            chunk = sock.recv(1024)
        except (socket.timeout, TimeoutError):
            if buf:
                break
            continue
        except OSError:
            break
        if not chunk:
            break
        buf += chunk
        if patterns and any(p in buf.lower() for p in patterns):
            break
    return buf


@multi_target
@guard("telnet.brute", target_index=0)
def telnet(host: str, port: int = 23, user="root",
           password: Optional[str] = None, wordlist: Optional[str] = None,
           passwords: Optional[Iterable[str]] = None, timeout: float = 5.0,
           delay: float = 0.0, max_tries: Optional[int] = None,
          workers: int = DEFAULT_WORKERS):
    """Try username/password pairs against a Telnet login prompt.

    Args:
        host: IP or hostname of the device.
        port: Telnet port, default 23.
        user: one username, or a list of them. Default "root".
        password: a single candidate password.
        wordlist: path to a wordlist file, one candidate per line.
        passwords: an iterable of candidates; wins over password/wordlist.
        timeout: seconds per attempt, default 5. The whole prompt/username/
            password exchange has to fit in this budget.
        delay: minimum seconds between attempt starts, globally. Default 0.
        max_tries: stop after this many attempts; None means try every pair.
        workers: parallel attempts, default 16.

    Returns:
        A Result. r.found means a shell prompt or "welcome" text followed the
        password, r.empty means every attempt was rejected or unrecognised,
        r.failed means the connection did not happen.

    Example:
        >>> r = sec.telnet("192.168.1.10", user="admin", passwords=["admin"])
        >>> print(r)

    Note:
        Telnet has no standard authentication exchange, so this is a
        heuristic: it looks for a prompt, then for shell-like output. A hit
        from a device with an unusual prompt may be a false negative, and a
        device that echoes text oddly may look like a hit. Check the device
        yourself before reporting it. Only use this on hosts you own or are
        authorized to test.
    """
    port = as_port(port)
    timeout = as_timeout(timeout, "timeout", 5.0)
    users, pwds = load_credentials(user, password, wordlist, passwords)

    def attempt(username: str, pwd: str) -> bool:
        deadline = time.time() + timeout
        sock = socket.create_connection((host, port), timeout=timeout)
        try:
            banner = _read_until(sock, min(deadline, time.time() + 2.0),
                                 _TELNET_PROMPTS)
            if not any(p in banner.lower() for p in _TELNET_PROMPTS):
                # Some devices skip the login prompt; send the username anyway
                # rather than giving up on the first silent second.
                pass
            sock.sendall(username.encode() + b"\r\n")
            _read_until(sock, min(deadline, time.time() + 1.5),
                        (b"password", b"passwd"))
            sock.sendall(pwd.encode() + b"\r\n")
            reply = _read_until(sock, min(deadline, time.time() + 2.0))
            low = reply.lower()
            if any(w in low for w in _TELNET_FAIL_WORDS):
                raise AuthFailed()
            if any(w in low for w in _TELNET_OK_WORDS):
                return True
            raise AuthFailed()
        finally:
            sock.close()

    return brute("telnet.brute", "telnet", host, port, users, pwds, attempt,
                 timeout, delay, max_tries, workers=workers)
