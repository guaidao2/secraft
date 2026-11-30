"""SSH weak-credential check, on top of paramiko.

A real SSH client is used instead of a hand-rolled packet exchange: getting the
key exchange or auth details wrong would produce false negatives, and "no
password found" that is actually "my code was broken" is worse than no feature.
"""

from __future__ import annotations

from typing import Iterable, Optional

from .._guard import as_int, as_port, as_timeout, guard
from ..batch import multi_target
from ._helper import load_credentials, port_open
from .base import DEFAULT_WORKERS, AuthFailed, brute

__all__ = ["ssh"]


def _make_attempt(host: str, port: int, timeout: float):
    """Build the attempt(user, password) callback for the shared brute loop."""
    try:
        import paramiko
    except ImportError:
        raise RuntimeError(
            "paramiko is missing (it is a required dependency of secraft); "
            "reinstall secraft"
        ) from None

    def attempt(user: str, password: str) -> bool:
        client = paramiko.SSHClient()
        client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
        try:
            client.connect(
                hostname=host, port=port, username=user, password=password,
                timeout=timeout, banner_timeout=timeout,
                auth_timeout=timeout, allow_agent=False, look_for_keys=False,
            )
            return True
        except paramiko.AuthenticationException:
            raise AuthFailed() from None
        finally:
            try:
                client.close()
            except Exception:  # noqa: BLE001
                pass

    return attempt


@multi_target
@guard("ssh.brute", target_index=0)
def ssh(host: str, port: int = 22, user="root",
        password: Optional[str] = None, wordlist: Optional[str] = None,
        passwords: Optional[Iterable[str]] = None, timeout: float = 5.0,
        delay: float = 0.0, max_tries: Optional[int] = None,
        workers: int = DEFAULT_WORKERS):
    """Try username/password pairs against an SSH service.

    Args:
        host: IP or hostname of the SSH server.
        port: SSH port, default 22.
        user: one username, or a list of them. Default "root".
        password: a single candidate password.
        wordlist: path to a wordlist file, one candidate per line.
        passwords: an iterable of candidates. Takes precedence over password
            and wordlist.
        timeout: seconds allowed per connection attempt, default 5.
        delay: minimum seconds between attempt starts, globally. Default 0. Raise it if the
            server is rate-limiting you.
        max_tries: stop after this many attempts; None means try every pair.
        workers: parallel attempts, default 16.

    Returns:
        A Result. Check r.found for a hit - r.data then holds one dict with
        host, port, protocol, user and password. r.empty means every pair was
        tried and rejected. r.failed means the attempt never happened (port
        closed, paramiko missing, bad argument), and r.hint says what to fix.
        r.message is a one-line summary for printing.

    Example:
        >>> r = sec.ssh("192.168.1.10", user="root", wordlist="pass.txt")
        >>> if r.found:
        ...     print(r.data[0]["user"], r.data[0]["password"])

    Note:
        This is a best-effort credential check, not a vulnerability scan. It
        cannot tell you whether the host is patched, and it will lock accounts
        if the target enforces a lockout policy. Only use it on hosts you own
        or are authorized to test.
    """
    port = as_port(port)
    timeout = as_timeout(timeout, "timeout", 5.0)
    if max_tries is not None:
        max_tries = as_int(max_tries, "max_tries", 1, 10 ** 6)
    users, pwds = load_credentials(user, password, wordlist, passwords)
    return brute(
        "ssh.brute", "ssh", host, port, users, pwds,
        _make_attempt(host, port, timeout), timeout, delay, max_tries,
        workers=workers,
        precheck=lambda: port_open(host, port, timeout=min(timeout, 3.0)),
    )
