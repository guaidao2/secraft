"""Weak-credential checks for fifteen protocols behind one call.

    sec.brute.run("ssh", "192.168.1.10", user="root", wordlist="pass.txt")

Every protocol module only supplies "try this one username/password pair"; the
loop, the timing and the three-state decision live in base.brute. That is why
ssh and mysql answer with the same shape of Result, and why "no password found"
and "I could not talk to the service" never get confused.
"""

from __future__ import annotations

import inspect
import os
import time
from typing import Any

from .._guard import ProgrammingError, guard
from ..batch import Batch, _split_host_port, expand_targets, is_multi
from ..ledger import emit
from ..result import Result, Status
from .base import AuthFailed, NoAuth, brute  # noqa: F401
from .db import mongodb, mysql, postgres
from .http import http_basic, http_form
from .impacket_proto import ldap, mssql, smb
from .mail_ftp import ftp, imap, pop3, smtp
from .redis_telnet import redis, telnet
from .ssh import ssh

__all__ = [
    "ssh", "ftp", "smtp", "pop3", "imap", "telnet", "redis",
    "mysql", "postgres", "mongodb",
    "smb", "ldap", "mssql",
    "http_basic", "http_form", "run", "supported",
]

_PROTOCOLS = {
    "ssh": ssh,
    "ftp": ftp,
    "smtp": smtp,
    "pop3": pop3,
    "imap": imap,
    "telnet": telnet,
    "redis": redis,
    "mysql": mysql,
    "mariadb": mysql,
    "postgres": postgres,
    "postgresql": postgres,
    "mongodb": mongodb,
    "mongo": mongodb,
    "smb": smb,
    "ldap": ldap,
    "mssql": mssql,
    "http-basic": http_basic,
    "http-form": http_form,
}


def supported() -> list:
    """List the protocol names that brute.run accepts.

    Returns:
        A sorted list of strings, aliases included (so both "mysql" and
        "mariadb" appear, and so do "postgres" and "postgresql").

    Example:
        >>> "ssh" in sec.brute.supported()
        True
    """
    return sorted(_PROTOCOLS)


@guard("brute", target_index=1)
def run(protocol: str, host: str, **kwargs: Any) -> Result:
    """Run a credential check by protocol name, with the same options everywhere.

    Args:
        protocol: a name from sec.brute.supported(), e.g. "ssh", "mysql",
            "http-form". Case-insensitive.
        host: IP or hostname to test. For the http protocols this is a URL.
        **kwargs: passed straight to the protocol function - user, password,
            passwords, wordlist, port, timeout, delay, max_tries, workers and
            the protocol-specific ones (domain, dbname, auth_db, user_field...).

    Returns:
        The same Result the protocol function returns. r.found / r.empty /
        r.failed tell the three states apart; r.data holds the working
        credentials when r.found is true.

    Example:
        >>> r = sec.brute.run("ftp", "192.168.1.10", user="admin",
        ...                   wordlist="pass.txt")
        >>> if r.failed:
        ...     print(r.error, r.hint)

    Note:
        An unknown protocol name is a normal Result failure, not an exception,
        and the hint lists what is available. Only use this on hosts you own
        or are authorized to test.
    """
    name = str(protocol or "").lower()
    func = _PROTOCOLS.get(name)
    if func is None:
        return emit(Result(
            action="brute", target=str(host), status=Status.ERROR,
            error=f"unsupported protocol: {protocol}",
            hint="available: " + ", ".join(supported()),
        ))
    # The guard on this wrapper cannot see the protocol's real signature
    # (it has **kwargs), so a typo like wordlists= would come back as a
    # Result nobody prints. Check the target signature here and raise.
    try:
        inspect.signature(func).bind(host, **kwargs)
    except TypeError as exc:
        raise ProgrammingError(f"{name}: {exc}") from None

    if not is_multi(host):
        host_only, port = _split_host_port(host.strip())
        if port is not None and "port" not in kwargs:
            kwargs["port"] = port
        return func(host_only, **kwargs)

    # A list of hosts (or a file): same protocol, same candidates, one Result
    # per host. Each call records itself, so only the summary is added here.
    targets = expand_targets(host)
    explicit_batch = not isinstance(host, str) or os.path.isfile(host.strip())
    if len(targets) == 1 and not explicit_batch:
        # "10.0.0.1/32" is one host written the long way: answer with a Result,
        # the same rule every other target-taking function follows.
        host_only, port = _split_host_port(targets[0])
        if port is not None and "port" not in kwargs:
            kwargs["port"] = port
        return func(host_only, **kwargs)
    started = time.perf_counter()
    items = []
    for target in targets:
        host_only, port = _split_host_port(target)
        call_kwargs = dict(kwargs)
        if port is not None and "port" not in call_kwargs:
            call_kwargs["port"] = port
        items.append(func(host_only, **call_kwargs))
    batch = Batch(f"{name}.brute", items, started)
    emit(Result(
        action=f"{batch.action}.batch", target=f"{len(batch.items)} targets",
        status=batch.status, data={"targets": len(batch.items), **batch.counts},
        message=batch.summary(), engine="batch",
    ))
    return batch
