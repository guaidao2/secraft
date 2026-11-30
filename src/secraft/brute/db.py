"""MySQL, PostgreSQL and MongoDB weak credentials.

Each one goes through the official-style driver (pymysql / psycopg2 / pymongo)
rather than a hand-written protocol implementation: a subtle mistake in the
wire format produces false negatives, and a tool that quietly lies is worse
than a tool that is missing.
"""

from __future__ import annotations

from typing import Iterable, Optional

from .._guard import as_int, as_port, as_timeout, guard
from ..batch import multi_target
from ..ledger import emit
from ..result import Result, Status
from ._helper import load_credentials
from .base import DEFAULT_WORKERS, AuthFailed, brute, validate_params

__all__ = ["mysql", "postgres", "mongodb"]


@multi_target
@guard("mysql.brute", target_index=0)
def mysql(host: str, port: int = 3306, user="root",
          password: Optional[str] = None, wordlist: Optional[str] = None,
          passwords: Optional[Iterable[str]] = None, timeout: float = 5.0,
          delay: float = 0.0, max_tries: Optional[int] = None,
          workers: int = DEFAULT_WORKERS):
    """Try username/password pairs against MySQL or MariaDB.

    Args:
        host: IP or hostname of the database server.
        port: database port, default 3306.
        user: one username, or a list of them. Default "root".
        password: a single candidate password.
        wordlist: path to a wordlist file, one candidate per line.
        passwords: an iterable of candidates; wins over password/wordlist.
        timeout: seconds per connection attempt, default 5.
        delay: minimum seconds between attempt starts, globally. Default 0.
        max_tries: stop after this many attempts; None means try every pair.
        workers: parallel attempts, default 16.

    Returns:
        A Result. r.found means a pair worked (r.data holds user/password),
        r.empty means every pair was rejected, r.failed means the attempt
        never happened - for example the server speaks an auth plugin this
        client does not support (MySQL 8 caching_sha2_password, error 1251).

    Example:
        >>> r = sec.mysql("192.168.1.10", user="root", password="123456")
        >>> print(r)

    Note:
        Only use this on hosts you own or are authorized to test. Repeated
        failures are visible in the server log.
    """
    import pymysql

    port = as_port(port)
    timeout = as_timeout(timeout, "timeout", 5.0)
    users, pwds = load_credentials(user, password, wordlist, passwords)
    budget = max(1, int(timeout))

    # 1045 access denied / 1698 "no privileges for the local user" both mean
    # "this pair is wrong"; 1251 is an environment problem, not a bad password.
    _denied = (1045, 1698)

    def attempt(username: str, pwd: str) -> bool:
        try:
            conn = pymysql.connect(
                host=host, port=port, user=username, password=pwd,
                connect_timeout=budget, read_timeout=budget,
                write_timeout=budget, charset="utf8mb4",
            )
            conn.close()
            return True
        except pymysql.err.OperationalError as exc:
            code = exc.args[0] if exc.args else 0
            if code == 1251:
                raise OSError(
                    "the server requires an auth plugin this client does not "
                    "support (1251), usually MySQL 8 caching_sha2_password"
                ) from None
            if code in _denied:
                raise AuthFailed() from None
            raise

    return brute("mysql.brute", "mysql", host, port, users, pwds, attempt,
                 timeout, delay, max_tries, workers=workers)


@multi_target
@guard("postgres.brute", target_index=0)
def postgres(host: str, port: int = 5432, user="postgres",
             password: Optional[str] = None, wordlist: Optional[str] = None,
             passwords: Optional[Iterable[str]] = None,
             dbname: str = "postgres", timeout: float = 5.0,
             delay: float = 0.0, max_tries: Optional[int] = None,
             workers: int = DEFAULT_WORKERS):
    """Try username/password pairs against PostgreSQL.

    Args:
        host: IP or hostname of the database server.
        port: database port, default 5432.
        user: one username, or a list of them. Default "postgres".
        password: a single candidate password.
        wordlist: path to a wordlist file, one candidate per line.
        passwords: an iterable of candidates; wins over password/wordlist.
        dbname: database to connect to, default "postgres". Every default
            install has it, so it is the safest choice for a connectivity test.
        timeout: seconds per connection attempt, default 5.
        delay: minimum seconds between attempt starts, globally. Default 0.
        max_tries: stop after this many attempts; None means try every pair.
        workers: parallel attempts, default 16.

    Returns:
        A Result. r.found means a pair worked, r.empty means all were
        rejected, r.failed means nothing was really attempted (host down,
        timeout, unexpected server error).

    Example:
        >>> r = sec.postgres("192.168.1.10", user="postgres", password="postgres")
        >>> print(r)

    Note:
        Only use this on hosts you own or are authorized to test.
    """
    import psycopg2

    port = as_port(port)
    timeout = as_timeout(timeout, "timeout", 5.0)
    users, pwds = load_credentials(user, password, wordlist, passwords)
    budget = max(1, int(timeout))

    _denied_words = (
        "authentication failed", "password authentication failed",
        "no password supplied", "invalid password",
    )

    def attempt(username: str, pwd: str) -> bool:
        try:
            conn = psycopg2.connect(
                host=host, port=port, user=username, password=pwd,
                dbname=dbname, connect_timeout=budget,
            )
            conn.close()
            return True
        except psycopg2.OperationalError as exc:
            message = str(exc).lower()
            if any(word in message for word in _denied_words):
                raise AuthFailed() from None
            raise

    return brute("postgres.brute", "postgresql", host, port, users, pwds,
                 attempt, timeout, delay, max_tries, workers=workers)


@multi_target
@guard("mongodb.brute", target_index=0)
def mongodb(host: str, port: int = 27017, user="admin",
            password: Optional[str] = None, wordlist: Optional[str] = None,
            passwords: Optional[Iterable[str]] = None,
            auth_db: str = "admin", timeout: float = 5.0,
            delay: float = 0.0, max_tries: Optional[int] = None,
            workers: int = DEFAULT_WORKERS):
    """Try username/password pairs against MongoDB.

    Args:
        host: IP or hostname of the database server.
        port: database port, default 27017.
        user: one username, or a list of them. Default "admin".
        password: a single candidate password.
        wordlist: path to a wordlist file, one candidate per line.
        passwords: an iterable of candidates; wins over password/wordlist.
        auth_db: the database the user is defined in, default "admin". Most
            installs keep accounts there.
        timeout: seconds per connection attempt, default 5.
        delay: minimum seconds between attempt starts, globally. Default 0.
        max_tries: stop after this many attempts; None means try every pair.
        workers: parallel attempts, default 16.

    Returns:
        A Result. r.found means a pair worked, r.empty means all were
        rejected, r.failed means nothing was really attempted.

    Example:
        >>> r = sec.mongodb("192.168.1.10", user="admin", password="admin")
        >>> print(r)

    Note:
        A server with authentication disabled is detected up front by asking
        for a privileged command (listDatabases), not by ``ping`` -- ping is
        allowed anonymously even when auth is enabled. Only a successful
        privileged command is reported as unauthenticated access.
        Only use this on hosts you own or are authorized to test.
    """
    import pymongo
    from pymongo.errors import OperationFailure

    port = as_port(port)
    timeout = as_timeout(timeout, "timeout", 5.0)
    max_tries, delay, workers = validate_params(max_tries, delay, workers)
    users, pwds = load_credentials(user, password, wordlist, passwords)
    budget = max(1, int(timeout * 1000))

    # Probe without credentials using a command that actually needs a
    # privilege. "ping" is not one: MongoDB answers it anonymously even with
    # authorization enabled, so using it would flag every hardened server as
    # unauthenticated and skip the credential loop entirely.
    try:
        probe = pymongo.MongoClient(
            host=host, port=port, serverSelectionTimeoutMS=budget,
            connectTimeoutMS=budget, socketTimeoutMS=budget,
        )
        try:
            probe.admin.command("listDatabases")
            return emit(Result(
                action="mongodb.brute", target=f"{host}:{port}",
                status=Status.OK,
                data=[{"host": host, "port": port, "protocol": "mongodb",
                       "user": "", "password": ""}],
                message="target requires no authentication "
                        "(unauthenticated access)",
                reason="a connection without credentials was allowed to "
                       "run listDatabases",
                engine="mongodb", params={"workers": workers},
            ))
        except OperationFailure:
            pass  # auth is enforced, continue with the credential loop
        finally:
            probe.close()
    except Exception as exc:  # noqa: BLE001 - driver error types vary
        return emit(Result(
            action="mongodb.brute", target=f"{host}:{port}",
            status=Status.ERROR,
            error=f"cannot reach the server: {type(exc).__name__}: {exc}",
            engine="mongodb",
        ))

    def attempt(username: str, pwd: str) -> bool:
        client = pymongo.MongoClient(
            host=host, port=port, username=username, password=pwd,
            authSource=auth_db, serverSelectionTimeoutMS=budget,
            connectTimeoutMS=budget, socketTimeoutMS=budget,
        )
        try:
            # ping proves nothing: MongoDB answers it anonymously even with
            # authorization enabled, so it would report every password as a
            # hit. connectionStatus tells us whether a user is actually
            # authenticated, and needs no special privilege.
            status = client.admin.command("connectionStatus")
            auth_info = (status or {}).get("authInfo") or {}
            if auth_info.get("authenticatedUsers"):
                return True
            raise AuthFailed()
        except OperationFailure as exc:
            # code 18 = Authentication failed, 11 = UserNotFound
            if getattr(exc, "code", None) in (18, 11):
                raise AuthFailed() from None
            raise
        finally:
            client.close()

    return brute("mongodb.brute", "mongodb", host, port, users, pwds,
                 attempt, timeout, delay, max_tries, workers=workers)
