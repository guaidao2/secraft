"""SMB, LDAP and MSSQL credential checks, via impacket.

impacket is pure Python, installs on Windows, and already implements these
three binary protocols (SMB, LDAP, TDS) under a permissive licence. Writing
them by hand would mostly create new ways to misread a status code.
"""

from __future__ import annotations

from typing import Iterable, Optional

from .._guard import as_port, as_timeout, guard
from ..batch import multi_target
from ..ledger import emit
from ..result import Result, Status
from ._helper import load_credentials, port_open
from .base import DEFAULT_WORKERS, AuthFailed, brute

__all__ = ["smb", "ldap", "mssql"]

# NTSTATUS values that mean "this pair of credentials is wrong" rather than
# "the connection or the request was wrong".
_SMB_BAD_CRED = {
    0xC000006D,  # STATUS_LOGON_FAILURE
    0xC000006A,  # STATUS_WRONG_PASSWORD
    0xC0000064,  # STATUS_NO_SUCH_USER
    0xC0000072,  # STATUS_ACCOUNT_DISABLED
    0xC0000234,  # STATUS_ACCOUNT_LOCKED_OUT
    0xC0000193,  # STATUS_ACCOUNT_EXPIRED
    0xC0000071,  # STATUS_PASSWORD_EXPIRED
}


@multi_target
@guard("smb.brute", target_index=0)
def smb(host: str, port: int = 445, user="administrator",
        password: Optional[str] = None, wordlist: Optional[str] = None,
        passwords: Optional[Iterable[str]] = None, domain: str = "",
        timeout: float = 5.0, delay: float = 0.0,
        max_tries: Optional[int] = None, workers: int = DEFAULT_WORKERS):
    """Try username/password pairs against SMB (Windows host or domain account).

    Args:
        host: IP or hostname of the SMB server.
        port: SMB port, default 445.
        user: one username, or a list of them. Default "administrator".
        password: a single candidate password.
        wordlist: path to a wordlist file, one candidate per line.
        passwords: an iterable of candidates; wins over password/wordlist.
        domain: Windows domain or workgroup. Empty means local account.
        timeout: seconds per connection attempt, default 5.
        delay: minimum seconds between attempt starts, globally. Default 0.
        max_tries: stop after this many attempts; None means try every pair.
        workers: parallel attempts, default 16.

    Returns:
        A Result. r.found means the login was accepted, r.empty means every
        pair was rejected, r.failed means the connection failed or the server
        answered with something that is not a credential verdict.

    Example:
        >>> r = sec.smb("192.168.1.10", user="administrator", domain="EXAMPLE",
        ...             wordlist="pass.txt")
        >>> print(r)

    Note:
        Account lockout policies apply. Only use this on hosts you own or are
        authorized to test.
    """
    from impacket.smbconnection import SMBConnection, SessionError

    port = as_port(port)
    timeout = as_timeout(timeout, "timeout", 5.0)
    users, pwds = load_credentials(user, password, wordlist, passwords)

    def attempt(username: str, pwd: str) -> bool:
        try:
            conn = SMBConnection(host, host, sess_port=port, timeout=timeout)
            try:
                conn.login(username, pwd, domain)
                return True
            finally:
                try:
                    conn.close()
                except Exception:  # noqa: BLE001
                    pass
        except SessionError as exc:
            code = exc.getErrorCode() if hasattr(exc, "getErrorCode") else None
            if code in _SMB_BAD_CRED:
                raise AuthFailed() from None
            message = str(exc).lower()
            if "logon failure" in message or "status_logon_failure" in message:
                raise AuthFailed() from None
            raise

    return brute("smb.brute", "smb", host, port, users, pwds, attempt,
                 timeout, delay, max_tries, workers=workers)


@multi_target
@guard("ldap.brute", target_index=0)
def ldap(host: str, port: int = 389, user="cn=admin,dc=example,dc=com",
         password: Optional[str] = None, wordlist: Optional[str] = None,
         passwords: Optional[Iterable[str]] = None, domain: str = "",
         timeout: float = 5.0, delay: float = 0.0,
         max_tries: Optional[int] = None, workers: int = DEFAULT_WORKERS):
    """Try LDAP simple-bind credentials.

    Args:
        host: IP or hostname of the LDAP server.
        port: LDAP port. Only 389 works: impacket's LDAP client opens port 389
            itself, so any other value returns a normal Result failure instead
            of silently doing the wrong thing.
        user: one bind DN, or a list of them. Default
            "cn=admin,dc=example,dc=com". A DN is expected, not a short name.
        password: a single candidate password.
        wordlist: path to a wordlist file, one candidate per line.
        passwords: an iterable of candidates; wins over password/wordlist.
        domain: passed through to the bind call; usually empty.
        timeout: seconds per connection attempt, default 5.
        delay: minimum seconds between attempt starts, globally. Default 0.
        max_tries: stop after this many attempts; None means try every pair.
        workers: parallel attempts, default 16.

    Returns:
        A Result. r.found means the bind succeeded, r.empty means every DN and
        password was rejected, r.failed means the connection failed, the port
        is unsupported, or the server returned a non-credential error.

    Example:
        >>> r = sec.ldap("192.168.1.10",
        ...              user="cn=admin,dc=example,dc=com", password="admin")
        >>> print(r)

    Note:
        For LDAPS (636) or the global catalog (3268), use a library such as
        ldap3. Only use this on hosts you own or are authorized to test.
    """
    port = as_port(port)
    timeout = as_timeout(timeout, "timeout", 5.0)
    users, pwds = load_credentials(user, password, wordlist, passwords)

    if port != 389:
        # Checked before the import so a missing impacket still gets this hint.
        return emit(Result(
            action="ldap.brute", target=f"{host}:{port}", status=Status.ERROR,
            error="impacket's LDAP client is hard-wired to port 389",
            hint="use 389; for 636/3268 you need another library (e.g. ldap3)",
            engine="ldap",
        ))

    from impacket.ldap.ldap import LDAPConnection, LDAPSessionError

    def attempt(username: str, pwd: str) -> bool:
        try:
            conn = LDAPConnection("ldap://x", dstIp=host)
            try:
                # LDAPConnection takes no timeout argument, so set it on the
                # socket it just opened; without this a silent peer hangs forever.
                sock = getattr(conn, "_socket", None)
                if sock is not None:
                    sock.settimeout(timeout)
                conn.login(username, pwd, domain,
                           authenticationChoice="simple")
                return True
            finally:
                try:
                    conn.close()
                except Exception:  # noqa: BLE001
                    pass
        except LDAPSessionError as exc:
            code = exc.getErrorCode() if hasattr(exc, "getErrorCode") else None
            message = str(exc).lower()
            if code == 49 or "invalidcredentials" in message:
                raise AuthFailed() from None
            raise

    return brute("ldap.brute", "ldap", host, port, users, pwds, attempt,
                 timeout, delay, max_tries, workers=workers,
                 precheck=lambda: port_open(host, port,
                                            timeout=min(timeout, 3.0)))


@multi_target
@guard("mssql.brute", target_index=0)
def mssql(host: str, port: int = 1433, user="sa",
          password: Optional[str] = None, wordlist: Optional[str] = None,
          passwords: Optional[Iterable[str]] = None, database: str = "master",
          timeout: float = 5.0, delay: float = 0.0,
          max_tries: Optional[int] = None, workers: int = DEFAULT_WORKERS):
    """Try username/password pairs against Microsoft SQL Server.

    Args:
        host: IP or hostname of the SQL Server instance.
        port: TDS port, default 1433.
        user: one username, or a list of them. Default "sa", the built-in
            administrator account.
        password: a single candidate password.
        wordlist: path to a wordlist file, one candidate per line.
        passwords: an iterable of candidates; wins over password/wordlist.
        database: database to log in to, default "master".
        timeout: seconds per connection attempt, default 5.
        delay: minimum seconds between attempt starts, globally. Default 0.
        max_tries: stop after this many attempts; None means try every pair.
        workers: parallel attempts, default 16.

    Returns:
        A Result. r.found means SQL authentication was accepted, r.empty means
        every pair was rejected, r.failed means the connection failed or the
        server returned an error that is not a credential verdict.

    Example:
        >>> r = sec.mssql("192.168.1.10", user="sa", wordlist="pass.txt")
        >>> print(r)

    Note:
        Only SQL authentication is exercised here; Windows integrated
        authentication is not attempted. Only use this on hosts you own or are
        authorized to test.
    """
    from impacket.tds import MSSQL

    port = as_port(port)
    timeout = as_timeout(timeout, "timeout", 5.0)
    users, pwds = load_credentials(user, password, wordlist, passwords)

    def attempt(username: str, pwd: str) -> bool:
        ms = MSSQL(host, port)
        try:
            ms.connect(timeout=timeout)
            ms.login(database, username, pwd)
            return True
        except Exception as exc:  # impacket raises different types on login failure
            message = str(exc).lower()
            if any(word in message for word in
                   ("login failed", "18456", "authentication failed")):
                raise AuthFailed() from None
            raise
        finally:
            try:
                ms.disconnect()
            except Exception:  # noqa: BLE001
                pass

    return brute("mssql.brute", "mssql", host, port, users, pwds, attempt,
                 timeout, delay, max_tries, workers=workers,
                 precheck=lambda: port_open(host, port,
                                            timeout=min(timeout, 3.0)))
