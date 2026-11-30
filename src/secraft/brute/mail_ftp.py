"""FTP, SMTP, POP3 and IMAP weak credentials, using the standard library.

These four protocols are old and text-based, so ftplib / smtplib / poplib /
imaplib already speak them correctly. Re-implementing them would only add ways
to get the parsing wrong.
"""

from __future__ import annotations

import ftplib
import imaplib
import poplib
import smtplib
from typing import Iterable, Optional

from .._guard import as_port, as_timeout, guard
from ..batch import multi_target
from ._helper import load_credentials
from .base import DEFAULT_WORKERS, AuthFailed, brute

__all__ = ["ftp", "smtp", "pop3", "imap"]


@multi_target
@guard("ftp.brute", target_index=0)
def ftp(host: str, port: int = 21, user="anonymous",
        password: Optional[str] = None, wordlist: Optional[str] = None,
        passwords: Optional[Iterable[str]] = None, timeout: float = 5.0,
        delay: float = 0.0, max_tries: Optional[int] = None,
        workers: int = DEFAULT_WORKERS):
    """Try username/password pairs against an FTP server.

    Args:
        host: IP or hostname of the FTP server.
        port: FTP port, default 21.
        user: one username, or a list of them. Default "anonymous".
        password: a single candidate password.
        wordlist: path to a wordlist file, one candidate per line.
        passwords: an iterable of candidates; wins over password/wordlist.
        timeout: seconds per connection attempt, default 5.
        delay: minimum seconds between attempt starts, globally. Default 0.
        max_tries: stop after this many attempts; None means try every pair.
        workers: parallel attempts, default 16.

    Returns:
        A Result. r.found means a pair was accepted (r.data holds it), r.empty
        means every pair was rejected, r.failed means the connection itself
        did not happen.

    Example:
        >>> r = sec.ftp("192.168.1.10", user="anonymous", password="a@b.c")
        >>> print(r)

    Note:
        With no password source at all, the single candidate "anonymous" is
        tried, which covers the common anonymous-FTP case. Only use this on
        hosts you own or are authorized to test.
    """
    port = as_port(port)
    timeout = as_timeout(timeout, "timeout", 5.0)
    users, pwds = load_credentials(user, password, wordlist, passwords)
    if not pwds and password is None and wordlist is None and passwords is None:
        pwds = ["anonymous"]

    def attempt(username: str, pwd: str) -> bool:
        client = ftplib.FTP()
        try:
            client.connect(host, port, timeout=timeout)
            client.login(username, pwd)
            return True
        except ftplib.error_perm:
            raise AuthFailed() from None
        finally:
            try:
                client.close()
            except Exception:  # noqa: BLE001
                pass

    return brute("ftp.brute", "ftp", host, port, users, pwds, attempt,
                 timeout, delay, max_tries, workers=workers)


@multi_target
@guard("smtp.brute", target_index=0)
def smtp(host: str, port: int = 25, user="admin",
         password: Optional[str] = None, wordlist: Optional[str] = None,
         passwords: Optional[Iterable[str]] = None, timeout: float = 5.0,
         delay: float = 0.0, max_tries: Optional[int] = None,
        workers: int = DEFAULT_WORKERS):
    """Try username/password pairs against an SMTP submission / AUTH service.

    Args:
        host: IP or hostname of the mail server.
        port: SMTP port. 25 is plain text, 465 is implicit TLS, 587 starts
            plain and upgrades with STARTTLS before authenticating.
        user: one username, or a list of them. Default "admin".
        password: a single candidate password.
        wordlist: path to a wordlist file, one candidate per line.
        passwords: an iterable of candidates; wins over password/wordlist.
        timeout: seconds per connection attempt, default 5.
        delay: minimum seconds between attempt starts, globally. Default 0.
        max_tries: stop after this many attempts; None means try every pair.
        workers: parallel attempts, default 16.

    Returns:
        A Result. r.found means the server accepted the pair, r.empty means it
        rejected all of them (or does not offer AUTH at all - check r.reason),
        r.failed means the connection or the TLS upgrade failed.

    Example:
        >>> r = sec.smtp("192.168.1.10", port=587, user="admin",
        ...              wordlist="pass.txt")
        >>> print(r)

    Note:
        The TLS upgrade is not verified against a CA, so this works on lab
        targets with self-signed certificates. Only use it on hosts you own or
        are authorized to test.
    """
    port = as_port(port)
    timeout = as_timeout(timeout, "timeout", 5.0)
    users, pwds = load_credentials(user, password, wordlist, passwords)

    def _connect():
        if port == 465:
            return smtplib.SMTP_SSL(host, port, timeout=timeout)
        client = smtplib.SMTP(host, port, timeout=timeout)
        client.ehlo_or_helo_if_needed()
        if port == 587:
            client.starttls()
            client.ehlo()
        return client

    def attempt(username: str, pwd: str) -> bool:
        client = _connect()
        try:
            client.login(username, pwd)
            return True
        except smtplib.SMTPAuthenticationError:
            raise AuthFailed() from None
        finally:
            try:
                client.quit()
            except Exception:  # noqa: BLE001
                pass

    return brute("smtp.brute", "smtp", host, port, users, pwds, attempt,
                 timeout, delay, max_tries, workers=workers)


@multi_target
@guard("pop3.brute", target_index=0)
def pop3(host: str, port: int = 110, user="admin",
         password: Optional[str] = None, wordlist: Optional[str] = None,
         passwords: Optional[Iterable[str]] = None, timeout: float = 5.0,
         delay: float = 0.0, max_tries: Optional[int] = None,
        workers: int = DEFAULT_WORKERS):
    """Try username/password pairs against a POP3 server.

    Args:
        host: IP or hostname of the mail server.
        port: POP3 port, default 110. This is plain text, not POP3S on 995.
        user: one username, or a list of them. Default "admin".
        password: a single candidate password.
        wordlist: path to a wordlist file, one candidate per line.
        passwords: an iterable of candidates; wins over password/wordlist.
        timeout: seconds per connection attempt, default 5.
        delay: minimum seconds between attempt starts, globally. Default 0.
        max_tries: stop after this many attempts; None means try every pair.
        workers: parallel attempts, default 16.

    Returns:
        A Result. r.found means the pair was accepted, r.empty means every
        pair was rejected, r.failed means the connection did not happen.

    Example:
        >>> r = sec.pop3("192.168.1.10", user="admin", passwords=["admin"])
        >>> print(r)

    Note:
        Only use this on hosts you own or are authorized to test.
    """
    port = as_port(port)
    timeout = as_timeout(timeout, "timeout", 5.0)
    users, pwds = load_credentials(user, password, wordlist, passwords)

    def attempt(username: str, pwd: str) -> bool:
        client = poplib.POP3(host, port, timeout=timeout)
        try:
            client.user(username)
            client.pass_(pwd)
            return True
        except poplib.error_proto:
            raise AuthFailed() from None
        finally:
            try:
                client.quit()
            except Exception:  # noqa: BLE001
                pass

    return brute("pop3.brute", "pop3", host, port, users, pwds, attempt,
                 timeout, delay, max_tries, workers=workers)


@multi_target
@guard("imap.brute", target_index=0)
def imap(host: str, port: int = 143, user="admin",
         password: Optional[str] = None, wordlist: Optional[str] = None,
         passwords: Optional[Iterable[str]] = None, timeout: float = 5.0,
         delay: float = 0.0, max_tries: Optional[int] = None,
        workers: int = DEFAULT_WORKERS):
    """Try username/password pairs against an IMAP server.

    Args:
        host: IP or hostname of the mail server.
        port: IMAP port, default 143. This is plain text and will not speak
            to an IMAPS-only server on 993.
        user: one username, or a list of them. Default "admin".
        password: a single candidate password.
        wordlist: path to a wordlist file, one candidate per line.
        passwords: an iterable of candidates; wins over password/wordlist.
        timeout: seconds per connection attempt, default 5.
        delay: minimum seconds between attempt starts, globally. Default 0.
        max_tries: stop after this many attempts; None means try every pair.
        workers: parallel attempts, default 16.

    Returns:
        A Result. r.found means the pair was accepted, r.empty means every
        pair was rejected, r.failed means the connection did not happen.

    Example:
        >>> r = sec.imap("192.168.1.10", port=143, user="admin",
        ...              passwords=["admin", "123456"])
        >>> print(r)

    Note:
        Only use this on hosts you own or are authorized to test.
    """
    port = as_port(port)
    timeout = as_timeout(timeout, "timeout", 5.0)
    users, pwds = load_credentials(user, password, wordlist, passwords)

    def attempt(username: str, pwd: str) -> bool:
        client = imaplib.IMAP4(host, port, timeout=timeout)
        try:
            client.login(username, pwd)
            return True
        except imaplib.IMAP4.error:
            raise AuthFailed() from None
        finally:
            try:
                client.shutdown()
            except Exception:  # noqa: BLE001
                pass

    return brute("imap.brute", "imap", host, port, users, pwds, attempt,
                 timeout, delay, max_tries, workers=workers)
