"""http_basic / http_form —— the two common shapes of web login."""

from __future__ import annotations

import time
from typing import Iterable, Optional

import requests

from .._guard import as_delay, as_int, as_timeout, guard
from ..batch import multi_target
from ..ledger import emit
from ..result import Result, Status
from ._helper import load_credentials
from .base import DEFAULT_WORKERS, AuthFailed, brute, validate_params

__all__ = ["http_basic", "http_form"]

# Chinese and English phrases found on failed-login pages.
_FAIL_WORDS = (
    "密码错误", "用户名或密码", "登录失败", "认证失败", "无效的密码",
    "incorrect", "invalid password", "login failed", "authentication failed",
    "bad credentials", "wrong password",
)


@multi_target
@guard("http_basic", target_index=0)
def http_basic(url: str, user="admin", password: Optional[str] = None,
               wordlist: Optional[str] = None,
               passwords: Optional[Iterable[str]] = None,
               timeout: float = 8.0, delay: float = 0.0,
               max_tries: Optional[int] = None,
               workers: int = DEFAULT_WORKERS):
    """Try username/password pairs against an HTTP Basic auth endpoint.

    Args:
        url: the protected URL, with http:// or https://.
        user: one username, or a list of them. Default "admin".
        password: a single candidate password.
        wordlist: path to a wordlist file, one candidate per line.
        passwords: an iterable of candidates; wins over password/wordlist.
        timeout: seconds per request, default 8.
        delay: minimum seconds between attempt starts, globally. Default 0.
        max_tries: stop after this many attempts; None means try every pair.
        workers: parallel attempts, default 16.

    Returns:
        A Result. r.found with a password means the pair was accepted;
        r.found with an empty password means the endpoint answered without
        asking for credentials at all (unauthenticated access). r.empty means
        every pair was rejected with 401/403. r.failed means the probe or the
        requests failed - the URL is wrong, the server is down, or it answers
        a redirect instead of an auth challenge.

    Example:
        >>> r = sec.http_basic("http://192.168.1.10/admin/",
        ...                    user="admin", wordlist="pass.txt")
        >>> print(r)

    Note:
        One credential-free request runs first: a 2xx there means Basic auth
        is not protecting this URL, and only a 401 starts the loop. A 3xx is
        treated as "did not get in", because a redirect to a login page is
        what a failed login usually looks like. Only use this on hosts you own
        or are authorized to test.
    """
    timeout = as_timeout(timeout, "timeout", 8.0)
    # Validate before probing, otherwise max_tries/delay/workers would be
    # skipped by any early return below.
    max_tries, delay, workers = validate_params(max_tries, delay, workers)
    users, pwds = load_credentials(user, password, wordlist, passwords)
    action = "http_basic"

    if not pwds:
        return emit(Result(
            action=action, target=url, status=Status.ERROR,
            error="no candidate password available",
            hint="pass password=, passwords=[...] or wordlist='path'",
            engine="http", elapsed=0.0,
        ))

    try:
        probe = requests.get(url, timeout=timeout, verify=False,
                             allow_redirects=False)
    except requests.exceptions.RequestException as exc:
        return emit(Result(
            action=action, target=url, status=Status.ERROR,
            error=f"probe request failed: {type(exc).__name__}: {exc}",
            hint="make sure the URL opens", engine="http",
        ))

    if 200 <= probe.status_code < 300:
        return emit(Result(
            action=action, target=url, status=Status.OK,
            data=[{"url": url, "protocol": "http", "user": "", "password": ""}],
            message="target does not use Basic auth; it is reachable "
                    "without credentials (unauthenticated access)",
            reason="a request without credentials returned "
                   f"HTTP {probe.status_code}", engine="http",
        ))
    if probe.status_code >= 500 or probe.status_code == 404:
        return emit(Result(
            action=action, target=url, status=Status.ERROR,
            error=f"probe request returned HTTP {probe.status_code}",
            hint="wrong URL, or the server is broken; this is not an auth issue",
            engine="http",
        ))

    def attempt(username: str, pwd: str) -> bool:
        try:
            resp = requests.get(url, auth=(username, pwd), timeout=timeout,
                                verify=False, allow_redirects=False)
        except requests.exceptions.ConnectionError as exc:
            raise OSError(str(exc)) from None
        if resp.status_code in (401, 403):
            raise AuthFailed()
        if resp.status_code >= 500:
            raise OSError(f"server returned HTTP {resp.status_code}")
        if 300 <= resp.status_code < 400:
            raise AuthFailed()  # redirected to a login page: didn't get in
        if 200 <= resp.status_code < 300:
            return True
        raise OSError(f"unexpected HTTP {resp.status_code}")

    return brute(action, "http", url, 0, users, pwds, attempt, timeout,
                 delay, max_tries, workers=workers)


@multi_target
@guard("http_form", target_index=0)
def http_form(url: str, user="admin", password: Optional[str] = None,
              wordlist: Optional[str] = None,
              passwords: Optional[Iterable[str]] = None,
              user_field: str = "username", pass_field: str = "password",
              extra: Optional[dict] = None, timeout: float = 8.0,
              delay: float = 0.0, max_tries: Optional[int] = None,
              workers: int = DEFAULT_WORKERS):
    """Try username/password pairs against a web login form.

    Args:
        url: the form's POST target (the action attribute), not the page you
            see in the browser.
        user: one username, or a list of them. Default "admin".
        password: a single candidate password.
        wordlist: path to a wordlist file, one candidate per line.
        passwords: an iterable of candidates; wins over password/wordlist.
        user_field: the form field name for the username, default "username".
        pass_field: the form field name for the password, default "password".
        extra: additional fixed fields the form needs, e.g. a CSRF token or
            a "submit" value. A dict.
        timeout: seconds per request, default 8.
        delay: minimum seconds between attempt starts, globally. Default 0.
        max_tries: stop after this many attempts; None means try every pair.
        workers: parallel attempts, default 16.

    Returns:
        A Result. r.found means one attempt was judged a login; r.empty means
        every attempt looked like a failure; r.failed means no attempt could
        be made (URL unreachable, server error, no password supplied).

    Example:
        >>> r = sec.http_form("http://192.168.1.10/login.php",
        ...                   user="admin", wordlist="pass.txt",
        ...                   extra={"csrf": "abc123"})
        >>> print(r)

    Note:
        This is a heuristic, because web login forms have no standard. One
        deliberately wrong login becomes the baseline; a later response counts
        as a hit when the status code, the body length (over 50 bytes) or the
        final URL changed and the page has no known failure phrase. Sites
        that render "welcome" on the same URL with the same length, or that
        always redirect, will fool it either way. Confirm by hand.
    """
    timeout = as_timeout(timeout, "timeout", 8.0)
    max_tries, delay, workers = validate_params(max_tries, delay, workers)
    users, pwds = load_credentials(user, password, wordlist, passwords)
    action = "http_form"
    extra_data = dict(extra or {})

    if not pwds:
        return emit(Result(
            action=action, target=url, status=Status.ERROR,
            error="no candidate password available",
            hint="pass password=, passwords=[...] or wordlist='path'",
            engine="http-form", elapsed=0.0,
        ))

    def _post(username: str, pwd: str) -> requests.Response:
        data = dict(extra_data)
        data[user_field] = username
        data[pass_field] = pwd
        return requests.post(url, data=data, timeout=timeout, verify=False,
                             allow_redirects=True)

    try:
        probe = _post(f"__secraft_{int(time.time())}__", "__nope__")
    except requests.exceptions.RequestException as exc:
        return emit(Result(
            action=action, target=url, status=Status.ERROR,
            error=f"probe request failed: {type(exc).__name__}: {exc}",
            hint="make sure the URL opens", engine="http-form",
        ))
    if probe.status_code >= 500 or probe.status_code == 404:
        return emit(Result(
            action=action, target=url, status=Status.ERROR,
            error=f"probe request returned HTTP {probe.status_code}",
            hint="wrong URL, or the server is broken; this is not an auth issue",
            engine="http-form",
        ))

    baseline = {"status": probe.status_code, "length": len(probe.content),
                "url": probe.url, "set": True}

    def attempt(username: str, pwd: str) -> bool:
        try:
            resp = _post(username, pwd)
        except requests.exceptions.ConnectionError as exc:
            raise OSError(str(exc)) from None

        if any(word in resp.text.lower() for word in _FAIL_WORDS):
            raise AuthFailed()

        changed = (
            resp.status_code != baseline["status"]
            or abs(len(resp.content) - baseline["length"]) > 50
            or resp.url != baseline["url"]
        )
        if changed:
            return True
        raise AuthFailed()

    return brute(action, "http-form", url, 0, users, pwds, attempt, timeout,
                 delay, max_tries, workers=workers)
