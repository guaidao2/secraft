"""http —— a scenario wrapper around requests.

It only does three things: fill in sane defaults, return one Result, and turn
errors into something a human can act on. Need the real thing? r.raw is the
requests.Response.
"""

from __future__ import annotations

import re
import time
from typing import Any, Optional

import requests

from .._guard import ProgrammingError, as_timeout, guard
from ..ledger import emit
from ..result import Result, Status

__all__ = ["request", "get", "post", "DEFAULT_UA"]

DEFAULT_UA = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/120.0 Safari/537.36"
)
DEFAULT_TIMEOUT = 10.0

try:  # self-signed certs are normal on lab targets; silence only our own warning
    from urllib3.exceptions import InsecureRequestWarning

    requests.packages.urllib3.disable_warnings(InsecureRequestWarning)  # type: ignore[attr-defined]
except Exception:  # noqa: BLE001
    pass


def _title(html: str) -> str:
    if not html:
        return ""
    match = re.search(r"<title[^>]*>(.*?)</title>", html, re.IGNORECASE | re.DOTALL)
    if not match:
        return ""
    return re.sub(r"\s+", " ", match.group(1)).strip()[:80]


def _fail(action: str, target: str, exc: Exception, started: float) -> Result:
    """Translate requests exceptions into advice the user can follow."""
    name = type(exc).__name__
    message = str(exc)
    hint = ""
    if isinstance(exc, requests.exceptions.MissingSchema):
        message = f"URL is missing a scheme: {target}"
        hint = "add http:// or https://"
    elif isinstance(exc, requests.exceptions.InvalidURL):
        message = f"malformed URL: {target}"
    elif isinstance(exc, requests.exceptions.SSLError):
        message = "TLS handshake failed"
        hint = "if the certificate is self-signed, verify=False (already the default)"
    elif isinstance(exc, requests.exceptions.ConnectTimeout):
        message = "connect timed out"
        hint = "the target may not answer; raise timeout or check the port"
    elif isinstance(exc, requests.exceptions.ReadTimeout):
        message = "read timed out: connected but no data came back"
        hint = "raise timeout"
    elif isinstance(exc, requests.exceptions.ConnectionError):
        message = "cannot reach the target"
        hint = "check the address, port and network; don't use port 80 for HTTPS"
    return emit(Result(
        action=action, target=target, status=Status.ERROR,
        error=f"{message} ({name})", hint=hint,
        elapsed=time.perf_counter() - started,
    ))


def _from_response(resp: requests.Response, action: str, url: str,
                   started: float, params: Optional[dict] = None) -> Result:
    """Turn a requests.Response into the library's Result.

    Shared by sec.http and sec.web.session so both report identically.
    """
    body = resp.text or ""
    data = {
        "status": resp.status_code,
        "url": resp.url,
        "length": len(resp.content),
        "server": resp.headers.get("Server", ""),
        "title": _title(body),
    }
    message = f"HTTP {resp.status_code}"
    if data["title"]:
        message += f" · {data['title']}"
    if not (200 <= resp.status_code < 400):
        message += " (not 2xx/3xx, but the request itself went through)"
    return emit(Result(
        action=action, target=url, status=Status.OK, data=data, raw=resp,
        message=message, engine="requests",
        elapsed=time.perf_counter() - started, params=params or {},
    ))


@guard("http", target_index=1)
def request(method: str, url: str, timeout: float = DEFAULT_TIMEOUT,
            headers: Optional[dict] = None, verify: bool = False,
            allow_redirects: bool = True, **kwargs: Any) -> Result:
    """Send one HTTP request and return a Result.

    Args:
        method: HTTP method, e.g. "GET", "POST", "PUT". Case-insensitive.
        url: the full URL, including http:// or https://.
        timeout: seconds to wait, default 10.
        headers: extra request headers, merged over the default User-Agent.
        verify: check the TLS certificate. Default False, because lab targets
            and internal panels usually have self-signed certificates.
        allow_redirects: follow 3xx responses. Default True.
        **kwargs: passed straight to requests.request - data, json, params,
            cookies, auth, proxies, ...

    Returns:
        A Result. r.found means a response came back, whatever its status code
        (r.data has status, url, length, server, title; r.raw is the
        requests.Response). r.failed means the request never completed, and
        r.hint says what to change.

    Example:
        >>> r = sec.http.request("GET", "https://example.com")
        >>> r.status_code
        200
        >>> r.data["title"]
        'Example Domain'

    Note:
        A non-2xx status is still a completed request - check
        r.status_code rather than r.ok when you care about it.
    """
    started = time.perf_counter()
    action = str(method).upper()
    timeout = as_timeout(timeout, "timeout", DEFAULT_TIMEOUT)
    merged = {"User-Agent": DEFAULT_UA}
    if headers:
        merged.update(headers)

    try:
        resp = requests.request(
            method=action,
            url=url,
            headers=merged,
            timeout=timeout,
            verify=verify,
            allow_redirects=allow_redirects,
            **kwargs,
        )
    except requests.exceptions.RequestException as exc:
        return _fail(action, url, exc, started)
    except TypeError as exc:
        # **kwargs are forwarded to requests, so a typo like tiemout= is
        # reported by requests, not by our signature check. That is still a
        # bug in the caller's script: surface it instead of returning a
        # Result nobody prints.
        if "unexpected keyword argument" in str(exc):
            raise ProgrammingError(
                f"sec.http.request: {exc} (check the keyword spelling)") from None
        raise

    return _from_response(resp, action, url, started,
                          {"timeout": timeout, "verify": verify})


def get(url: str, **kwargs: Any) -> Result:
    """Send a GET request.

    Args:
        url: the full URL, including http:// or https://.
        **kwargs: everything sec.http.request accepts - timeout, headers,
            verify, allow_redirects, params, cookies, proxies.

    Returns:
        A Result with the response in r.data and the requests.Response in
        r.raw. r.text is the body, r.status_code the status.

    Example:
        >>> r = sec.http.get("https://example.com")
        >>> print(r.status_code, r.text[:40])
        200 <!doctype html><html><head><title...
    """
    return request("GET", url, **kwargs)


def post(url: str, data: Any = None, json: Any = None, **kwargs: Any) -> Result:
    """Send a POST request.

    Args:
        url: the full URL, including http:// or https://.
        data: form body (dict, list of pairs, or a pre-encoded string).
        json: JSON body; json.dumps is applied for you and the Content-Type
            header is set by requests.
        **kwargs: everything sec.http.request accepts - timeout, headers,
            verify, allow_redirects, cookies, proxies.

    Returns:
        A Result with the response in r.data and the requests.Response in
        r.raw. r.text is the body, r.status_code the status.

    Example:
        >>> r = sec.http.post("http://192.168.1.10/login",
        ...                   data={"username": "admin", "password": "admin"})
        >>> print(r.status_code)

    Note:
        A 200 does not mean the login worked: web login forms normally answer
        200 with an error message. Compare status, length and body text
        against a request with a deliberately wrong password.
    """
    if data is not None:
        kwargs["data"] = data
    if json is not None:
        kwargs["json"] = json
    return request("POST", url, **kwargs)
