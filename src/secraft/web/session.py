"""A persistent HTTP session: cookies and headers survive between calls.

`sec.http.get` is one-shot, which is right for probing but wrong for anything
that needs a login. A Session keeps the cookie jar, so log in once and keep
using the authenticated connection:

    s = sec.web.session("http://192.168.1.10")
    s.post("/login", data={"user": "admin", "pass": "admin"})
    print(s.get("/admin").status_code)      # 200, because the cookie is there

Everything returns the same Result as the one-shot helpers, with the same
three states, so nothing new has to be learned.
"""

from __future__ import annotations

import time
from typing import Any, Optional

import requests

from .._guard import ProgrammingError, as_timeout, guard
from ..result import Result
from .http import DEFAULT_TIMEOUT, DEFAULT_UA, _fail, _from_response

__all__ = ["Session", "session"]


class Session:
    """A requests.Session with secraft's Result semantics."""

    def __init__(self, base_url: str = "", headers: Optional[dict] = None,
                 timeout: float = DEFAULT_TIMEOUT, verify: bool = False,
                 auth: Optional[tuple] = None):
        self.base_url = str(base_url or "").rstrip("/")
        # Validate here as well as per request: a bad default would otherwise
        # surface only on the first call, blamed on the wire.
        self.timeout = as_timeout(timeout, "timeout", DEFAULT_TIMEOUT)
        self.verify = verify
        self._http = requests.Session()
        self._http.headers.update({"User-Agent": DEFAULT_UA})
        if headers:
            self._http.headers.update(headers)
        if auth:
            self._http.auth = auth

    # ---------------------------------------------------------------- helpers
    def _url(self, url: str) -> str:
        url = str(url or "")
        if url.lower().startswith(("http://", "https://")):
            return url
        if url.startswith("//"):
            # Protocol-relative: keep the scheme, replace host and path.
            scheme = "https" if self.base_url.lower().startswith("https") \
                else "http"
            return f"{scheme}:{url}"
        if not self.base_url:
            return url
        return f"{self.base_url}/{url.lstrip('/')}"

    @property
    def cookies(self) -> dict:
        """Current cookie jar as a plain dict."""
        return {c.name: c.value for c in self._http.cookies}

    @property
    def headers(self) -> dict:
        return dict(self._http.headers)

    def set_cookie(self, name: str, value: str) -> None:
        """Add a cookie without a server round trip (e.g. a stolen token)."""
        self._http.cookies.set(name, value)

    def clear_cookies(self) -> None:
        self._http.cookies.clear()

    # ---------------------------------------------------------------- requests
    @guard("http.session", target_index=2)
    def request(self, method: str, url: str, **kwargs: Any) -> Result:
        """Send one request through this session.

        Args:
            method: HTTP method.
            url: absolute, or relative to base_url.
            **kwargs: identical to sec.http.request (headers, params, data,
                json, cookies, allow_redirects, ...). ``timeout`` and
                ``verify`` default to the session's values.

        Returns:
            A Result, exactly like sec.http.request.
        """
        started = time.perf_counter()
        action = str(method).upper()
        full = self._url(url)
        timeout = as_timeout(kwargs.pop("timeout", None), "timeout",
                             self.timeout)
        verify = kwargs.pop("verify", self.verify)
        try:
            resp = self._http.request(method=action, url=full, timeout=timeout,
                                      verify=verify, **kwargs)
        except requests.exceptions.RequestException as exc:
            return _fail(action, full, exc, started)
        except TypeError as exc:
            if "unexpected keyword argument" in str(exc):
                raise ProgrammingError(
                    f"sec.web.session.request: {exc}") from None
            raise
        return _from_response(resp, action, full, started,
                              {"timeout": timeout, "verify": verify,
                               "session": True})

    def get(self, url: str, **kwargs: Any) -> Result:
        """GET through this session."""
        return self.request("GET", url, **kwargs)

    def post(self, url: str, data: Any = None, json: Any = None,
             **kwargs: Any) -> Result:
        """POST through this session."""
        if data is not None:
            kwargs["data"] = data
        if json is not None:
            kwargs["json"] = json
        return self.request("POST", url, **kwargs)

    def put(self, url: str, data: Any = None, **kwargs: Any) -> Result:
        if data is not None:
            kwargs["data"] = data
        return self.request("PUT", url, **kwargs)

    def delete(self, url: str, **kwargs: Any) -> Result:
        return self.request("DELETE", url, **kwargs)

    def head(self, url: str, **kwargs: Any) -> Result:
        return self.request("HEAD", url, **kwargs)

    # ---------------------------------------------------------------- lifecycle
    def close(self) -> None:
        """Release the connection pool. Safe to call more than once."""
        try:
            self._http.close()
        except Exception:  # noqa: BLE001
            pass

    def __enter__(self) -> "Session":
        return self

    def __exit__(self, *exc_info: Any) -> None:
        self.close()

    def __repr__(self) -> str:
        return f"Session(base_url={self.base_url!r}, cookies={len(self.cookies)})"


def session(base_url: str = "", **kwargs: Any) -> Session:
    """Create a persistent session.

    Args:
        base_url: prefix for relative URLs, e.g. "http://192.168.1.10".
        **kwargs: headers, timeout, verify, auth.

    Returns:
        A Session, usable directly or as a context manager.

    Example:
        >>> with sec.web.session("http://192.168.1.10") as s:
        ...     s.post("/login", data={"user": "admin", "pass": "admin"})
        ...     print(s.get("/admin").status_code)
        200
    """
    return Session(base_url, **kwargs)
