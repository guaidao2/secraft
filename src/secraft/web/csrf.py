"""Turn a captured request into an auto-submitting HTML form.

The point is the CSRF check everyone forgets: if this page, hosted anywhere,
makes the target perform an authenticated action, the endpoint has no CSRF
protection. The form is generated from the request you already captured, so
the fields are the real ones, not a guess.
"""

from __future__ import annotations

import html
from typing import Dict, List, Optional, Tuple
from urllib.parse import parse_qsl, urlsplit

from .._guard import guard
from ..ledger import emit
from ..result import Result, Status

__all__ = ["poc"]


def _parse_raw(raw: str) -> Tuple[str, str, str, Dict[str, str], str]:
    text = raw.replace("\r\n", "\n")
    if "\n\n" in text:
        head, body = text.split("\n\n", 1)
    else:
        head, body = text, ""
    lines = [line for line in head.split("\n") if line.strip()]
    if not lines:
        raise ValueError("the request is empty")
    parts = lines[0].split()
    if len(parts) < 2:
        raise ValueError("the first line must be 'METHOD path HTTP/1.1'")
    method, path = parts[0].upper(), parts[1]
    headers = {}
    for line in lines[1:]:
        if ":" in line:
            key, _, value = line.partition(":")
            headers[key.strip().lower()] = value.strip()
    return method, path, body, headers, text


@guard("csrf.poc")
def poc(raw_request: str, url: Optional[str] = None,
        auto_submit: bool = True) -> Result:
    """Build an HTML form that replays a captured request.

    Args:
        raw_request: the request as text, starting with "METHOD path HTTP/1.1"
            and containing a Host header (the same shape sec.raw accepts).
        url: override the target URL. Default: the Host header with the scheme
            taken from Origin/Referer when it says https, otherwise http.
        auto_submit: include a script that submits the form on load.

    Returns:
        A Result with data = {url, method, fields, html}. r.failed means the
        request could not be parsed. Nothing is sent: the HTML is for you (or
        a browser you control) to open against a target you own.

    Example:
        >>> r = sec.csrf.poc(raw)
        >>> open("csrf.html", "w").write(r.data["html"])
    """
    method, path, body, headers, _ = _parse_raw(raw_request)
    host = headers.get("host", "")
    if not url:
        if not host:
            raise ValueError("no Host header and no url= given")
        # Default to plain http: a lab target on :8080 usually has no TLS,
        # and a wrong scheme just produces a page that cannot load.
        scheme = "http"
        origin = headers.get("origin") or headers.get("referer") or ""
        if origin.lower().startswith("https://"):
            scheme = "https"
        url = f"{scheme}://{host}{path}"

    content_type = headers.get("content-type", "").lower()
    if "multipart/form-data" in content_type:
        raise ValueError(
            "the body is multipart; a plain form cannot reproduce it "
            "(write a fetch() PoC or rebuild the boundary yourself)")

    fields: List[Tuple[str, str]] = []
    if body.strip():
        if "json" in content_type:
            raise ValueError(
                "the body is JSON; a plain form cannot reproduce it "
                "(the endpoint needs a fetch() PoC instead)")
        fields = parse_qsl(body, keep_blank_values=True)

    action = urlsplit(url)
    target = f"{action.scheme}://{action.netloc}{action.path}"
    # Query stays in the action URL; only a body's fields become inputs.
    if action.query:
        target = f"{target}?{action.query}"
    form_method = "get" if method == "GET" else "post"
    inputs = "\n".join(
        f'  <input type="hidden" name="{html.escape(k, quote=True)}" '
        f'value="{html.escape(v, quote=True)}">'
        for k, v in fields
    )
    script = ("\n  <script>document.forms[0].submit();</script>"
              if auto_submit else "")
    document = (
        "<!doctype html>\n<html>\n<head><meta charset=\"utf-8\">"
        "<title>CSRF PoC</title></head>\n<body>\n"
        f'<form action="{html.escape(target, quote=True)}" '
        f'method="{form_method}">\n'
        f"{inputs}\n"
        "  <input type=\"submit\" value=\"Submit\">\n"
        f"</form>{script}\n</body>\n</html>\n"
    )
    return emit(Result(
        action="csrf.poc", target=target, status=Status.OK,
        data={"url": url, "method": form_method.upper(), "fields": fields,
              "html": document},
        message=f"form with {len(fields)} field(s) for {target}",
        reason="a browser that opens this page and is logged in will send the "
               "request; that is the CSRF test"
               + ("" if url else "; no Origin/Referer said https, so the "
                               "scheme defaulted to http - pass url= for an "
                               "HTTPS target"),
        engine="html",
    ))
