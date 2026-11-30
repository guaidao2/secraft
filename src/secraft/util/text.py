"""Pull IPs, URLs, domains, e-mails and page titles out of messy text.

Recon output (banners, JavaScript files, logs, HTML) is unstructured; these
helpers turn it into lists you can loop over. They de-duplicate and keep the
order of first appearance, so the output still reads like the input.
"""

from __future__ import annotations

import ipaddress
import re
from typing import List

__all__ = ["ips", "urls", "domains", "emails", "title", "extract"]

_IP_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
_URL_RE = re.compile(r"\b(?:https?|ftp)://[^\s'\"<>()]+", re.IGNORECASE)
_DOMAIN_RE = re.compile(
    r"\b(?:[a-zA-Z0-9](?:[a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,24}\b"
)
_EMAIL_RE = re.compile(r"\b[\w.+-]+@[\w-]+(?:\.[\w-]+)+\b")
_TITLE_RE = re.compile(r"<title[^>]*>(.*?)</title>", re.IGNORECASE | re.DOTALL)


def ips(text: str) -> List[str]:
    """Return the valid IPv4 addresses found in a piece of text.

    Args:
        text: any string, such as a banner, a log line or a JS file. None and
            "" are accepted and return an empty list.

    Returns:
        A list of address strings, de-duplicated, in order of first
        appearance. Look-alikes such as "999.1.1.1" are dropped instead of
        being returned.

    Example:
        >>> sec.text.ips("host 10.0.0.1 is down, gateway 10.0.0.1")
        ['10.0.0.1']
    """
    out = []
    for match in _IP_RE.findall(text or ""):
        try:
            ipaddress.ip_address(match)
        except ValueError:
            continue
        out.append(match)
    return list(dict.fromkeys(out))


def urls(text: str) -> List[str]:
    """Return every http, https and ftp URL found in a piece of text.

    Args:
        text: any string. None and "" return an empty list.

    Returns:
        A list of URL strings, de-duplicated, in order of first appearance.
        The match stops at whitespace and at quotes/brackets, so it works on
        HTML attributes too.

    Example:
        >>> sec.text.urls('<a href="https://example.com/a">x</a>')
        ['https://example.com/a']
    """
    return list(dict.fromkeys(_URL_RE.findall(text or "")))


def domains(text: str) -> List[str]:
    """Return domain names found in a piece of text, lower-cased.

    Args:
        text: any string. URLs are fine; only the host part survives because
            the pattern has no slashes in it. None and "" return [].

    Returns:
        A list of domain strings, de-duplicated. Bare IP addresses and
        single-label hostnames (like "intranet") are not returned.

    Note:
        This is a pattern match, not a DNS lookup. A string that looks like
        a domain is returned even if it does not resolve.

    Example:
        >>> sec.text.domains("see https://mail.example.com/login")
        ['mail.example.com']
    """
    found = []
    for match in _DOMAIN_RE.findall(text or ""):
        try:
            ipaddress.ip_address(match)
            continue
        except ValueError:
            pass
        found.append(match.lower())
    return list(dict.fromkeys(found))


def emails(text: str) -> List[str]:
    """Return e-mail addresses found in a piece of text.

    Args:
        text: any string. None and "" return an empty list.

    Returns:
        A list of address strings, de-duplicated, in order of first
        appearance.

    Example:
        >>> sec.text.emails("mail admin@example.com for access")
        ['admin@example.com']
    """
    return list(dict.fromkeys(_EMAIL_RE.findall(text or "")))


def title(html_text: str) -> str:
    """Return the contents of the first <title> tag, collapsed to one line.

    Args:
        html_text: HTML as text. None and "" return an empty string.

    Returns:
        The title text with repeated whitespace squeezed to single spaces, or
        "" when the page has no title.

    Example:
        >>> sec.text.title("<html><title>Login  page</title>")
        'Login page'
    """
    match = _TITLE_RE.search(html_text or "")
    if not match:
        return ""
    return re.sub(r"\s+", " ", match.group(1)).strip()


def extract(text: str) -> dict:
    """Run all four extractors at once.

    Args:
        text: any string. None and "" give four empty lists.

    Returns:
        A dict with the keys "ips", "urls", "domains" and "emails"; each value
        is the list that the matching function would return.

    Example:
        >>> found = sec.text.extract("10.0.0.1 https://example.com a@example.com")
        >>> found["ips"]
        ['10.0.0.1']
    """
    return {
        "ips": ips(text),
        "urls": urls(text),
        "domains": domains(text),
        "emails": emails(text),
    }
