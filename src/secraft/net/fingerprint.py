"""Turn a banner into a product, a version and (sometimes) an OS.

Banners are self-reported text, but the common ones are formulaic: OpenSSH,
vsftpd, Postfix, nginx all announce themselves in a fixed shape. This module
is a table of those shapes - no probing of its own, so it works on any banner
you already have, including one from a saved scan.

    >>> sec.fingerprint("SSH-2.0-OpenSSH_8.2p1 Ubuntu-4ubuntu0.5")
    {'product': 'OpenSSH', 'version': '8.2p1', 'os': 'Ubuntu', ...}

A banner that matches nothing comes back with empty product/version rather
than a guess, and the raw text is always kept so a wrong parse is visible.
"""

from __future__ import annotations

import re
from typing import Any, Dict, Optional

from ..result import Result, Status

__all__ = ["identify", "fingerprint"]


def _rule(pattern: str, product: str, version_group: int = 1,
          os_group: Optional[int] = None, flags: int = re.I):
    return re.compile(pattern, flags), product, version_group, os_group


# Order matters: the first match wins, so put the specific shapes first.
_RULES = [
    # SSH
    _rule(r"SSH-[\d.]+-OpenSSH[_-]([\w.]+)", "OpenSSH"),
    _rule(r"SSH-[\d.]+-dropbear[_-]?([\w.]*)", "Dropbear"),
    _rule(r"cisco-([\w.-]+)", "Cisco"),

    # FTP
    _rule(r"\(vsFTPd ([\d.]+)\)", "vsftpd"),
    _rule(r"ProFTPD ([\d.]+)", "ProFTPD"),
    _rule(r"FileZilla Server ([\d.]+)", "FileZilla"),
    _rule(r"Pure-FTPd", "Pure-FTPd", 0),
    _rule(r"Microsoft FTP Service", "Microsoft FTP", 0),

    # Mail
    _rule(r"Postfix", "Postfix", 0),
    _rule(r"Exim ([\d.]+)", "Exim"),
    _rule(r"Sendmail[/ ]?([\d.]+)", "Sendmail"),
    _rule(r"Dovecot ready", "Dovecot", 0),
    _rule(r"Microsoft ESMTP MAIL Service", "Microsoft Exchange", 0),
    _rule(r"Courier", "Courier", 0),

    # HTTP (Server header or a body line). OpenResty announces itself with
    # "nginx" in the same banner, so it has to be checked first.
    _rule(r"openresty/([\d.]+)", "OpenResty"),
    _rule(r"nginx/([\d.]+)", "nginx"),
    _rule(r"Apache/([\d.]+)", "Apache"),
    _rule(r"Microsoft-IIS/([\d.]+)", "IIS"),
    _rule(r"lighttpd/([\d.]+)", "lighttpd"),
    _rule(r"Jetty\(([\d.]+)\)", "Jetty"),
    _rule(r"Tomcat/([\d.]+)", "Tomcat"),
    _rule(r"gunicorn/([\d.]+)", "gunicorn"),
    _rule(r"Werkzeug/([\d.]+)", "Werkzeug"),
    _rule(r"cloudflare", "Cloudflare", 0),

    # Databases and caches: MariaDB before MySQL, and both need a version
    # capture because the version sits a few bytes after the name.
    # MariaDB reports "5.5.5-10.6.12-MariaDB" for client compatibility, so the
    # MySQL-looking prefix must not win.
    _rule(r"-(\d+\.\d+\.\d+)-MariaDB", "MariaDB"),
    _rule(r"MariaDB[^\d]{0,20}(\d+\.\d+\.\d+)", "MariaDB"),
    _rule(r"MySQL[^\d]{0,20}(\d+\.\d+\.\d+)", "MySQL"),
    _rule(r"MariaDB", "MariaDB", 0),
    _rule(r"MySQL", "MySQL", 0),
]

_OS_RULES = [
    (re.compile(r"ubuntu", re.I), "Ubuntu"),
    (re.compile(r"debian", re.I), "Debian"),
    (re.compile(r"centos", re.I), "CentOS"),
    (re.compile(r"red hat|rhel", re.I), "RHEL"),
    (re.compile(r"freebsd", re.I), "FreeBSD"),
    (re.compile(r"windows|microsoft", re.I), "Windows"),
]

# A four-part version after "MySQL" (e.g. "... 5.7.33-log") is not adjacent
# to the product name in the packet, so it gets its own rule.
_VERSION_AFTER = [
    (re.compile(r"MySQL[^\d]{0,20}(\d+\.\d+\.\d+)", re.I), "MySQL"),
    (re.compile(r"MariaDB[^\d]{0,20}(\d+\.\d+\.\d+)", re.I), "MariaDB"),
]


def identify(banner: Any, service: str = "") -> Dict[str, str]:
    """Parse one banner into {"product", "version", "os", "service", "raw"}.

    Args:
        banner: the banner text (a bytes value is decoded as latin-1).
        service: optional service name already guessed from the port.

    Returns:
        A dict. product/version/os are "" when nothing matched; raw is always
        the input, truncated to 200 characters.
    """
    if isinstance(banner, (bytes, bytearray)):
        text = bytes(banner).decode("latin-1", "replace")
    else:
        text = str(banner or "")
    text = text.strip()
    flat = text.replace("\r", " ").replace("\n", " ")

    out = {"product": "", "version": "", "os": "", "service": service or "",
           "raw": text[:200]}
    if not flat:
        return out

    for pattern, product, version_group, os_group in _RULES:
        match = pattern.search(flat)
        if match:
            out["product"] = product
            if version_group and match.groups():
                out["version"] = match.group(version_group).strip(" -_.")
            if os_group and match.groups():
                out["os"] = match.group(os_group)
            break

    # A rule can match the product without a version (the plain "MySQL" rule
    # exists for banners where the version is nowhere near the name).
    if not out["version"]:
        for pattern, product in _VERSION_AFTER:
            match = pattern.search(flat)
            if match:
                out["product"] = out["product"] or product
                out["version"] = match.group(1)
                break

    if not out["os"]:
        for pattern, name in _OS_RULES:
            if pattern.search(flat):
                out["os"] = name
                break
    return out


def fingerprint(banner: Any, service: str = "") -> Result:
    """Parse a banner and return it as a Result.

    Args:
        banner: the banner text, or a Result whose data rows carry banners
            (a list of dicts with a "banner" key).
        service: optional service hint.

    Returns:
        A Result with r.data = {"product", "version", "os", "service", "raw"}.
        r.empty means the text is blank; a banner that matched nothing still
        returns r.ok with empty product/version, because the parse worked.

    Example:
        >>> r = sec.fingerprint("SSH-2.0-OpenSSH_8.2p1 Ubuntu-4ubuntu0.5")
        >>> r.data["product"], r.data["version"]
        ('OpenSSH', '8.2p1')
    """
    if isinstance(banner, Result):
        rows = []
        data = banner.data if isinstance(banner.data, list) else []
        for row in data:
            if isinstance(row, dict) and "banner" in row:
                parsed = identify(row.get("banner"), row.get("service", ""))
                parsed["port"] = row.get("port")
                rows.append(parsed)
        if not rows:
            return Result(action="fingerprint", target=banner.target,
                          status=Status.EMPTY, data=[],
                          message="no banner rows to parse")
        return Result(action="fingerprint", target=banner.target,
                      status=Status.OK, data=rows,
                      message=f"identified {len(rows)} banner(s)",
                      engine="banner-rules")

    data = identify(banner, service)
    if not data["raw"]:
        return Result(action="fingerprint", target="", status=Status.EMPTY,
                      data=[], message="banner is empty")
    label = data["product"] or "unknown"
    if data["version"]:
        label += " " + data["version"]
    return Result(action="fingerprint", target=label, status=Status.OK,
                  data=data, message=label, engine="banner-rules")
