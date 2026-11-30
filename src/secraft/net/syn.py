"""synscan —— native TCP SYN half-open scan.

Linux + root: we build IP/TCP ourselves over a raw socket, no third-party
library involved. Elsewhere (Windows / macOS / non-root) there is no raw
socket: either say so plainly, or fall back to a connect scan and record that
fallback in the result.
"""

from __future__ import annotations

import time
from typing import List

from .._guard import as_timeout, guard
from ..ledger import emit
from ..result import Result, Status
from . import _synraw
from .portscan import (_describe, _resolve, _scan_core, _service_name,
                       parse_ports)

__all__ = ["synscan", "available", "reason"]


def available() -> bool:
    """Return True when a native SYN scan is possible (Linux + root).

    Returns:
        True on Linux running as root, False everywhere else.

    Example:
        >>> from secraft.net import syn as _syn
        >>> print(_syn.available())
    """
    return _synraw.raw_available()


def reason() -> str:
    """Explain why a native SYN scan is unavailable.

    Returns:
        An empty string when SYN scanning is possible, otherwise one sentence
        naming the reason (not Linux, or not root).

    Example:
        >>> from secraft.net import syn as _syn
        >>> print(_syn.reason())
    """
    return _synraw.unavailable_reason()


def _fallback(target: str, port_list: List[int], timeout: float,
              started: float, why: str) -> Result:
    """Fall back to a connect scan. Recorded once, engine says it fell back."""
    result = _scan_core(target, port_list, timeout, 50)
    result.action = "synscan"
    result.engine = "connect(fallback)"
    result.reason = (
        (result.reason + "; ") if result.reason else ""
    ) + f"native SYN unavailable ({why}), fell back to connect scan"
    result.elapsed = time.perf_counter() - started
    return emit(result)


@guard("synscan")
def synscan(target: str, ports: object = None, timeout: float = 2.0,
            fallback: bool = True) -> Result:
    """SYN half-open scan: send SYN, read the reply, never finish the handshake.

    Args:
        target: a single IP or hostname. CIDR ranges are refused here; use
            sec.portscan for those.
        ports: the ports to scan - same syntax as sec.portscan, default the
            common port list.
        timeout: seconds to wait for replies, default 2.
        fallback: when raw sockets are unavailable, quietly use a connect scan
            instead. Default True. With False you get a Result failure naming
            the reason instead.

    Returns:
        A Result. r.data is a list of {"port", "state", "service"} dicts and
        r.ports lists the numbers. r.empty means no port was open (or nothing
        answered at all - r.reason distinguishes "RST received" from "not a
        single reply"). r.failed means the scan never ran.

    Example:
        >>> r = sec.synscan("192.168.1.1", ports="1-1024")   # sudo on Linux
        >>> print(r.engine)
        'syn(raw)'

    Note:
        Native SYN needs Linux and root; on Windows, macOS or as a normal
        user this falls back to a connect scan and r.engine says
        "connect(fallback)" rather than pretending. Only a fallback or an
        explicit refusal, never a silent one.
    """
    started = time.perf_counter()
    action = "synscan"
    target = str(target or "").strip()
    timeout = as_timeout(timeout, "timeout", 2.0)

    if not target:
        return emit(Result(
            action=action, target=target, status=Status.ERROR,
            error="target is empty",
            elapsed=time.perf_counter() - started,
        ))

    if "/" in target:
        return emit(Result(
            action=action, target=target, status=Status.ERROR,
            error="synscan takes a single host, not a network range",
            hint="use sec.portscan('10.0.0.0/24') for ranges, "
                 "or loop synscan over hosts",
            elapsed=time.perf_counter() - started,
        ))

    port_list = parse_ports(ports)

    ip, err = _resolve(target)
    if err:
        return emit(Result(
            action=action, target=target, status=Status.ERROR, error=err,
            elapsed=time.perf_counter() - started,
        ))

    why = _synraw.unavailable_reason()
    if why:
        if not fallback:
            return emit(Result(
                action=action, target=target, status=Status.ERROR,
                error=why,
                hint="run with sudo, or use sec.portscan() for a connect scan",
                elapsed=time.perf_counter() - started,
            ))
        return _fallback(target, port_list, timeout, started, why)

    try:
        opened, closed = _synraw.raw_scan(ip, port_list, timeout)
    except (PermissionError, OSError) as exc:
        if not fallback:
            return emit(Result(
                action=action, target=target, status=Status.ERROR,
                error=f"raw socket error: {exc}",
                hint="make sure you are root and not in a restricted container",
                elapsed=time.perf_counter() - started,
            ))
        return _fallback(target, port_list, timeout, started, str(exc))

    counts = {
        "open": opened,
        "closed": len(closed),
        "filtered": max(0, len(port_list) - len(opened) - len(closed)),
    }
    status, message, reason_text, hint = _describe(counts, len(port_list))
    if not opened and not closed:
        # Not a single packet came back: can't prove open, can't prove alive.
        reason_text = (f"sent {len(port_list)} SYNs, not a single reply")

    data: List[dict] = [
        {"port": p, "state": "open", "service": _service_name(p)} for p in opened
    ]
    return emit(Result(
        action=action, target=target, status=status, data=data,
        message=message, reason=reason_text, hint=hint, engine="syn(raw)",
        elapsed=time.perf_counter() - started,
    ))
