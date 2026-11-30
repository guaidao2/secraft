"""Host discovery without nmap and without root.

A TCP probe is enough to answer "is this host alive": an open port proves it,
and an immediate RST proves the stack is there and answering even when the
port is closed. Only silence is ambiguous, and that is reported as such
instead of being called "down".

ICMP is not used: raw sockets need privileges, and a filtered ICMP reply
proves nothing a TCP RST does not already prove more reliably.
"""

from __future__ import annotations

import errno
import os
import socket
import time
from concurrent.futures import ThreadPoolExecutor
from typing import Any, Iterable, List, Optional

from .._guard import as_timeout, as_workers, guard
from .portscan import parse_ports
from ..batch import Batch, expand_targets, is_multi, record
from ..ledger import emit
from ..result import Result, Status

__all__ = ["ping", "DEFAULT_PING_PORTS"]

DEFAULT_PING_PORTS = (80, 443, 22, 445, 3389, 8080)

_REFUSED = {
    errno.ECONNREFUSED, 10061,          # Windows WSAECONNREFUSED
    errno.ECONNRESET, 10054,
}
_UNREACHABLE = {
    errno.EHOSTUNREACH, 10065, errno.ENETUNREACH, 10051,
}


def _probe(ip: str, port: int, timeout: float) -> Optional[str]:
    """Return "open", "reset", "unreachable" or None (silence)."""
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.settimeout(timeout)
    try:
        # connect() honours the timeout and raises the real error; connect_ex
        # on Windows reports WSAEWOULDBLOCK instead and select() never fires.
        sock.connect((ip, port))
        return "open"
    except socket.timeout:
        return None
    except ConnectionRefusedError:
        return "reset"
    except OSError as exc:
        code = getattr(exc, "errno", None)
        if code in _REFUSED:
            return "reset"
        if code in _UNREACHABLE:
            return "unreachable"
        return None
    finally:
        sock.close()


def _ping_core(target: str, ports: object, timeout: float,
               workers: int) -> Result:
    started = time.perf_counter()
    action = "ping"
    target = str(target or "").strip()
    if not target:
        return Result(action=action, target="", status=Status.ERROR,
                      error="target is empty",
                      hint="pass an IP or hostname, e.g. sec.ping('10.0.0.5')")

    try:
        ip = socket.gethostbyname(target)
    except socket.gaierror as exc:
        return Result(action=action, target=target, status=Status.ERROR,
                      error=f"cannot resolve {target}: {exc}",
                      elapsed=time.perf_counter() - started)

    # Same syntax as every other scan: 22, "80,443", "1-1024", [22, 80].
    port_list = list(DEFAULT_PING_PORTS) if ports is None else parse_ports(ports)

    evidence = ""
    method = "tcp"
    with ThreadPoolExecutor(max_workers=max(1, min(workers, len(port_list) or 1))) as pool:
        outcomes = list(pool.map(lambda p: _probe(ip, p, timeout), port_list))

    for port, outcome in zip(port_list, outcomes):
        if outcome == "open":
            evidence = f"port {port} accepted a connection"
            break
        if outcome == "reset" and not evidence:
            evidence = f"port {port} answered with RST (could be an intermediary)"

    data = {
        "host": target,
        "ip": ip,
        "alive": bool(evidence),
        "evidence": evidence,
        "method": method,
        "probes": port_list,
    }
    elapsed = time.perf_counter() - started

    if evidence:
        return Result(action=action, target=target, status=Status.OK, data=data,
                      message=f"{target} answered ({evidence})",
                      engine="tcp", elapsed=elapsed,
                      params={"ports": port_list, "timeout": timeout})
    if "unreachable" in outcomes:
        return Result(action=action, target=target, status=Status.EMPTY,
                      data=data,
                      message=f"{target} is not reachable",
                      reason="the network returned unreachable for every probe",
                      hint="check routing or whether the subnet exists",
                      engine="tcp", elapsed=elapsed,
                      params={"ports": port_list, "timeout": timeout})
    return Result(
        action=action, target=target, status=Status.EMPTY, data=data,
        message=f"no answer from {target}",
        reason=f"{len(port_list)} TCP probe(s) timed out; this means filtered "
               f"or down, and TCP alone cannot tell which",
        hint="try a port you know is open, or raise the timeout; a firewall "
             "that drops silently looks exactly like a dead host",
        engine="tcp", elapsed=elapsed,
        params={"ports": port_list, "timeout": timeout},
    )


@guard("ping")
def ping(target: Any, ports: object = None,
         timeout: float = 1.0, workers: int = 6, hosts_at_once: int = 8):
    """Decide whether hosts are alive, using TCP probes instead of ICMP.

    Args:
        target: an IP or hostname, a CIDR block, an address range
            ("10.0.0.5-20"), a list of any of those, or a file with one per
            line. Many targets return a Batch.
        ports: the ports to probe, same syntax as sec.portscan (22, "80,443",
            "1-1024", [22, 80]). Default 80, 443, 22, 445, 3389, 8080. An open
            port proves the host is up, and a RST proves the stack is answering
            even if the port is closed.
        timeout: seconds per probe, default 1.
        workers: parallel probes per host, default 6.
        hosts_at_once: how many hosts to probe in parallel, default 8.

    Returns:
        A Result with r.data = {"host", "ip", "alive", "evidence", "probes"}.
        r.ok means alive. r.empty means no probe answered: filtered or down,
        and this method cannot tell them apart. A Batch for many targets.

    Example:
        >>> r = sec.ping("192.168.1.1")
        >>> r.data["alive"], r.data["evidence"]
        (True, 'port 445 answered with RST')
        >>> b = sec.ping(["192.168.1.1", "192.168.1.2"])
        >>> [i.data["alive"] for i in b.items]

    Note:
        No ICMP, so no root needed, and a host that drops TCP but answers
        ICMP will look down here - the opposite of ping(8). Silence is
        reported as "filtered or down", never as "down". A RST is treated as
        "something answered", which a firewall or a middlebox can also
        produce; an accepted connection is the stronger evidence.
    """
    timeout = as_timeout(timeout, "timeout", 1.0)
    workers = as_workers(workers, 6, 64)
    hosts_at_once = as_workers(hosts_at_once, 8, 64)
    if isinstance(ports, int):
        ports = [ports]

    if not is_multi(target):
        return emit(_ping_core(target.strip(), ports, timeout, workers))

    targets = expand_targets(target)
    explicit_batch = not isinstance(target, str) or os.path.isfile(
        target.strip())
    if len(targets) == 1 and not explicit_batch:
        return emit(_ping_core(targets[0], ports, timeout, workers))
    started = time.perf_counter()
    effective = max(1, min(hosts_at_once, len(targets)))

    def probe_one(host: str) -> Result:
        # record() below writes each item once; emitting here as well would
        # double every line in the ledger.
        return _ping_core(host, ports, timeout, workers)

    with ThreadPoolExecutor(max_workers=effective) as pool:
        items = list(pool.map(probe_one, targets))
    return record(Batch("ping", items, started),
                  {"ports": list(ports), "hosts_at_once": effective})
