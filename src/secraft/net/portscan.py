"""TCP connect scan in pure Python, no nmap needed.

A connect scan asks the OS to do the handshake, so it works with no raw
socket and no privileges. The cost is that every probe shows up in the
target's connection table, and that closed and filtered ports have to be
told apart carefully: a RST proves the host is up, silence proves nothing.
"""

from __future__ import annotations

import errno
import ipaddress
import os
import socket
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import Any, List, Sequence

from .._guard import as_timeout, as_workers, guard
from ..batch import Batch, expand_targets, is_multi, record
from ..ledger import emit
from ..result import Result, Status

__all__ = ["portscan", "parse_ports", "COMMON_PORTS"]

# Common TCP ports, enough for everyday discovery; pass ports="1-65535" for a
# full sweep. UDP-only services (SNMP 161/162, TFTP 69, DHCP 67, IPMI 623) are
# deliberately absent: this scanner only speaks TCP, and listing them would
# report a live service as closed.
COMMON_PORTS = (
    21, 22, 23, 25, 53, 80, 81, 88, 110, 111, 135, 139, 143,
    389, 443, 445, 465, 512, 513, 514, 515, 548, 554, 587, 631, 636, 873, 902,
    989, 990, 993, 995, 1025, 1080, 1099, 1433, 1521, 1723,
    1883, 2049, 2082, 2083, 2181, 2222, 2375, 2376, 3000, 3128, 3260, 3306,
    3389, 3690, 4440, 4848, 5000, 5432, 5555, 5601, 5672, 5900, 5984, 6000,
    6379, 6443, 7001, 8000, 8008, 8009, 8080, 8081, 8088, 8090, 8161, 8443,
    8888, 9000, 9042, 9090, 9092, 9200, 9300, 9418, 9999, 10000, 11211,
    15672, 27017, 50000, 50070,
)

MAX_HOSTS = 256


def parse_ports(spec: object = None) -> List[int]:
    """Turn any accepted port syntax into a sorted list of ints.

    Args:
        spec: what to scan. Accepted forms:
            None or ""  - about 90 common TCP ports from COMMON_PORTS
            22          - a single port
            "80,443"    - a comma-separated list
            "1-1024"    - an inclusive range ("1024-1" is reversed for you)
            "all"       - every port, 1-65535 (also "1-65535" and "full")
            [22, 80]    - any iterable of ints

    Returns:
        Port numbers as ints, de-duplicated and ascending. Values outside
        1-65535 are dropped.

    Raises:
        ValueError: a port outside 1-65535 as a single value, or text that is
            not a port, a range or a comma list.

    Example:
        >>> sec.parse_ports("22,80,8000-8002")
        [22, 80, 8000, 8001, 8002]
        >>> sec.parse_ports(443)
        [443]
    """
    if spec is None:
        return list(COMMON_PORTS)
    if isinstance(spec, int) and not isinstance(spec, bool):
        if not 1 <= spec <= 65535:
            raise ValueError(f"port out of range: {spec}")
        return [spec]
    if isinstance(spec, str):
        s = spec.strip().lower().replace(" ", "")
        if not s:
            return list(COMMON_PORTS)
        if s in ("all", "1-65535", "full"):
            return list(range(1, 65536))
        out = set()
        for part in s.split(","):
            if not part:
                continue
            if "-" in part:
                left, right = part.split("-", 1)
                start, end = int(left), int(right)
                if start > end:
                    start, end = end, start
                out.update(range(max(1, start), min(65535, end) + 1))
            else:
                out.add(int(part))
        ports = sorted(p for p in out if 1 <= p <= 65535)
        if not ports:
            raise ValueError(f"cannot parse ports: {spec!r}")
        return ports
    try:
        ports = sorted({int(p) for p in spec})  # type: ignore[union-attr]
    except (TypeError, ValueError):
        raise ValueError(f"cannot parse port range: {spec!r}") from None
    return [p for p in ports if 1 <= p <= 65535]


def _service_name(port: int) -> str:
    try:
        return socket.getservbyport(port, "tcp")
    except OSError:
        return ""


def _probe(ip: str, port: int, timeout: float) -> str:
    """Return open / closed / filtered.

    closed means we got a RST -- which proves the host is up.
    filtered means silence -- firewall dropping packets, or host is down.
    """
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.settimeout(timeout)
    try:
        sock.connect((ip, port))
        return "open"
    except ConnectionRefusedError:
        return "closed"
    except (socket.timeout, TimeoutError):
        return "filtered"
    except OSError as exc:
        if exc.errno in (errno.ECONNREFUSED, 10061):
            return "closed"
        return "filtered"
    finally:
        sock.close()


def _scan_host(ip: str, ports: Sequence[int], timeout: float,
               workers: int) -> dict:
    opened: List[int] = []
    closed = 0
    filtered = 0
    with ThreadPoolExecutor(max_workers=min(workers, max(1, len(ports)))) as pool:
        futures = {pool.submit(_probe, ip, p, timeout): p for p in ports}
        for fut in as_completed(futures):
            port = futures[fut]
            try:
                state = fut.result()
            except Exception:  # noqa: BLE001 - one bad port must not kill the scan
                state = "filtered"
            if state == "open":
                opened.append(port)
            elif state == "closed":
                closed += 1
            else:
                filtered += 1
    return {"open": sorted(opened), "closed": closed, "filtered": filtered}


def _describe(counts: dict, total: int) -> tuple:
    """Turn the counts into plain language: status, message, reason, hint."""
    opened = len(counts["open"])
    closed = counts["closed"]
    filtered = counts["filtered"]

    if opened:
        return (
            Status.OK,
            f"host is up, {opened} port(s) open",
            f"probed {total} ports: {opened} open, {closed} closed, "
            f"{filtered} no response",
            "",
        )
    if closed:
        return (
            Status.EMPTY,
            "host is up, but no port is open",
            f"probed {total} ports: all closed "
            f"(RST received, so the host is alive)",
            "try ports='1-1024' or ports='all' for a wider range",
        )
    return (
        Status.EMPTY,
        "no response from target",
        f"probed {total} ports: all timed out, not a single RST",
        "host may be down or a firewall is dropping packets; "
        "ping it first, or raise timeout",
    )


def _resolve(target: str) -> tuple:
    """Return (ip, error_message) for an IPv4 target.

    IPv6 hosts are reported explicitly instead of silently looking "down":
    every probe in this module is AF_INET, so an AAAA-only name would
    otherwise produce a flat "no response from target".
    """
    try:
        infos = socket.getaddrinfo(target, None, socket.AF_UNSPEC,
                                   socket.SOCK_STREAM)
    except socket.gaierror as exc:
        return "", f"cannot resolve {target}: {exc}"

    v4 = [i[4][0] for i in infos if i[0] == socket.AF_INET]
    if v4:
        return v4[0], ""
    v6 = [i[4][0] for i in infos if i[0] == socket.AF_INET6]
    if v6:
        return "", (f"{target} resolves to IPv6 only ({v6[0]}); "
                    f"IPv6 scanning is not supported yet")
    return "", f"cannot resolve {target}: no address returned"


def _expand_network(target: str) -> list:
    """Expand a CIDR into hosts; reject oversized ranges before expanding."""
    try:
        net = ipaddress.ip_network(target, strict=False)
    except ValueError as exc:
        raise ValueError(f"bad network: {exc}") from None
    if net.version == 6:
        raise ValueError("IPv6 networks are not supported yet")
    # Key point: check the size BEFORE materialising anything.
    if net.num_addresses > MAX_HOSTS:
        raise ValueError(
            f"at most {MAX_HOSTS} addresses at a time, {target} has "
            f"{net.num_addresses}; split it up"
        )
    hosts = [str(h) for h in net.hosts()]
    if not hosts:
        raise ValueError("no usable host in this network")
    return hosts


def _scan_core(target: str, ports: object, timeout: float,
               workers: int) -> Result:
    """The worker: returns a Result without recording it (for fallbacks)."""
    started = time.perf_counter()
    action = "portscan"

    if not target or not str(target).strip():
        return Result(
            action=action, target=str(target), status=Status.ERROR,
            error="target is empty",
            hint="pass an IP or hostname, e.g. sec.portscan('192.168.1.1')",
            elapsed=time.perf_counter() - started,
        )

    target = str(target).strip()
    port_list = parse_ports(ports)
    if not port_list:
        return Result(action=action, target=target, status=Status.ERROR,
                      error="port list is empty",
                      elapsed=time.perf_counter() - started)

    # ---- network range
    if "/" in target:
        try:
            hosts = _expand_network(target)
        except ValueError as exc:
            return Result(
                action=action, target=target, status=Status.ERROR,
                error=str(exc),
                hint="keep networks at /24 or smaller; split larger ranges",
                elapsed=time.perf_counter() - started,
            )
        data: List[dict] = []
        for ip in hosts:
            counts = _scan_host(ip, port_list, timeout, workers)
            for port in counts["open"]:
                data.append({"host": ip, "port": port, "state": "open",
                             "service": _service_name(port)})
        elapsed = time.perf_counter() - started
        if data:
            return Result(
                action=action, target=target, status=Status.OK, data=data,
                message=f"found {len(data)} open port(s)", engine="connect",
                reason=f"scanned {len(hosts)} hosts x {len(port_list)} ports",
                elapsed=elapsed,
            )
        return Result(
            action=action, target=target, status=Status.EMPTY, data=[],
            message="no open port in the whole range", engine="connect",
            reason=f"scanned {len(hosts)} hosts x {len(port_list)} ports, "
                   f"all closed or no response",
            elapsed=elapsed,
        )

    # ---- single host
    ip, err = _resolve(target)
    if err:
        return Result(
            action=action, target=target, status=Status.ERROR, error=err,
            hint="check the hostname spelling, or make sure DNS works",
            engine="connect",
            elapsed=time.perf_counter() - started,
        )

    counts = _scan_host(ip, port_list, timeout, workers)
    status, message, reason, hint = _describe(counts, len(port_list))
    data = [
        {"port": p, "state": "open", "service": _service_name(p)}
        for p in counts["open"]
    ]
    return Result(
        action=action,
        target=f"{target} ({ip})" if ip != target else target,
        status=status,
        data=data,
        message=message,
        reason=reason,
        hint=hint,
        engine="connect",
        elapsed=time.perf_counter() - started,
        params={"ports": f"{len(port_list)} ports", "timeout": timeout,
                "workers": workers},
    )


@guard("portscan")
def portscan(target: Any, ports: object = None, timeout: float = 1.0,
             workers: int = 200, hosts_at_once: int = 4):
    """Scan TCP ports with a full connect() and return the open ones.

    Args:
        target: an IP, a hostname, a CIDR block (up to 256 addresses), an
            address range like "10.0.0.5-20", a list of any of those, or a
            file with one target per line. Many targets return a Batch.
        ports: any syntax parse_ports accepts - None (common ports), 22,
            "1-1024", "all", [22, 80]. Default None.
        timeout: seconds to wait per port, default 1.
        workers: total concurrent probes, default 200. Split across the
            targets in flight, so one slow host cannot starve the rest.
        hosts_at_once: how many targets to scan in parallel, default 4.

    Returns:
        A Result for one target: r.data is a list of {"port", "state",
        "service"} dicts; r.ports is just the numbers, so `22 in r.ports`
        works. A Batch for many targets: b.items, b.open_ports[host],
        b.partial. r.empty means the scan ran and found nothing.

    Example:
        >>> r = sec.portscan("192.168.1.1", ports="1-1024")
        >>> r.ports
        [22, 80, 443]
        >>> b = sec.portscan(["192.168.1.1", "192.168.1.2"])
        >>> b.open_ports
        {'192.168.1.1': [22, 80], '192.168.1.2': [443]}

    Note:
        A full "all" scan is 65535 handshakes; against a filtered host that is
        65535 timeouts. Start with the default port list, then narrow down.
        "filtered" (silence) cannot be distinguished from "host is down" by
        this method alone.
    """
    timeout = as_timeout(timeout, "timeout", 1.0)
    workers = as_workers(workers, 200)
    hosts_at_once = as_workers(hosts_at_once, 4, 64)

    if not is_multi(target):
        return emit(_scan_core(target.strip(), ports, timeout, workers))

    # CIDR blocks and "a.b.c.1-20" ranges expand into hosts here, so every
    # item is one host and open_ports keys stay unambiguous.
    targets = expand_targets(target)
    explicit_batch = not isinstance(target, str) or os.path.isfile(
        target.strip())
    if len(targets) == 1 and not explicit_batch:
        return emit(_scan_core(targets[0], ports, timeout, workers))
    # Respect the total budget: never run more host scans than workers, and
    # do not spread a single-host batch thinner than it needs to be.
    effective_hosts = max(1, min(hosts_at_once, len(targets), workers))
    per_host = max(1, workers // effective_hosts)
    started = time.perf_counter()

    def scan_one(host: str) -> Result:
        return _scan_core(host, ports, timeout, per_host)

    with ThreadPoolExecutor(max_workers=effective_hosts) as pool:
        items = list(pool.map(scan_one, targets))
    return record(Batch("portscan", items, started),
                  {"ports": ports, "hosts_at_once": effective_hosts})
