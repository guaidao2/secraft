"""Batch —— what a call returns when it was given many targets.

A single-target call keeps returning `Result`; only a multi-target call
returns `Batch`. Batch is deliberately not a Result subclass: "which hosts
have 22 open" and "is 22 in this result" are different questions, and a
flattened ``ports`` list would answer the second one wrongly.

    b = sec.portscan(["10.0.0.1", "10.0.0.2"])
    b.items          # [Result, Result]
    b.open_ports     # {"10.0.0.1": [22, 80]}
    b.counts         # {"ok": 1, "empty": 1, "error": 0}
    b.partial        # True when the targets did not all end the same way
    "10.0.0.1" in b  # target membership, not port membership
"""

from __future__ import annotations

import os
import re
import time
from typing import Any, Dict, Iterator, List, Optional

from .ledger import emit
from .result import Result, Status

__all__ = ["Batch", "as_targets"]


def as_targets(value: Any) -> List[str]:
    """Normalise "some targets" into a list of strings.

    Accepts a single string (one host or CIDR), a path to a file with one
    target per line, or any iterable of strings. A bare string is one target,
    never split into characters.
    """
    if isinstance(value, str):
        text = value.strip()
        if not text:
            raise ValueError("target list is empty")
        if os.path.isfile(text):
            with open(text, "rb") as fh:
                raw = fh.read()
            decoded = None
            for encoding in ("utf-8-sig", "utf-8", "gbk"):
                try:
                    decoded = raw.decode(encoding)
                    break
                except UnicodeDecodeError:
                    continue
            if decoded is None:
                raise ValueError(
                    f"cannot decode {value}: not utf-8 or gbk text")
            items = [line.strip() for line in decoded.splitlines()
                     if line.strip() and not line.strip().startswith("#")]
            if not items:
                raise ValueError(f"target file has no usable lines: {value}")
            return items
        return [text]
    if isinstance(value, (bytes, bytearray)):
        return [bytes(value).decode("utf-8", "replace")]
    try:
        items = [str(item).strip() for item in value]
    except TypeError:
        raise ValueError(f"cannot read targets from {type(value).__name__}") from None
    items = [item for item in items if item]
    if not items:
        raise ValueError("target list is empty")
    return items


class Batch:
    """Many single-target Results, plus the aggregate views that make sense."""

    def __init__(self, action: str, items: List[Result],
                 started: Optional[float] = None,
                 params: Optional[dict] = None):
        self.action = action
        self.items: List[Result] = list(items)
        self.params: Dict[str, Any] = dict(params or {})
        self.started = started if started is not None else time.perf_counter()
        self.elapsed = max((item.elapsed for item in self.items), default=0.0)

    # ---------------------------------------------------------------- state
    @property
    def status(self) -> str:
        """Aggregate state: error only if every target errored, and so on."""
        if not self.items:
            return Status.EMPTY
        statuses = {item.status for item in self.items}
        if statuses == {Status.ERROR}:
            return Status.ERROR
        if statuses == {Status.EMPTY}:
            return Status.EMPTY
        return Status.OK

    @property
    def ok(self) -> bool:
        return self.status != Status.ERROR

    @property
    def failed(self) -> bool:
        return self.status == Status.ERROR

    @property
    def partial(self) -> bool:
        """True when the targets did not all end the same way."""
        return len({item.status for item in self.items}) > 1

    @property
    def counts(self) -> Dict[str, int]:
        out = {Status.OK: 0, Status.EMPTY: 0, Status.ERROR: 0}
        for item in self.items:
            out[item.status] = out.get(item.status, 0) + 1
        return out

    @property
    def failures(self) -> List[Result]:
        return [item for item in self.items if item.status == Status.ERROR]

    # ---------------------------------------------------------------- views
    @property
    def open_ports(self) -> Dict[str, List[int]]:
        """host -> open ports. The only correct way to ask about ports."""
        out: Dict[str, List[int]] = {}
        for item in self.items:
            host = _host_of(item)
            ports = item.ports
            if ports:
                out[host] = ports
        return out

    @property
    def data(self) -> List[dict]:
        """Flattened rows, each tagged with its host, for report building."""
        rows: List[dict] = []
        for item in self.items:
            host = _host_of(item)
            if isinstance(item.data, list):
                for row in item.data:
                    if isinstance(row, dict):
                        rows.append({**row, "host": row.get("host", host)})
            elif item.data is not None:
                rows.append({"host": host, "data": item.data})
        return rows

    @property
    def targets(self) -> List[str]:
        return [_host_of(item) for item in self.items]

    def __iter__(self) -> Iterator[Result]:
        return iter(self.items)

    def __len__(self) -> int:
        return len(self.items)

    def __getitem__(self, key: Any) -> Result:
        if isinstance(key, int):
            return self.items[key]
        for item in self.items:
            if item.target == key or _host_of(item) == key:
                return item
        raise KeyError(key)

    def __contains__(self, key: Any) -> bool:
        """Membership means "this target is in the batch", not "this port"."""
        return any(item.target == key or _host_of(item) == key
                   for item in self.items)

    def __bool__(self) -> bool:
        return any(item.ok for item in self.items)

    # ---------------------------------------------------------------- display
    def summary(self) -> str:
        counts = self.counts
        text = (f"{len(self.items)} target(s): {counts[Status.OK]} with a "
                f"result, {counts[Status.EMPTY]} empty, "
                f"{counts[Status.ERROR]} failed")
        if self.partial:
            # A mixed batch still reports status ok, so say it out loud.
            text += " (partial: the targets did not all end the same way)"
        return text

    def render(self, limit: int = 20) -> str:
        head = f"── {self.action} batch ({len(self.items)} targets)"
        # summary() already says "(partial: ...)", so no extra line here.
        lines = [head, " " + self.summary()]
        open_ports = self.open_ports
        for item in self.items[:limit]:
            host = _host_of(item)
            ports = open_ports.get(host)
            detail = (" ".join(str(p) for p in ports) if ports
                      else (item.message or item.error or item.status))
            lines.append(f" {host:<20} {item.status:<6} {detail}")
        if len(self.items) > limit:
            lines.append(f" ... and {len(self.items) - limit} more")
        return "\n".join(lines)

    def __str__(self) -> str:
        return self.render()

    def __repr__(self) -> str:
        return f"Batch(action={self.action!r}, n={len(self.items)}, " \
               f"partial={self.partial})"

    # ---------------------------------------------------------------- export
    def table(self, columns: Optional[List[str]] = None, max_col: int = 48,
              limit: Optional[int] = None) -> str:
        """Aligned table of every row, each tagged with its host."""
        rows = self.data
        if not rows:
            return self.render(limit=limit or 20)
        return Result(action=self.action, target=f"{len(self.items)} targets",
                      status=self.status, data=rows).table(
            columns=columns, max_col=max_col, limit=limit)

    def to_dict(self) -> dict:
        return {
            "action": self.action,
            "params": dict(self.params),
            "counts": self.counts,
            "partial": self.partial,
            "items": [item.to_dict() for item in self.items],
        }


_CIDR_SHAPE = re.compile(r"^[\d.]+/\d+$")
_RANGE_SHAPE = re.compile(r"^[\d.]+-[\d.]+$")
_NUMERIC = re.compile(r"^[\d.]+$")


def _is_url(text: str) -> bool:
    return "://" in text or text.startswith("//")


def _looks_like_cidr(text: str) -> bool:
    if _is_url(text):
        return False
    if _CIDR_SHAPE.match(text):
        return True
    if ":" in text and "/" in text:
        return True                     # IPv6 CIDR: refuses with a reason
    if "/" in text:
        # "1.2.3.4/abc" is a broken network, not a hostname.
        return bool(_NUMERIC.match(text.split("/", 1)[0].strip()))
    return False


def _looks_like_range(text: str) -> bool:
    if _is_url(text):
        return False
    if _RANGE_SHAPE.match(text):
        return True
    if text.startswith("-"):
        return bool(_NUMERIC.match(text[1:].strip() or "x"))
    if "-" not in text:
        return False
    # "1.2.3.4-abc" and "1.2.3.4-" are broken ranges; "my-host" is not.
    return bool(_NUMERIC.match(text.split("-", 1)[0].strip()))


def _expand_cidr(text: str, limit: int = 256) -> List[str]:
    """Expand a CIDR block; a malformed one is an error, never a hostname."""
    import ipaddress

    try:
        net = ipaddress.ip_network(text, strict=False)
    except ValueError as exc:
        raise ValueError(f"bad network {text}: {exc}") from None
    if net.version == 6:
        raise ValueError("IPv6 networks are not supported yet")
    # Check the size before materialising: a /8 would otherwise build a
    # sixteen-million-entry list just to reject it.
    if net.num_addresses > limit + 2:
        raise ValueError(
            f"{text} has {net.num_addresses} addresses; at most {limit} at a "
            f"time, split it up")
    hosts = [str(ip) for ip in net.hosts()] or [str(net.network_address)]
    if len(hosts) > limit:
        raise ValueError(
            f"{text} has {len(hosts)} usable addresses; at most {limit} at a "
            f"time, split it up")
    return hosts


def _expand_range(text: str, limit: int = 256) -> List[str]:
    """Expand "10.0.0.1-20" or "10.0.0.1-10.0.0.20"; bad input raises."""
    left, right = text.split("-", 1)
    left, right = left.strip(), right.strip()
    try:
        start = [int(part) for part in left.split(".")]
        end = ([int(part) for part in right.split(".")]
               if right.count(".") == 3 else start[:3] + [int(right)])
    except ValueError:
        raise ValueError(f"bad address range {text}") from None
    if len(start) != 4 or len(end) != 4 or any(
            not 0 <= part <= 255 for part in start + end):
        raise ValueError(f"bad address range {text}: octets must be 0-255")
    begin = (start[0] << 24) | (start[1] << 16) | (start[2] << 8) | start[3]
    last = (end[0] << 24) | (end[1] << 16) | (end[2] << 8) | end[3]
    if last < begin:
        raise ValueError(f"{text}: the range ends before it starts")
    if last - begin + 1 > limit:
        raise ValueError(f"{text} spans more than {limit} addresses; "
                         f"split it up")
    return [f"{(n >> 24) & 255}.{(n >> 16) & 255}.{(n >> 8) & 255}.{n & 255}"
            for n in range(begin, last + 1)]


def expand_targets(value: Any) -> List[str]:
    """Normalise targets and expand CIDR blocks and address ranges.

    Accepts everything ``as_targets`` accepts, and additionally:

        192.168.1.0/24                 a network (up to 256 hosts)
        10.0.0.5-10                   a short range on the last octet
        10.0.0.5-10.0.0.20            a full range

    Something shaped like a network or a range but written wrongly (a /33, an
    octet of 999) raises ValueError instead of being treated as a hostname.
    Anything else is passed through unchanged (a hostname, a URL, "host:port").
    """
    items = as_targets(value)
    out: List[str] = []
    for item in items:
        if _looks_like_cidr(item):
            out.extend(_expand_cidr(item))
        elif _looks_like_range(item):
            out.extend(_expand_range(item))
        else:
            out.append(item)
    return out


def is_multi(value: Any) -> bool:
    """True when this target needs the batch path rather than one call.

    A plain host string is single; a list, a file, a CIDR block or an address
    range is not. URLs (including protocol-relative ones) are always single.
    """
    if not isinstance(value, str):
        return True
    text = value.strip()
    if "://" in text or text.startswith("//"):
        return False        # a URL is one target, its path is not a network
    if os.path.isfile(text):
        return True
    return _looks_like_cidr(text) or _looks_like_range(text)


def _host_of(item: Result) -> str:
    """The key for this item: a host, or the whole URL when it is one."""
    text = item.target
    if "://" in text:
        return text
    head = text.split(" ", 1)[0]      # "localhost (127.0.0.1)" -> "localhost"
    if head.startswith("["):
        end = head.find("]")
        return head[1:end] if end > 0 else head
    if head.count(":") == 1:
        return head.split(":", 1)[0]
    return head


def _split_host_port(target: str):
    """Split "host:port" / "[v6]:port"; returns (host, port or None)."""
    if target.startswith("["):
        end = target.find("]")
        if end > 0:
            host = target[1:end]
            rest = target[end + 1:]
            if rest.startswith(":") and rest[1:].isdigit():
                return host, int(rest[1:])
            return host, None
    if target.count(":") == 1:
        host, _, port = target.partition(":")
        if port.isdigit():
            return host, int(port)
    return target, None


def multi_target(func):
    """Let a single-target function accept a list of targets or a file.

    Wraps a function whose first argument is the target. One target behaves
    exactly as before; many return a Batch. Each item already records itself,
    so only the batch summary is added to the ledger.

    A list entry may carry its own port ("10.0.0.5:2222"); an explicit
    ``port=`` argument wins over it. CIDR blocks and "a.b.c.1-20" ranges are
    expanded first, so a subnet sweep is one call. A bad target list is
    reported as a
    failed Result, never raised: every public function answers with a Result.
    """
    import functools

    @functools.wraps(func)
    def wrapper(host, *args, **kwargs):
        single = not is_multi(host)
        if single:
            host_only, port = _split_host_port(host.strip())
            call_kwargs = dict(kwargs)
            if port is not None and "port" not in call_kwargs:
                call_kwargs["port"] = port
            return func(host_only, *args, **call_kwargs)
        try:
            targets = expand_targets(host)
        except (ValueError, OSError) as exc:
            return emit(Result(
                action=func.__name__, target=str(host), status=Status.ERROR,
                error=str(exc),
                hint="pass a host, a list of hosts, or a file with one per "
                     "line",
            ))
        explicit_batch = not isinstance(host, str) or os.path.isfile(
            host.strip())
        if len(targets) == 1 and not explicit_batch:
            # "10.0.0.1/32" and "10.0.0.1-1" are one host written the long way;
            # the shape of the answer follows the number of hosts, not the
            # syntax that produced it.
            host_only, port = _split_host_port(targets[0])
            call_kwargs = dict(kwargs)
            if port is not None and "port" not in call_kwargs:
                call_kwargs["port"] = port
            return func(host_only, *args, **call_kwargs)
        started = time.perf_counter()
        items = []
        for target in targets:
            host_only, port = _split_host_port(target)
            call_kwargs = dict(kwargs)
            if port is not None and "port" not in call_kwargs:
                call_kwargs["port"] = port
            items.append(func(host_only, *args, **call_kwargs))
        action = items[0].action if items else func.__name__
        batch = Batch(action, items, started)
        emit(_summary_result(batch, None))
        return batch

    return wrapper


def record(batch: Batch, params: Optional[dict] = None,
           emit_items: bool = True) -> Batch:
    """Put the batch in the ledger: every item plus one summary record.

    ``emit_items=False`` is for callers whose items already recorded
    themselves (a session's ``run`` emits its own Result, for example);
    then only the summary is added, so nothing is double-counted.
    """
    if params:
        batch.params.update(params)
    if emit_items:
        for item in batch.items:
            emit(item)
    emit(_summary_result(batch, params))
    return batch


def _summary_result(batch: Batch, params: Optional[dict]) -> Result:
    counts = batch.counts
    return Result(
        action=f"{batch.action}.batch",
        target=f"{len(batch.items)} targets",
        status=batch.status,
        data={"targets": len(batch.items), **counts},
        message=batch.summary(),
        engine="batch",
        params=params or {},
    )
