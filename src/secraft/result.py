"""Result —— the single object every secraft action returns.

Design goal: printing it should explain what happened.
The three-state model is the core: done / done-but-empty / failed.
"host is up but nothing is open" and "the library itself broke" must look
different, otherwise users cannot tell a quiet target from a bug.
"""

from __future__ import annotations

import json as _json
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any, Iterator, Optional, Sequence

__all__ = ["Result", "Status"]


class Status:
    """The three mutually exclusive states a Result can be in.

    Attributes:
        OK: finished, and there is a result.
        EMPTY: finished, and the result is genuinely empty.
        ERROR: did not finish - permissions, missing dependency, bad input.

    Example:
        >>> from secraft import Status
        >>> Status.OK
        'ok'
    """

    OK = "ok"        # finished, and there is a result
    EMPTY = "empty"  # finished, but the result is empty (host up, no open ports)
    ERROR = "error"  # did not finish (permissions, missing deps, parse errors)


_WIDTH = 54

_LABELS = {
    Status.OK: "done",
    Status.EMPTY: "done, empty",
    Status.ERROR: "failed",
}


@dataclass
class Result:
    """A complete record of one action: what ran, what happened, what to do.

    Printing it gives a small table with the status, the message, the reason
    and a hint. The point is that a question like "did it work?" has one
    answer in one place instead of five return types.

    Attributes:
        r.ok / r.found / r.empty / r.failed: the state checks. r.ok is true for
            both done states; r.found means done with a result.
        r.data: the structured result - a list of dicts for most actions.
        r.raw: the underlying object (requests.Response, bytes, ...).
        r.message: one-line conclusion, already meant for printing.
        r.reason: why the library concluded that.
        r.hint: what to try next, when there is something worth trying.
        r.ports: every open port, ascending, extracted from r.data.
        r.text: response body as text; r.status_code: HTTP status when there
            is one.

    Example:
        >>> r = sec.portscan("192.168.1.1")
        >>> print(r)
        ── portscan 192.168.1.1 ────────────────────────
         Status   done
         Elapsed  1.20s   engine connect
         Message  host is up, 2 port(s) open
         Reason   probed 100 ports: 2 open, 43 closed, 55 no response
         Result   22/ssh  80/http
        >>> r.found, 22 in r
        (True, True)

    Note:
        An empty result is still a ran-call: `if r:` is true for both done
        states, so prefer r.found when you need "there is something here".
    """

    action: str = ""
    target: str = ""
    status: str = Status.OK
    data: Any = None
    raw: Any = None
    message: str = ""
    reason: str = ""
    hint: str = ""
    engine: str = ""
    error: str = ""
    elapsed: float = 0.0
    started: datetime = field(default_factory=datetime.now)
    params: dict = field(default_factory=dict)

    # ---------------------------------------------------------------- state
    @property
    def ok(self) -> bool:
        return self.status != Status.ERROR

    @property
    def found(self) -> bool:
        return self.status == Status.OK

    @property
    def empty(self) -> bool:
        return self.status == Status.EMPTY

    @property
    def failed(self) -> bool:
        return self.status == Status.ERROR

    def __bool__(self) -> bool:
        # Only a failure is falsy; an empty result still "ran".
        return self.status != Status.ERROR

    def __len__(self) -> int:
        try:
            return len(self.data)  # type: ignore[arg-type]
        except TypeError:
            return 0

    def __iter__(self) -> Iterator[Any]:
        if isinstance(self.data, (dict, list, tuple, set)):
            return iter(self.data)
        return iter(())

    def __contains__(self, item: Any) -> bool:
        """So `22 in r` works directly."""
        if isinstance(self.data, dict):
            return item in self.data
        if isinstance(self.data, (list, tuple, set)):
            for x in self.data:
                if x == item:
                    return True
                if isinstance(x, dict) and item in x.values():
                    return True
        return False

    # ---------------------------------------------------------------- views
    @property
    def ports(self) -> list:
        """All open ports, ascending."""
        out = []
        if isinstance(self.data, (list, tuple)):
            for x in self.data:
                if isinstance(x, int):
                    out.append(x)
                elif isinstance(x, dict) and x.get("state") == "open" and "port" in x:
                    out.append(int(x["port"]))
        return sorted(set(out))

    @property
    def text(self) -> str:
        # Body first: the raw module keeps the whole response (headers included),
        # but .text should always be the body.
        if isinstance(self.data, dict) and isinstance(self.data.get("text"), str):
            return self.data["text"]
        raw_text = getattr(self.raw, "text", None)
        if isinstance(raw_text, str):
            return raw_text
        if isinstance(self.raw, (bytes, bytearray)):
            return bytes(self.raw).decode("utf-8", "replace")
        return ""

    @property
    def content(self) -> bytes:
        raw_content = getattr(self.raw, "content", None)
        if isinstance(raw_content, (bytes, bytearray)):
            return bytes(raw_content)
        if isinstance(self.raw, (bytes, bytearray)):
            return bytes(self.raw)
        text = self.text
        return text.encode("utf-8", "replace") if text else b""

    @property
    def status_code(self) -> Optional[int]:
        code = getattr(self.raw, "status_code", None)
        if isinstance(code, int):
            return code
        if isinstance(self.data, dict):
            code = self.data.get("status")
            if isinstance(code, int):
                return code
        return None

    def json(self, **kwargs: Any) -> Any:
        """Parse the response body as JSON."""
        fn = getattr(self.raw, "json", None)
        if callable(fn):
            return fn(**kwargs)
        return _json.loads(self.text, **kwargs)

    def __getattr__(self, name: str) -> Any:
        # Only reached when normal lookup fails; forward unknown attributes to
        # raw so r.headers / r.cookies keep working.
        if name.startswith("__"):
            raise AttributeError(name)
        raw = self.__dict__.get("raw")
        if raw is not None and hasattr(raw, name):
            return getattr(raw, name)
        raise AttributeError(
            f"Result has no attribute {name!r}. Available: ok/found/empty/failed, "
            f"data, message, reason, hint, raw, ports, text, status_code"
        )

    # ---------------------------------------------------------------- display
    @property
    def summary(self) -> str:
        return self._summarize()

    def _summarize(self) -> str:
        d = self.data
        if d is None:
            return ""
        if isinstance(d, dict):
            return "  ".join(f"{k}={v}" for k, v in list(d.items())[:6])
        if isinstance(d, (list, tuple, set)):
            items = list(d)
            if not items:
                return "none"
            parts = [self._one(x) for x in items[:8]]
            s = "  ".join(parts)
            if len(items) > 8:
                s += f"  ...({len(items)} total)"
            return s
        return str(d)[:160]

    @staticmethod
    def _one(x: Any) -> str:
        if isinstance(x, dict):
            if "port" in x:
                svc = x.get("service") or ""
                head = f"{x['port']}/{svc}" if svc else str(x["port"])
                banner = str(x.get("banner") or "").strip()
                if banner:
                    head += "  " + banner.splitlines()[0][:60]
                return head
            if "sub" in x:
                return str(x["sub"])
            if "user" in x:
                return f"{x.get('user')}:{x.get('password', '')}"
            if "payload" in x:
                return f"{x['payload']} -> {x.get('status', '')}"
            if "type" in x and "data" in x:
                # DNS records: show "A 93.184.215.14" / "MX 10 mail.xxx"
                return f"{x['type']} {x['data']}"
            return ",".join(f"{k}={v}" for k, v in list(x.items())[:2])
        return str(x)

    def render(self) -> str:
        head = f"── {self.action} {self.target}".rstrip()
        pad = max(_WIDTH - len(head), 3)
        lines = [head + " " + "─" * pad]

        def add(key: str, value: Any) -> None:
            if value is None or value == "":
                return
            lines.append(f" {key:<9}{value}")

        add("Status", _LABELS.get(self.status, self.status))

        meta = []
        if self.elapsed:
            meta.append(f"{self.elapsed:.2f}s")
        if self.engine:
            meta.append(f"engine {self.engine}")
        if meta:
            add("Elapsed", "   ".join(meta))

        add("Message", self.message)
        add("Reason", self.reason)
        add("Error", self.error)
        add("Hint", self.hint)

        body = self._summarize()
        if body:
            add("Result", body)
        return "\n".join(lines)

    def __str__(self) -> str:
        return self.render()

    def __repr__(self) -> str:
        return (
            f"Result(action={self.action!r}, target={self.target!r}, "
            f"status={self.status!r}, n={len(self)})"
        )

    # ---------------------------------------------------------------- views
    def table(self, columns: Optional[Sequence[str]] = None,
              max_col: int = 48, limit: Optional[int] = None) -> str:
        """Render r.data as an aligned table, one row per record.

        Args:
            columns: field names to show; default is the keys of the first
                record, in insertion order.
            max_col: truncate any cell longer than this many characters.
            limit: show at most this many rows; None shows all of them.

        Returns:
            A multi-line string. Data that is not a list of dicts falls back
            to the normal single-line summary, so this is always safe to call.

        Example:
            >>> print(sec.subdomain("example.com").table())
            sub                  ips
            -------------------  -----------------------------
            ad.example.com       104.1.2.3, 104.1.2.4
            api.example.com      104.1.2.5
        """
        rows = self.data
        if isinstance(rows, dict):
            rows = [rows]
        if not isinstance(rows, (list, tuple)) or not rows:
            return self.render()
        rows = [row for row in rows if isinstance(row, dict)]
        if not rows:
            return self.render()

        names = list(columns) if columns else list(rows[0].keys())
        names = [name for name in names if any(name in row for row in rows)]
        if not names:
            return self.render()

        def cell(value: Any) -> str:
            if isinstance(value, (list, tuple, set)):
                text = ", ".join(str(v) for v in value)
            elif isinstance(value, dict):
                text = ", ".join(f"{k}={v}" for k, v in value.items())
            else:
                text = "" if value is None else str(value)
            text = text.replace("\\n", " ").replace("\\r", " ")
            if max_col and len(text) > max_col:
                text = text[:max_col - 1] + "…"
            return text

        body = [[cell(row.get(name, "")) for name in names] for row in rows]
        if limit is not None:
            body = body[:limit]
        widths = [
            max(len(names[i]), *(len(line[i]) for line in body)) if body
            else len(names[i])
            for i in range(len(names))
        ]
        header = "  ".join(names[i].ljust(widths[i]) for i in range(len(names)))
        rule = "  ".join("-" * widths[i] for i in range(len(names)))
        lines = [header.rstrip(), rule]
        for line in body:
            lines.append("  ".join(line[i].ljust(widths[i])
                                   for i in range(len(names))).rstrip())
        if limit is not None and len(rows) > limit:
            lines.append(f"… ({len(rows)} rows, showing {limit})")
        return "\n".join(lines)

    # ---------------------------------------------------------------- export
    def to_dict(self) -> dict:
        return {
            "action": self.action,
            "target": self.target,
            "status": self.status,
            "message": self.message,
            "reason": self.reason,
            "hint": self.hint,
            "engine": self.engine,
            "error": self.error,
            "elapsed": round(self.elapsed, 3),
            "time": self.started.strftime("%Y-%m-%d %H:%M:%S"),
            "summary": self.summary,
            "data": self.data if _jsonable(self.data) else str(self.data)[:500],
        }


def _jsonable(obj: Any) -> bool:
    try:
        _json.dumps(obj)
        return True
    except (TypeError, ValueError):
        return False
