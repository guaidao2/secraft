"""Log and report: Result, log and report are three faces of one record.

    print(r)        one call, as a table
    sec.log()       what happened along the way
    sec.report()    something you can hand over
"""

from __future__ import annotations

import threading
from datetime import datetime
from typing import List, Optional

from .result import Result, Status

__all__ = ["emit", "log", "report", "records", "clear"]

_lock = threading.RLock()
_records: List[Result] = []
_MAX_RECORDS = 2000


def emit(result: Result) -> Result:
    """Record a Result and return it unchanged, so `return emit(...)` works.

    Args:
        result: the Result to append to the call log.

    Returns:
        The very same object, which is what makes `return emit(r)` a one-line
        habit instead of two.

    Example:
        >>> from secraft.ledger import emit
        >>> from secraft.result import Result
        >>> emit(Result(action="demo"))  # now shows up in sec.log()
        Result(action='demo', target='', status='ok', n=0)
    """
    with _lock:
        _records.append(result)
        if len(_records) > _MAX_RECORDS:
            del _records[: len(_records) - _MAX_RECORDS]
    return result


def records(limit: Optional[int] = None) -> List[Result]:
    """Return the recorded Results, oldest first.

    Args:
        limit: only the last N. None means all of them, up to the 2000-record
            cap.

    Returns:
        A new list of Result objects, so editing the list does not affect the
        log itself.

    Example:
        >>> [r.action for r in sec.records(limit=3)]
        ['portscan', 'banner', 'http']
    """
    with _lock:
        data = list(_records)
    if limit is not None and limit > 0:
        data = data[-limit:]
    return data


def clear() -> None:
    """Forget every recorded Result.

    Handy in a long session or when a report should cover one phase only. The
    log keeps at most 2000 records on its own, so clearing is about scope,
    not memory.

    Returns:
        None.

    Example:
        >>> sec.clear_log()      # clear() is exported under this name
        >>> sec.log()
        (no calls recorded yet)
    """
    with _lock:
        _records.clear()


def _line(r: Result) -> str:
    stamp = r.started.strftime("%H:%M:%S")
    status = {Status.OK: "ok   ", Status.EMPTY: "empty", Status.ERROR: "error"}[
        r.status
    ]
    cost = f"{r.elapsed:.2f}s" if r.elapsed else "-"
    summary = r.summary or r.message or r.error or ""
    if len(summary) > 60:
        summary = summary[:57] + "..."
    return f"[{stamp}] {r.action:<10} {r.target:<18} {status} {cost:>7}  {summary}".rstrip()


def log(limit: Optional[int] = None, file: Optional[str] = None,
        clear: bool = False) -> str:
    """Print the call log and return it as text.

    Args:
        limit: only the last N calls. None means all of them.
        file: also write the same text to this path (UTF-8). Parent
            directories are not created for you.
        clear: wipe the log after printing, so the next script starts clean.
            Default False.

    Returns:
        The log as one string, header line included. When nothing has run
        yet the string is "(no calls recorded yet)".

    Example:
        >>> sec.log()
        ── secraft call log (2)─────────────────
        [14:02:11] portscan   192.168.1.1      ok      1.20s  22/ssh 80/http
        [14:02:13] http       example.com      empty   -      no open port
        >>> sec.log(file="run.log", clear=True)

    Note:
        The log is in memory and keeps the last 2000 calls. sec.clear_log()
        empties it.
    """
    data = records(limit)
    if not data:
        text = "(no calls recorded yet)"
    else:
        header = f"── secraft call log ({len(data)})" + "─" * 18
        text = "\n".join([header] + [_line(r) for r in data])
    print(text)
    if file:
        with open(file, "w", encoding="utf-8") as fh:
            fh.write(text + "\n")
    if clear:
        _sync_clear()
    return text


def _sync_clear() -> None:
    with _lock:
        _records.clear()


def report(path: Optional[str] = None,
           title: str = "secraft scan report") -> str:
    """Build a Markdown report of every call so far.

    Args:
        path: also write the report there. None means return the text only.
        title: the H1 heading, default "secraft scan report".

    Returns:
        The report as a Markdown string: a summary line with the counts of
        done / empty / failed, one table row per call, and a "Failures"
        section that repeats the error and hint of anything that failed.

    Example:
        >>> text = sec.report()
        >>> print(text[:40])
        # secraft scan report
        >>> sec.report("report.md")      # also write it to disk

    Note:
        It reports only what went through secraft in this process. Calls
        made by your own code with requests or socket are not in here.
    """
    data = records()
    ok = sum(1 for r in data if r.status == Status.OK)
    empty = sum(1 for r in data if r.status == Status.EMPTY)
    err = sum(1 for r in data if r.status == Status.ERROR)

    lines = [f"# {title}", ""]
    lines.append(f"- Generated: {_now()}")
    lines.append(
        f"- Records: {len(data)} (done {ok} / empty {empty} / failed {err})")
    lines.append("")

    if not data:
        lines.append("_No calls recorded yet._")
    else:
        lines.append("## Calls")
        lines.append("")
        lines.append(
            "| Time | Action | Target | Status | Elapsed | Result |")
        lines.append("| --- | --- | --- | --- | --- | --- |")
        for r in data:
            lines.append(
                "| {} | {} | {} | {} | {} | {} |".format(
                    r.started.strftime("%H:%M:%S"),
                    _cell(r.action),
                    _cell(r.target),
                    _label(r.status),
                    f"{r.elapsed:.2f}s" if r.elapsed else "-",
                    _cell(r.message or r.error or r.summary or ""),
                )
            )
        fails = [r for r in data if r.status == Status.ERROR]
        if fails:
            lines.append("")
            lines.append("## Failures")
            lines.append("")
            for r in fails:
                lines.append(
                    f"- **{r.action} {r.target}**: {r.error or r.message}")
                if r.hint:
                    lines.append(f"  - Hint: {r.hint}")

    text = "\n".join(lines) + "\n"
    if path:
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(text)
    return text


def _label(status: str) -> str:
    return {Status.OK: "done", Status.EMPTY: "empty", Status.ERROR: "failed"}.get(
        status, status
    )


def _cell(value: str) -> str:
    return str(value).replace("|", "\\|").replace("\n", " ")


def _now() -> str:
    return datetime.now().strftime("%Y-%m-%d %H:%M:%S")
