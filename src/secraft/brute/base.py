"""Shared skeleton for credential attacks: loop, three states, one result.

A protocol only provides `attempt(user, secret)`:
    returns True                  -> credentials work
    raises AuthFailed             -> credentials rejected
    raises NoAuth                 -> target needs no authentication
    raises anything else          -> environment/protocol problem

The three-state decision lives here once, instead of once per protocol.

Attempts run in a thread pool (`workers`, default 16, same order of magnitude
as hydra's -t). The candidate list is consumed lazily: only about
`2 * workers` attempts are in flight at once, so a 14M-line wordlist does not
have to fit in memory before the first attempt.

`delay` is a real rate limit: it spaces out the *starts* of attempts globally,
not just how fast results are consumed.
"""

from __future__ import annotations

import threading
import time
from concurrent.futures import FIRST_COMPLETED, ThreadPoolExecutor, wait
from typing import Callable, Iterable, List, Optional, Tuple

from .._guard import as_delay, as_int, as_workers
from ..ledger import emit
from ..result import Result, Status

__all__ = ["AuthFailed", "NoAuth", "brute", "validate_params",
           "DEFAULT_WORKERS"]

DEFAULT_WORKERS = 16

_AUTH_FAILED = "auth"
_NO_AUTH = "noauth"
_OK = "ok"
_ERROR = "error"


class AuthFailed(Exception):
    """Credentials rejected at the protocol level."""


class NoAuth(Exception):
    """Target does not require authentication (e.g. Redis without a secret)."""


def validate_params(max_tries: Optional[int], delay: float,
                    workers: int) -> Tuple[Optional[int], float, int]:
    """Validate the three tuning knobs; raises ValueError with a readable text.

    Protocols that do their own probing before calling `brute` (mongodb,
    http_basic) must call this first, otherwise an invalid value would be
    silently ignored on the early-return path.
    """
    if max_tries is not None:
        max_tries = as_int(max_tries, "max_tries", 1, 10 ** 6)
    delay = as_delay(delay)
    workers = as_workers(workers, DEFAULT_WORKERS, 512)
    return max_tries, delay, workers


class _Pacer:
    """Global spacing between attempt starts (thread-safe)."""

    def __init__(self, delay: float):
        self.delay = delay
        self._lock = threading.Lock()
        self._next = 0.0

    def wait(self) -> None:
        if not self.delay:
            return
        with self._lock:
            now = time.monotonic()
            slot = max(now, self._next)
            self._next = slot + self.delay
        pause = slot - time.monotonic()
        if pause > 0:
            time.sleep(pause)


def _iter_pairs(users: List[str], passwords: List[str],
                max_tries: Optional[int]) -> Iterable[tuple]:
    """Lazy candidate stream: never materialise the whole wordlist."""
    produced = 0
    for user in users:
        for password in passwords:
            if max_tries is not None and produced >= max_tries:
                return
            produced += 1
            yield user, password


def _try_one(attempt: Callable[[str, str], bool],
             username: str, password: str) -> tuple:
    try:
        if attempt(username, password):
            return (_OK, username, password, "")
        return (_AUTH_FAILED, username, password, "")
    except NoAuth:
        return (_NO_AUTH, username, password, "")
    except AuthFailed:
        return (_AUTH_FAILED, username, password, "")
    except Exception as exc:  # noqa: BLE001 - protocol errors are env issues
        return (_ERROR, username, password, f"{type(exc).__name__}: {exc}")


def brute(action: str, protocol: str, host: str, port: int,
          users: List[str], passwords: List[str],
          attempt: Callable[[str, str], bool], timeout: float,
          delay: float = 0.0, max_tries: Optional[int] = None,
          precheck: Optional[Callable[[], bool]] = None,
          workers: int = DEFAULT_WORKERS) -> Result:
    started = time.perf_counter()
    target = f"{host}:{port}" if port else host

    try:
        max_tries, delay, workers = validate_params(max_tries, delay, workers)
    except ValueError as exc:
        return emit(Result(
            action=action, target=target, status=Status.ERROR,
            error=str(exc), elapsed=time.perf_counter() - started,
        ))

    if not users:
        return emit(Result(
            action=action, target=target, status=Status.ERROR,
            error="no username given",
            elapsed=time.perf_counter() - started,
        ))
    if not passwords:
        return emit(Result(
            action=action, target=target, status=Status.ERROR,
            error="no candidate password available",
            hint="pass password=, passwords=[...] or wordlist='path'",
            elapsed=time.perf_counter() - started,
        ))
    if precheck is not None and not precheck():
        return emit(Result(
            action=action, target=target, status=Status.ERROR,
            error=f"cannot connect to {target}",
            hint="the port may be closed; run sec.portscan first",
            engine=protocol, elapsed=time.perf_counter() - started,
        ))

    state = {"started": 0, "failed_auth": 0, "errors": 0, "last_error": ""}
    pacer = _Pacer(delay)
    params = {"workers": workers, "protocol": protocol}

    def _success(username: str, password: str) -> Result:
        return emit(Result(
            action=action, target=target, status=Status.OK,
            data=[{"host": host, "port": port, "protocol": protocol,
                   "user": username, "password": password}],
            message=f"credentials found: {username}:{password}",
            reason=f"hit after {state['started']} attempt(s) started, "
                   f"{workers} in parallel",
            engine=protocol, params=params,
            elapsed=time.perf_counter() - started,
        ))

    def _no_auth() -> Result:
        return emit(Result(
            action=action, target=target, status=Status.OK,
            data=[{"host": host, "port": port, "protocol": protocol,
                   "user": "", "password": ""}],
            message="target requires no authentication "
                    "(unauthenticated access)",
            reason="the server answered a privileged command without "
                   "credentials",
            engine=protocol, params=params,
            elapsed=time.perf_counter() - started,
        ))

    def _finish() -> Result:
        tried = state["started"]
        if tried and state["failed_auth"] == 0 and state["errors"]:
            # Not a single real authentication happened: wrong protocol or network.
            return emit(Result(
                action=action, target=target, status=Status.ERROR, data=[],
                error=f"all {state['errors']} attempt(s) errored: "
                      f"{state['last_error']}",
                hint="check that the service and port match, or raise timeout",
                engine=protocol, params=params,
                elapsed=time.perf_counter() - started,
            ))
        return emit(Result(
            action=action, target=target, status=Status.EMPTY, data=[],
            message=f"no credentials found, tried {tried}",
            reason=(f"{state['failed_auth']} explicit rejection(s)"
                    + (f", {state['errors']} error(s) "
                       f"(last: {state['last_error']})"
                       if state["errors"] else ""))
            if tried else "nothing was attempted",
            hint="try a bigger wordlist, or check that password auth is enabled",
            engine=protocol, params=params,
            elapsed=time.perf_counter() - started,
        ))

    queue = _iter_pairs(users, passwords, max_tries)

    if workers == 1:
        for username, password in queue:
            pacer.wait()
            state["started"] += 1
            kind, user, pwd, err = _try_one(attempt, username, password)
            if kind == _OK:
                return _success(user, pwd)
            if kind == _NO_AUTH:
                return _no_auth()
            if kind == _AUTH_FAILED:
                state["failed_auth"] += 1
            else:
                state["errors"] += 1
                state["last_error"] = err
        return _finish()

    stop = threading.Event()
    lock = threading.Lock()

    def worker(username: str, password: str) -> tuple:
        if stop.is_set():
            return (_AUTH_FAILED, username, password, "")
        # Pacing happens after the first stop check; a hit during the wait must
        # not let the queued attempt go out anyway (account lockout, IDS).
        pacer.wait()
        if stop.is_set():
            return (_AUTH_FAILED, username, password, "")
        with lock:
            state["started"] += 1
        return _try_one(attempt, username, password)

    pool = ThreadPoolExecutor(max_workers=workers)
    inflight = {}
    exhausted = False
    window = max(1, workers * 2)

    def submit_one() -> bool:
        nonlocal exhausted
        try:
            pair = next(queue)
        except StopIteration:
            exhausted = True
            return False
        inflight[pool.submit(worker, *pair)] = pair
        return True

    try:
        for _ in range(window):
            if not submit_one():
                break
        while inflight:
            done, _pending = wait(inflight, return_when=FIRST_COMPLETED)
            for future in done:
                inflight.pop(future, None)
                if future.cancelled():
                    continue
                kind, username, password, err = future.result()
                if kind == _OK or kind == _NO_AUTH:
                    stop.set()
                    for pending in inflight:
                        pending.cancel()
                    return _success(username, password) if kind == _OK \
                        else _no_auth()
                if kind == _AUTH_FAILED:
                    state["failed_auth"] += 1
                else:
                    state["errors"] += 1
                    state["last_error"] = err
                if not exhausted:
                    submit_one()
        return _finish()
    finally:
        # Do not block on in-flight attempts after a hit.
        stop.set()
        pool.shutdown(wait=False, cancel_futures=True)
