"""Outer guard: turn any surprise into a Result, never let exceptions escape."""

from __future__ import annotations

import functools
import inspect
import math
from typing import Any, Callable

from .ledger import emit
from .result import Result, Status

__all__ = ["guard", "as_port", "as_timeout", "as_workers", "as_int",
           "as_delay", "ProgrammingError"]


class ProgrammingError(TypeError):
    """A mistake in the caller's code (wrong keyword, bad argument).

    The guard turns unexpected exceptions into Results, but this one is a bug
    in the script, not a condition to report: it must reach the user as a
    traceback instead of a Result nobody prints.
    """

_HINT = (
    "check the arguments: port 1-65535, timeout > 0, "
    "URL needs http:// or https://"
)


def guard(action: str = "", target_index: int = 0) -> Callable:
    """Turn unexpected exceptions into Result(ERROR).

    target_index picks which positional argument is "the target" for
    attribution in log/report; don't guess with args[0] -- http.request's
    first argument is the method, not the URL.
    """

    def decorator(func: Callable) -> Callable:
        try:
            signature = inspect.signature(func)
        except (TypeError, ValueError):  # pragma: no cover - builtins etc.
            signature = None

        @functools.wraps(func)
        def wrapper(*args: Any, **kwargs: Any) -> Result:
            # A wrong keyword or a missing argument is a bug in *your* script,
            # not an environment problem: fail loudly instead of returning a
            # Result nobody prints. (This is how "wordlists=" used to vanish.)
            if signature is not None:
                try:
                    signature.bind(*args, **kwargs)
                except TypeError as exc:
                    raise ProgrammingError(f"{func.__name__}: {exc}") from None
            try:
                return func(*args, **kwargs)
            except ProgrammingError:
                raise
            except (ValueError, TypeError, OverflowError, OSError,
                    UnicodeError, ImportError, RuntimeError) as exc:  # noqa: BLE001
                target = ""
                if len(args) > target_index:
                    target = args[target_index]
                else:
                    for key in ("target", "url", "host", "name", "domain"):
                        if key in kwargs:
                            target = kwargs[key]
                            break
                return emit(Result(
                    action=action or func.__name__,
                    target=str(target),
                    status=Status.ERROR,
                    error=f"{type(exc).__name__}: {exc}",
                    hint=_HINT,
                ))

        return wrapper

    return decorator


# ---------------------------------------------------------------- validation
def as_int(value: Any, name: str, low: int, high: int) -> int:
    if isinstance(value, bool):
        raise ValueError(f"{name} can't be a bool")
    if isinstance(value, float):
        if not value.is_integer():
            raise ValueError(f"{name} must be an integer, got {value!r}")
        value = int(value)
    try:
        number = int(value)
    except (TypeError, ValueError):
        raise ValueError(f"{name} must be an integer, got {value!r}") from None
    if number < low or number > high:
        raise ValueError(f"{name} must be between {low} and {high}, got {number}")
    return number


def as_port(value: Any, name: str = "port", allow_zero: bool = False) -> int:
    low = 0 if allow_zero else 1
    return as_int(value, name, low, 65535)


def as_timeout(value: Any, name: str = "timeout", default: float = 10.0) -> float:
    if value is None:
        return default
    try:
        number = float(value)
    except (TypeError, ValueError):
        raise ValueError(f"{name} must be a number, got {value!r}") from None
    if not math.isfinite(number):
        raise ValueError(f"{name} must be a finite number, got {value}")
    if number <= 0:
        raise ValueError(f"{name} must be greater than 0, got {value}")
    return number


def as_workers(value: Any, default: int = 50, maximum: int = 1000) -> int:
    if value is None:
        return default
    return as_int(value, "workers", 1, maximum)


def as_delay(value: Any, default: float = 0.0) -> float:
    """Delay between attempts: non-negative and finite."""
    if value is None:
        return default
    try:
        number = float(value)
    except (TypeError, ValueError):
        raise ValueError(f"delay must be a number, got {value!r}") from None
    if not math.isfinite(number):
        raise ValueError(f"delay must be a finite number, got {value}")
    if number < 0:
        raise ValueError(f"delay can't be negative, got {number}")
    return number
