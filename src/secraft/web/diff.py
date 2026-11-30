"""Compare two responses and say what changed.

This is the judgement half of fuzz, pulled out so a script can reuse it:
"is this response the same as the control one, and if not, how?". It reports
observations (status, size, body similarity) and never decides that a
difference is a vulnerability - that call stays with you.
"""

from __future__ import annotations

import difflib
from typing import Any, List, Optional

from .._guard import guard
from ..ledger import emit
from ..result import Result, Status

__all__ = ["diff", "similarity"]


def _body(value: Any) -> str:
    if isinstance(value, Result):
        return value.text
    if isinstance(value, (bytes, bytearray)):
        return bytes(value).decode("utf-8", "replace")
    if isinstance(value, str):
        return value
    raise TypeError(f"cannot compare {type(value).__name__}")


def _status(value: Any) -> Optional[int]:
    return value.status_code if isinstance(value, Result) else None


def _size(value: Any) -> int:
    if isinstance(value, (bytes, bytearray)):
        return len(bytes(value))
    return len(_body(value).encode("utf-8", "replace"))


def similarity(left: Any, right: Any) -> float:
    """Body similarity between two responses, 0..1."""
    a, b = _body(left), _body(right)
    if not a and not b:
        return 1.0
    return difflib.SequenceMatcher(None, a, b).quick_ratio()


@guard("web.diff")
def diff(left: Any, right: Any, similarity_floor: float = 0.90,
         size_tolerance: Optional[float] = None) -> Result:
    """Compare two responses (each a Result, a bytes body or a str body).

    Args:
        left: the reference response.
        right: the response to compare against it.
        similarity_floor: below this body similarity, content counts as
            changed. Default 0.90.
        size_tolerance: fractional length tolerance; default 10% with a
            20-byte floor, the same rule fuzz uses.

    Returns:
        A Result whose data holds status, length and similarity for both
        sides, plus ``changed`` and ``why`` ("status,size,content"). r.message
        summarises it. Nothing here claims a vulnerability.

    Example:
        >>> base = sec.http.get("http://192.168.1.10/item.php?id=1")
        >>> test = sec.http.get("http://192.168.1.10/item.php?id=1'")
        >>> d = sec.web.diff(base, test)
        >>> d.data["changed"], d.data["why"]
        (True, "status,size")
    """
    left_status, right_status = _status(left), _status(right)
    left_size, right_size = _size(left), _size(right)
    sim = similarity(left, right)
    frac = 0.10 if size_tolerance is None else float(size_tolerance)
    tol = max(20.0, left_size * frac)

    why: List[str] = []
    if left_status is not None and right_status is not None \
            and left_status != right_status:
        why.append("status")
    if abs(right_size - left_size) > tol:
        why.append("size")
    if sim < similarity_floor:
        why.append("content")

    data = {
        "status": [left_status, right_status],
        "length": [left_size, right_size],
        "similarity": round(sim, 3),
        "changed": bool(why),
        "why": ",".join(why),
    }
    message = "responses differ: " + data["why"] if why else \
        "responses match (status, size and body)"
    return emit(Result(
        action="web.diff", target="left vs right", status=Status.OK,
        data=data, message=message,
        reason=f"similarity {sim:.2f}, size tolerance {tol:.0f} bytes",
        engine="difflib",
    ))
