"""Send payloads through one FUZZ marker and say which responses changed.

This is a primitive, not a scanner: it reports what it observed and leaves the
verdict to you. The reference point is a set of control requests (the same URL
with the marker set to a harmless value), so a page that changes on its own --
a clock, a CSRF token, a rotating banner -- is measured as noise instead of
being reported as a finding.

Each row carries:

    differs     whether it fell outside the control envelope
    why         which signals fired: reflection, status, size, content
    similarity  how close its body is to the control body (0..1)

No severity, no confidence tiers: those belong to a scanner, not to a library.
"""

from __future__ import annotations

import difflib
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import Any, Iterable, List, Optional

import requests

from .._guard import as_int, as_timeout, as_workers, guard
from ..ledger import emit
from ..result import Result, Status
from ..util.wordlist import as_list
from .http import DEFAULT_TIMEOUT, DEFAULT_UA

__all__ = ["fuzz", "DEFAULT_PAYLOADS", "FUZZ"]

FUZZ = "FUZZ"

DEFAULT_PAYLOADS = [
    "'",
    '"',
    "1'",
    '1"',
    "1 AND 1=1",
    "1 AND 1=2",
    "<script>alert(1)</script>",
    "../../../etc/passwd",
    "${7*7}",
    "{{7*7}}",
    "%00",
    "-1",
]

_MAX_BODY = 8192
# How alike two control responses must be before body comparison is trusted.
_NOISE_FLOOR = 0.90


def _similarity(a: str, b: str) -> float:
    """How alike two bodies are, 0..1 (cheap character-multiset ratio)."""
    if not a and not b:
        return 1.0
    return difflib.SequenceMatcher(None, a, b).quick_ratio()


def _replace(value: Any, payload: str, keyword: str) -> Any:
    if isinstance(value, str):
        return value.replace(keyword, payload, 1)
    if isinstance(value, dict):
        return {k: _replace(v, payload, keyword) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [_replace(v, payload, keyword) for v in value]
    return value


def _one(url: str, payload: str, method: str, keyword: str,
         data: Any, headers: dict, timeout: float) -> dict:
    started = time.perf_counter()
    target_url = _replace(url, payload, keyword)
    target_data = _replace(data, payload, keyword) if data is not None else None
    try:
        resp = requests.request(
            method=method,
            url=target_url,
            data=target_data,
            headers=headers,
            timeout=timeout,
            verify=False,
            allow_redirects=True,
        )
        return {
            "payload": payload,
            "status": resp.status_code,
            "length": len(resp.content),
            "time": round(time.perf_counter() - started, 3),
            "error": "",
            "body": resp.text[:_MAX_BODY],
        }
    except requests.exceptions.RequestException as exc:
        return {
            "payload": payload,
            "status": None,
            "length": 0,
            "time": round(time.perf_counter() - started, 3),
            "error": type(exc).__name__,
            "body": "",
        }


def _contains(obj: Any, keyword: str) -> bool:
    if isinstance(obj, str):
        return keyword in obj
    if isinstance(obj, dict):
        return any(_contains(v, keyword) for v in obj.values())
    if isinstance(obj, (list, tuple)):
        return any(_contains(v, keyword) for v in obj)
    return False


def _envelope(controls: List[dict]) -> dict:
    """Describe what "normal" looked like across the control requests."""
    statuses = {c["status"] for c in controls}
    sizes = [c["length"] for c in controls]
    min_size, max_size = min(sizes), max(sizes)
    tol = max(20, 0.1 * (sum(sizes) / len(sizes)))
    noise = 1.0
    if len(controls) >= 2:
        # Every pair, not just neighbours: A~B and B~C can both be high while
        # A and C are far apart, and that gap is the real noise floor.
        noise = min(_similarity(controls[i]["body"], controls[j]["body"])
                    for i in range(len(controls))
                    for j in range(i + 1, len(controls)))
    return {
        "statuses": statuses,
        "min": min_size,
        "max": max_size,
        "tol": tol,
        "noise": noise,
        "unstable": (max_size - min_size) > tol or noise < _NOISE_FLOOR,
        "ref_body": controls[0]["body"],
    }


@guard("fuzz")
def fuzz(url: str, payloads: Optional[Iterable[str]] = None,
         method: str = "GET", keyword: str = FUZZ, data: Any = None,
         headers: Optional[dict] = None, timeout: float = DEFAULT_TIMEOUT,
         workers: int = 10, baseline: Optional[str] = "1",
         baseline_samples: int = 3, include_body: bool = False) -> Result:
    """Replace the FUZZ marker with each payload and compare to controls.

    Args:
        url: URL containing the marker, e.g.
            "http://192.168.1.10/item.php?id=FUZZ".
        payloads: where the candidates come from. None uses DEFAULT_PAYLOADS,
            a dozen common probes. You may pass a list, a wordlist file path,
            or a newline-separated string; a bare string is one payload, never
            split into characters.
        method: HTTP method, default "GET".
        keyword: the marker to replace, default "FUZZ".
        data: optional form body whose values are also searched for the marker.
        headers: extra request headers.
        timeout: seconds per request, default 10.
        workers: parallel requests, default 10, capped at 50.
        baseline: value substituted for the marker in the control requests.
            Default "1". Pass None to skip controls and compare payloads with
            each other instead (weaker).
        baseline_samples: how many control requests to send, default 3. More
            than one is what lets a dynamic page register as noise. These are
            real requests: on an endpoint that counts login failures, sends
            one-time codes or rate-limits by IP, they consume the same budget
            as the payloads. Lower the sample count, or pass baseline=None,
            when that matters.
        include_body: keep each response body in r.data (truncated to 8 KB).
            Off by default: a 10k-line wordlist would otherwise pin tens of
            megabytes and the ledger keeps recent Results around.

    Returns:
        A Result. r.data is a list of per-payload dicts with payload, status,
        length, time, error, similarity, why and differs (plus body when
        include_body=True). r.failed means no request completed at all.

    Example:
        >>> r = sec.fuzz("http://192.168.1.10/item.php?id=FUZZ",
        ...              payloads=["1", "1'", "1 AND 1=2"])
        >>> [row["payload"] for row in r.data if row["differs"]]
        ["1'"]

    Note:
        A difference is a hint, not a finding: decide what it means yourself.
        The controls define "normal"; if they disagree with each other (noisy
        page, rate limit, expiring login), body comparison is switched off and
        r.reason says so instead of pretending the result is clean.
    """
    started = time.perf_counter()
    action = "fuzz"
    timeout = as_timeout(timeout, "timeout", DEFAULT_TIMEOUT)
    workers = as_workers(workers, 10, 50)
    baseline_samples = as_int(baseline_samples, "baseline_samples", 1, 10)
    payload_list = as_list(DEFAULT_PAYLOADS if payloads is None else payloads)
    if not payload_list:
        return emit(Result(
            action=action, target=str(url), status=Status.ERROR,
            error="payload list is empty",
            hint="omit payloads to use the default 12, or pass at least one",
            elapsed=time.perf_counter() - started,
        ))

    if keyword not in url and not _contains(data, keyword):
        return emit(Result(
            action=action, target=url, status=Status.ERROR,
            error=f"neither the URL nor data contains the {keyword!r} marker",
            hint=f'for example "http://x/?id={keyword}", '
                 f'or data={{"name": "{keyword}"}}',
            elapsed=time.perf_counter() - started,
        ))

    merged = {"User-Agent": DEFAULT_UA}
    if headers:
        merged.update(headers)

    # Controls first: they describe the page before any payload touches it.
    controls: List[dict] = []
    control_note = ""
    if baseline is not None:
        for _ in range(baseline_samples):
            probe = _one(url, str(baseline), method.upper(), keyword, data,
                         merged, timeout)
            if probe.get("status") is not None:
                controls.append(probe)
        if controls:
            control_note = (f"{len(controls)}/{baseline_samples} control "
                            f"request(s) succeeded with marker={baseline!r}")
        else:
            control_note = "all control requests failed"

    results: List[dict] = []
    with ThreadPoolExecutor(max_workers=workers) as pool:
        futures = [
            pool.submit(_one, url, p, method.upper(), keyword, data, merged,
                        timeout)
            for p in payload_list
        ]
        for fut in as_completed(futures):
            try:
                results.append(fut.result())
            except Exception as exc:  # noqa: BLE001
                results.append({"payload": "?", "status": None, "length": 0,
                                "time": 0.0, "error": type(exc).__name__,
                                "body": ""})

    order = {p: i for i, p in enumerate(payload_list)}
    results.sort(key=lambda x: order.get(x["payload"], 999))

    good = [r for r in results if r["status"] is not None]
    if not good:
        first_err = results[0]["error"] if results else ""
        return emit(Result(
            action=action, target=url, status=Status.ERROR,
            error="every payload failed",
            hint="first make sure this URL opens in a browser" + (
                f" (last error: {first_err})" if first_err else ""),
            elapsed=time.perf_counter() - started,
        ))

    if controls:
        env = _envelope(controls)
        use_content = not env["unstable"]
        for row in good:
            status_shift = row["status"] not in env["statuses"]
            size_shift = (row["length"] < env["min"] - env["tol"]
                          or row["length"] > env["max"] + env["tol"])
            # Closest control, not the first one: any member of the control
            # distribution is "normal".
            similarity = max(_similarity(row["body"], c["body"])
                             for c in controls)
            content_shift = use_content and similarity < _NOISE_FLOOR
            # Reflection means the payload appeared *more often* than it
            # already does in the control page. A payload equal to the
            # control value is not evidence of anything.
            payload = row["payload"]
            seen_before = max(c["body"].count(payload) for c in controls)                 if payload else 0
            reflection = bool(payload) and row["body"].count(payload) > seen_before

            why = []
            if reflection:
                why.append("reflection")
            if status_shift:
                why.append("status")
            if size_shift:
                why.append("size")
            if content_shift:
                why.append("content")
            row["similarity"] = round(similarity, 3)
            row["why"] = ",".join(why)
            row["differs"] = bool(why)

        if env["unstable"]:
            reason = (f"{control_note}; the controls themselves vary "
                      f"(status {sorted(env['statuses'])}, "
                      f"{env['min']}-{env['max']} bytes, similarity "
                      f"{env['noise']:.2f}), so body comparison is off and "
                      f"only clear outliers are meaningful")
        else:
            reason = (f"{control_note}; normal is HTTP {sorted(env['statuses'])}, "
                      f"{env['min']}-{env['max']} bytes, similarity >= "
                      f"{env['noise']:.2f}")
        if max(env["statuses"]) >= 400:
            reason += ("; the control itself returned an error status, "
                       "so check the baseline value")
    else:
        # No usable control: compare payloads with each other instead.
        lengths = sorted(r["length"] for r in good)
        median_len = lengths[len(lengths) // 2]
        counts: dict = {}
        for r in good:
            counts[r["status"]] = counts.get(r["status"], 0) + 1
        top = max(counts.values())
        tied = [s for s, n in counts.items() if n == top]
        if len(tied) == 1:
            mode_status = tied[0]
        else:
            twos = [s for s in tied if isinstance(s, int) and 200 <= s < 300]
            mode_status = twos[0] if len(twos) == 1 else None
        use_size = len(good) >= 3

        for row in good:
            status_shift = mode_status is not None and row["status"] != mode_status
            size_shift = use_size and \
                abs(row["length"] - median_len) > max(20, median_len * 0.1)
            reflection = bool(row["payload"]) and row["payload"] in row["body"]
            why = []
            if reflection:
                why.append("reflection")
            if status_shift:
                why.append("status")
            if size_shift:
                why.append("size")
            row["similarity"] = None
            row["why"] = ",".join(why)
            row["differs"] = bool(why)

        reason = (f"{control_note or 'no control request'}; compared payloads "
                  f"with each other: median size {median_len} bytes "
                  f"(needs >= 3 responses) and mode status {mode_status}")

    for row in results:
        row.setdefault("why", "error" if row["status"] is None else "")
        row.setdefault("differs", False)
        row.setdefault("similarity", None)
        if not include_body:
            row.pop("body", None)

    changed = [r for r in good if r["differs"]]
    message = f"sent {len(results)} payload(s)"
    if changed:
        message += f", {len(changed)} differ from the baseline"
    elif controls:
        message += ", all within the baseline envelope"
    else:
        message += ", no difference between payloads"

    return emit(Result(
        action=action, target=url, status=Status.OK, data=results,
        message=message, reason=reason,
        engine="requests", elapsed=time.perf_counter() - started,
        params={"method": method.upper(), "keyword": keyword,
                "baseline": baseline, "baseline_samples": baseline_samples,
                "include_body": include_body},
    ))
