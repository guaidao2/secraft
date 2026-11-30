"""RSA public-key weakness audit.

The analysis itself is done by cryptoexp (same author, MIT, no
dependencies): small modulus, bad exponent, perfect powers, Fermat,
Wiener, p-1, primes shared between hosts. This module only reads keys
from every common form and puts the verdict into a Result, so a key file
is one call away from a yes/no answer.
"""

from __future__ import annotations

import os
from typing import Any, Optional

from ._guard import guard
from .ledger import emit
from .result import Result, Status

__all__ = ["audit_key", "fingerprint", "EFFORTS"]

EFFORTS = ("quick", "normal", "deep")

_SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}


def _load_rsa(source: Any) -> tuple:
    """Turn any supported input into (n, e).

    Accepted: an (n, e) pair, a bare modulus int (e assumed 65537), PEM text
    or path, DER bytes, or an OpenSSH public-key line.
    """
    try:
        from cryptoexp import keys
    except ImportError:  # pragma: no cover - environment dependent
        raise RuntimeError(
            "cryptoexp is missing (required dependency of secraft)") from None

    if isinstance(source, (tuple, list)) and len(source) == 2:
        n, e = int(source[0]), int(source[1])
        if n <= 1:
            raise ValueError(f"bad modulus: {n}")
        if e <= 1 or e % 2 == 0:
            raise ValueError(f"bad public exponent: {e}")
        return n, e

    if isinstance(source, int) and not isinstance(source, bool):
        if source <= 1:
            raise ValueError(f"bad modulus: {source}")
        # A bare modulus carries no exponent; assume the standard 65537.
        return source, 65537

    if isinstance(source, (bytes, bytearray)):
        der = bytes(source)
        try:
            n, e = keys.parse_der_rsa_public(der)
            return n, e
        except Exception:  # noqa: BLE001 - not a public DER; try a private one
            parsed = keys.parse_der_rsa_private(der)
            return parsed["n"], parsed["e"]

    text = str(source or "").strip()
    if not text:
        raise ValueError("public key is empty")
    if os.path.isfile(text):
        with open(text, "r", encoding="utf-8", errors="replace") as fh:
            text = fh.read().strip()

    if text.startswith(("ssh-rsa", "ssh-ed25519", "ecdsa-", "sk-")):
        parsed = keys.parse_ssh_public_key(text)
        if "n" not in parsed:
            raise ValueError("this OpenSSH key is not RSA; cannot audit an RSA modulus")
        return parsed["n"], parsed["e"]

    parsed = keys.parse_pem(text)
    if "n" not in parsed or "e" not in parsed:
        raise ValueError("this PEM is not an RSA public/private key")
    return parsed["n"], parsed["e"]


@guard("crypto.audit")
def audit_key(source: Any, extra_moduli: Optional[list] = None,
              effort: str = "normal") -> Result:
    """Audit one RSA public key for known weaknesses.

    Args:
        source: the key. Accepted forms: an (n, e) tuple, a bare modulus int
            (exponent assumed 65537), a path to a PEM file, PEM text, DER
            bytes, or an OpenSSH public-key line.
        extra_moduli: more keys to check together for shared prime factors.
            This is the check that finds two devices which generated their
            primes from the same source - pass the other hosts' keys here.
        effort: "quick", "normal" or "deep", default "normal". Higher effort
            enables the slower checks (Fermat, Wiener, p-1).

    Returns:
        A Result. r.found means at least one finding: r.data is the whole
        cryptoexp report and r.message names the worst severity. r.empty
        means the checks ran and found nothing, which is not a clean bill of
        health - only that the common weaknesses are absent. r.failed means
        the key could not be read or cryptoexp is missing.

    Example:
        >>> r = sec.crypto.audit_key("server.pub")
        >>> print(r)
        >>> r = sec.crypto.audit_key(pub_a, extra_moduli=[pub_b, pub_c])

    Note:
        The check set is bounded by effort, and it only covers known weakness
        classes. A key that passes can still be weak for reasons this does
        not test.
    """
    try:
        import cryptoexp
    except ImportError:  # pragma: no cover
        return emit(Result(
            action="crypto.audit", target="", status=Status.ERROR,
            error="cryptoexp is missing (required dependency of secraft)",
        ))

    effort = str(effort or "normal").lower()
    if effort not in EFFORTS:
        return emit(Result(
            action="crypto.audit", target="", status=Status.ERROR,
            error=f"effort must be one of {'/'.join(EFFORTS)}, got {effort}",
        ))

    n, e = _load_rsa(source)
    extras = []
    for item in extra_moduli or []:
        try:
            extras.append(_load_rsa(item)[0])
        except (ValueError, KeyError):
            continue

    report = cryptoexp.audit_rsa_key(n, e, extra_moduli=extras or None,
                                    effort=effort)
    findings = report.get("findings") or []
    bits = report.get("n_bits", 0)
    skipped = [c for c in (report.get("checked") or [])
               if c.get("ok") is False and "skips" in str(c.get("detail", ""))]

    if not findings:
        return emit(Result(
            action="crypto.audit", target=f"RSA {bits} bits",
            status=Status.EMPTY, data=report,
            message=f"{bits}-bit RSA, no known weak feature found",
            reason=f"ran {len(report.get('checked') or [])} check(s) "
                   f"(effort={effort})",
            hint="this is a bounded check: no finding is not a clean bill of "
                 "health, only that the common weaknesses are absent" + (
                     "; some checks were skipped due to effort, use "
                     "effort='deep' to go further" if skipped else ""),
            engine="cryptoexp", params={"effort": effort},
        ))

    findings = sorted(findings,
                      key=lambda f: _SEVERITY_ORDER.get(
                          str(f.get("severity", "")).lower(), 9))
    worst = str(findings[0].get("severity", "info")).upper()
    return emit(Result(
        action="crypto.audit", target=f"RSA {bits} bits",
        status=Status.OK, data=report,
        message=f"{bits}-bit RSA, {len(findings)} finding(s) "
                f"(worst: {worst})",
        reason="; ".join(str(f.get("detail", "")) for f in findings[:3]),
        engine="cryptoexp", params={"effort": effort},
    ))


@guard("crypto.fingerprint")
def fingerprint(source: Any) -> Result:
    """Compute the SSH-style SHA256 fingerprint of an RSA public key.

    Args:
        source: the key, in any form audit_key accepts - modulus, PEM, DER or
            an OpenSSH public-key line.

    Returns:
        A Result. r.data is {"sha256": "SHA256:...", "n_bits": 2048}; the
        digest is the same string ssh-keygen -lf prints, so the two can be
        compared directly. r.failed means the key could not be parsed.

    Example:
        >>> r = sec.crypto.fingerprint("server.pub")
        >>> print(r.data["sha256"])

    Note:
        RSA only. An Ed25519 or ECDSA key is reported as a failure rather
        than given a fingerprint with a different format.
    """
    import base64
    import hashlib
    import struct

    n, e = _load_rsa(source)

    def _ssh_string(data: bytes) -> bytes:
        return struct.pack(">I", len(data)) + data

    def _mpint(value: int) -> bytes:
        if value == 0:
            return _ssh_string(b"")
        raw = value.to_bytes((value.bit_length() + 7) // 8, "big")
        if raw[0] & 0x80:
            raw = b"\x00" + raw
        return _ssh_string(raw)

    blob = _ssh_string(b"ssh-rsa") + _mpint(e) + _mpint(n)
    digest = "SHA256:" + base64.b64encode(
        hashlib.sha256(blob).digest()).decode("ascii").rstrip("=")
    return emit(Result(
        action="crypto.fingerprint", target=f"RSA {n.bit_length()} bits",
        status=Status.OK, data={"sha256": digest, "n_bits": n.bit_length()},
        message=digest, engine="cryptoexp",
    ))
