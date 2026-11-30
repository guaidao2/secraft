"""Encoding, decoding and hashing - the handful used in almost every script.

Payloads, cookies and tokens are usually encoded in one of these forms, so
they live here rather than in every module. Every function takes either str
(encoded as UTF-8 first) or bytes, and returns str unless it says otherwise.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import html
import urllib.parse
import zlib
from typing import Union

__all__ = [
    "b64e", "b64d", "b64url_e", "b64url_d", "hexe", "hexd",
    "urle", "urld", "htmle", "htmld", "md5", "sha1", "sha256", "sha512",
    "crc32", "gzip_d",
]

Bytes = Union[str, bytes]


def _b(data: Bytes) -> bytes:
    return data.encode("utf-8") if isinstance(data, str) else bytes(data)


def _s(data: Union[bytes, bytearray]) -> str:
    return bytes(data).decode("utf-8", "replace")


def b64e(data: Bytes) -> str:
    """Encode to standard Base64.

    Args:
        data: str (UTF-8 encoded first) or bytes.

    Returns:
        The Base64 string, padding included.

    Example:
        >>> sec.codec.b64e("admin")
        'YWRtaW4='
    """
    return base64.b64encode(_b(data)).decode("ascii")


def b64d(data: Bytes) -> str:
    """Decode standard Base64 back to text.

    Args:
        data: the Base64 text. Newlines and spaces inside it are ignored.

    Returns:
        The decoded bytes as UTF-8 text; undecodable bytes become U+FFFD
        instead of raising.

    Raises:
        ValueError: the input is not valid Base64.

    Example:
        >>> sec.codec.b64d("YWRtaW4=")
        'admin'
    """
    try:
        raw = b"".join(_b(data).split())  # tolerate line breaks and spaces
        return _s(base64.b64decode(raw, validate=True))
    except (binascii.Error, ValueError) as exc:
        raise ValueError(f"not valid Base64: {exc}") from None


def b64url_e(data: Bytes) -> str:
    """Encode to URL-safe Base64 (- and _ instead of + and /).

    Args:
        data: str (UTF-8 encoded first) or bytes.

    Returns:
        The Base64URL string; padding is kept.

    Example:
        >>> sec.codec.b64url_e(b"\\xfb\\xff")
        '-_8='
    """
    return base64.urlsafe_b64encode(_b(data)).decode("ascii")


def b64url_d(data: Bytes) -> str:
    """Decode URL-safe Base64 back to text.

    Args:
        data: the Base64URL text.

    Returns:
        The decoded bytes as UTF-8 text, best effort.

    Raises:
        ValueError: the input is not valid Base64URL.

    Example:
        >>> sec.codec.b64url_d("YWRtaW4=")
        'admin'
    """
    try:
        return _s(base64.urlsafe_b64decode(_b(data)))
    except (binascii.Error, ValueError) as exc:
        raise ValueError(f"not valid Base64URL: {exc}") from None


def hexe(data: Bytes) -> str:
    """Encode to lower-case hex.

    Args:
        data: str (UTF-8 encoded first) or bytes.

    Returns:
        Hex text without a 0x prefix.

    Example:
        >>> sec.codec.hexe("abc")
        '616263'
    """
    return _b(data).hex()


def hexd(data: Bytes) -> str:
    """Decode hex back to text.

    Args:
        data: hex text. Spaces and "0x" prefixes are stripped for you.

    Returns:
        The decoded bytes as UTF-8 text, best effort.

    Raises:
        ValueError: the input is not valid hex (odd length, bad characters,
            or non-ASCII bytes in a bytes input).

    Example:
        >>> sec.codec.hexd("616263")
        'abc'
    """
    if isinstance(data, (bytes, bytearray)):
        try:
            text = bytes(data).decode("ascii")
        except UnicodeDecodeError:
            raise ValueError("not valid hex: contains non-ASCII bytes") from None
    else:
        text = data
    text = text.strip().replace(" ", "").replace("0x", "")
    try:
        return _s(bytes.fromhex(text))
    except ValueError as exc:
        raise ValueError(f"not valid hex: {exc}") from None


def urle(data: Bytes) -> str:
    """Percent-encode everything that is not an unreserved URL character.

    Args:
        data: str or bytes. Nothing is left unencoded except A-Z a-z 0-9 and
            - . _ ~.

    Returns:
        The percent-encoded string.

    Example:
        >>> sec.codec.urle("a b&c")
        'a%20b%26c'
    """
    return urllib.parse.quote(_b(data), safe="")


def urld(data: Bytes) -> str:
    """Decode percent-encoding (%20 and friends) back to text.

    Args:
        data: the encoded text.

    Returns:
        The decoded string; invalid UTF-8 bytes become U+FFFD.

    Example:
        >>> sec.codec.urld("a%20b")
        'a b'
    """
    return urllib.parse.unquote(_b(data).decode("utf-8", "replace"))


def htmle(data: Bytes) -> str:
    """Escape &, <, > and quotes so the text is safe inside HTML.

    Args:
        data: str or bytes.

    Returns:
        The escaped string.

    Example:
        >>> sec.codec.htmle("<b>")
        '&lt;b&gt;'
    """
    return html.escape(_b(data).decode("utf-8", "replace"))


def htmld(data: Bytes) -> str:
    """Turn HTML entities such as &lt; and &#39; back into characters.

    Args:
        data: str or bytes.

    Returns:
        The unescaped string.

    Example:
        >>> sec.codec.htmld("&lt;b&gt;")
        '<b>'
    """
    return html.unescape(_b(data).decode("utf-8", "replace"))


def md5(data: Bytes) -> str:
    """MD5 digest, as 32 lower-case hex characters.

    Args:
        data: str (UTF-8 encoded first) or bytes.

    Returns:
        The hex digest.

    Note:
        MD5 is broken for security purposes. It is here because it is still
        used for hashing file names and cache keys, not for protecting data.

    Example:
        >>> sec.codec.md5("admin")
        '21232f297a57a5a743894a0e4a801fc3'
    """
    return hashlib.md5(_b(data)).hexdigest()


def sha1(data: Bytes) -> str:
    """SHA-1 digest, as 40 lower-case hex characters.

    Args:
        data: str (UTF-8 encoded first) or bytes.

    Returns:
        The hex digest.

    Note:
        SHA-1 is broken for signatures. Useful for matching against existing
        hashes, not for proving integrity.

    Example:
        >>> sec.codec.sha1("admin")
        'd033e22ae348aeb5660fc2140aec35850c4da997'
    """
    return hashlib.sha1(_b(data)).hexdigest()


def sha256(data: Bytes) -> str:
    """SHA-256 digest, as 64 lower-case hex characters.

    Args:
        data: str (UTF-8 encoded first) or bytes.

    Returns:
        The hex digest.

    Example:
        >>> sec.codec.sha256("admin")
        '8c6976e5b5410415bde908bd4dee15dfb167a9c873fc4bb8a81f6f2ab448a918'
    """
    return hashlib.sha256(_b(data)).hexdigest()


def sha512(data: Bytes) -> str:
    """SHA-512 digest, as 128 lower-case hex characters.

    Args:
        data: str (UTF-8 encoded first) or bytes.

    Returns:
        The hex digest.

    Example:
        >>> len(sec.codec.sha512("admin"))
        128
    """
    return hashlib.sha512(_b(data)).hexdigest()


def crc32(data: Bytes) -> str:
    """CRC-32 checksum, as 8 lower-case hex characters.

    Args:
        data: str (UTF-8 encoded first) or bytes.

    Returns:
        The checksum, zero-padded to 8 characters.

    Note:
        A checksum, not a hash: it detects accidental corruption and says
        nothing about an attacker's input.

    Example:
        >>> sec.codec.crc32("admin")
        '880e0d76'
    """
    return format(zlib.crc32(_b(data)) & 0xFFFFFFFF, "08x")


def gzip_d(data: Bytes) -> bytes:
    """Decompress zlib/gzip data.

    Args:
        data: the compressed bytes. A raw gzip stream or zlib stream both work
            because zlib.decompress is used.

    Returns:
        The decompressed bytes (bytes, not str).

    Raises:
        zlib.error: the input is not compressed data.

    Example:
        >>> import zlib
        >>> sec.codec.gzip_d(zlib.compress(b"hi"))
        b'hi'
    """
    return zlib.decompress(_b(data))
