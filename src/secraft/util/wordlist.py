"""Wordlists: read a file of candidates, or build a candidate list in code.

Brute-force and subdomain modules all take a wordlist. Keeping loading in one
place means the encoding quirks (UTF-8, GBK on Windows) and the comment/blank
line rules are handled once instead of in every module.
"""

from __future__ import annotations

import itertools
import os
from typing import Iterable, List

__all__ = ["load", "as_list", "cartesian", "merge"]


def as_list(value) -> List[str]:
    """Normalise "some candidates" into a list of strings.

    Accepts, in this order:
        None                  -> []
        an existing file path -> the file's lines (via load)
        a string with newlines-> its non-empty lines
        any other string      -> [that string]  (a single candidate, never chars)
        an iterable           -> [str(x) for x in value]

    The single-string rule matters: a bare string is iterable, so a naive
    ``[str(x) for x in value]`` would turn "/tmp/pass.txt" into 12 one-letter
    payloads.
    """
    if value is None:
        return []
    if isinstance(value, str):
        if value and os.path.isfile(value):
            return load(value)
        if "\n" in value or "\r" in value:
            return [line.strip() for line in value.splitlines() if line.strip()]
        return [value] if value else []
    if isinstance(value, (bytes, bytearray)):
        return [bytes(value).decode("utf-8", "replace")]
    return [str(item) for item in value]


def load(path: str) -> List[str]:
    r"""Read a wordlist file: one word per line, blank lines and # comments skipped.

    Args:
        path: path to a plain-text file. Relative paths are resolved against
            the current working directory.

    Returns:
        A list of stripped, non-empty lines in file order. The file is decoded
        as UTF-8 (with or without BOM) and falls back to GBK, so Chinese
        wordlists saved on Windows still load.

    Raises:
        ValueError: the path is empty, or no supported encoding can decode it.
        OSError: the file does not exist.

    Example:
        >>> with open("pass.txt", "w") as fh:      # a wordlist you own
        ...     _ = fh.write("123456\nadmin\n")
        >>> sec.wordlist.load("pass.txt")
        ['123456', 'admin']
    """
    if not path:
        raise ValueError("wordlist path is empty")
    if not os.path.exists(path):
        raise OSError(f"wordlist not found: {path}")
    with open(path, "rb") as fh:
        raw = fh.read()
    # Wordlists saved on Chinese Windows are often GBK; silently dropping
    # entries would be worse than failing.
    text = None
    for encoding in ("utf-8-sig", "utf-8", "gbk", "cp936"):
        try:
            text = raw.decode(encoding)
            break
        except UnicodeDecodeError:
            continue
    if text is None:
        raise ValueError(f"cannot detect wordlist encoding (tried utf-8 / gbk): {path}")

    out: List[str] = []
    for line in text.splitlines():
        word = line.strip()
        if not word or word.startswith("#"):
            continue
        out.append(word)
    return out


def cartesian(*sequences: Iterable[str]) -> List[str]:
    """Join several word groups into every possible combination.

    Args:
        *sequences: any number of iterables of strings. A None sequence is
            skipped; "" counts as an empty group and yields no combinations.

    Returns:
        A list of concatenated strings, in the order itertools.product would
        produce. Empty when there is nothing to combine.

    Example:
        >>> sec.wordlist.cartesian(["admin", "root"], ["2024", "2025"])
        ['admin2024', 'admin2025', 'root2024', 'root2025']
    """
    groups = [[str(x) for x in seq] for seq in sequences if seq is not None]
    if not groups:
        return []
    return ["".join(combo) for combo in itertools.product(*groups)]


def merge(*wordlists: Iterable[str]) -> List[str]:
    """Merge wordlists, dropping duplicates but keeping the original order.

    Args:
        *wordlists: any number of iterables of strings. None entries are
            ignored.

    Returns:
        One list: first occurrence wins, empty strings are dropped.

    Example:
        >>> sec.wordlist.merge(["admin", "root"], ["root", "test"])
        ['admin', 'root', 'test']
    """
    seen = set()
    out: List[str] = []
    for words in wordlists:
        for word in words or []:
            word = str(word)
            if word and word not in seen:
                seen.add(word)
                out.append(word)
    return out
