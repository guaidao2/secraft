"""Shared plumbing for the credential attacks: where users/passwords come from.

Every protocol module has the same three inputs (user, password, wordlist). The
normalisation lives here so that "a single string" and "a list of strings" mean
the same thing in all fifteen protocols.
"""

from __future__ import annotations

import socket
from typing import Iterable, List, Optional, Tuple

from ..util.wordlist import as_list
from ..util.wordlist import load as load_wordlist


def load_passwords(password: Optional[str] = None,
                   wordlist: Optional[str] = None,
                   passwords: Optional[Iterable[str]] = None) -> List[str]:
    """Resolve the three password inputs into one list.

    Precedence: passwords (explicit list) > password (single value) >
    wordlist (file path). Passing none of them returns an empty list, and the
    caller reports that as a failed call rather than trying nothing silently.

    Args:
        password: one candidate password.
        wordlist: path to a wordlist file, one candidate per line.
        passwords: candidates as an iterable, a wordlist file path, or a
            newline-separated string. A bare string is one candidate, never
            split into characters.

    Returns:
        A list of candidate password strings.
    """
    if passwords is not None:
        return as_list(passwords)
    if password is not None:
        return [str(password)]
    if wordlist:
        return load_wordlist(wordlist)
    return []


def load_users(user) -> List[str]:
    """Normalise user into a list: a bare string stays one username."""
    if isinstance(user, str):
        return [user] if user else []
    return [str(u) for u in (user or [])]


def load_credentials(user, password=None, wordlist=None,
                     passwords=None) -> Tuple[List[str], List[str]]:
    """Return (usernames, passwords) ready for the brute loop."""
    return load_users(user), load_passwords(password, wordlist, passwords)


def port_open(host: str, port: int, timeout: float = 3.0) -> bool:
    """Cheap TCP check used before a brute force starts.

    Without it, a closed port looks like "every password was rejected", which
    is the most misleading answer this library could give.
    """
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.settimeout(timeout)
    try:
        sock.connect((host, port))
        return True
    except OSError:
        return False
    finally:
        sock.close()
