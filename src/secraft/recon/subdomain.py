"""Subdomain brute force with a built-in wordlist and wildcard detection.

Wildcard DNS (*.example.com answering with one address) makes every random
subdomain look alive, so a plain wordlist run reports hundreds of false hits.
A random name is probed first and identical answers are dropped. Wildcard
detection is a heuristic: a wildcard that rotates addresses between queries
will still produce false positives.
"""

from __future__ import annotations

import random
import string
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import Iterable, List, Optional, Tuple

from .._guard import as_timeout, as_workers, guard
from ..ledger import emit
from ..result import Result, Status
from ..util.wordlist import as_list as as_wordlist
from ..util.wordlist import load as load_wordlist
from .dns import default_server, query

__all__ = ["subdomain", "DEFAULT_WORDS"]

# Enough to get through a first pass; pass wordlist= for a bigger dictionary.
DEFAULT_WORDS = (
    "www", "mail", "smtp", "pop", "pop3", "imap", "webmail", "mx", "ns1", "ns2",
    "dns", "ftp", "sftp", "ssh", "vpn", "remote", "gateway", "gw", "proxy",
    "api", "app", "apps", "admin", "manager", "manage", "portal", "oa", "erp",
    "crm", "hr", "wiki", "docs", "doc", "help", "support", "service", "kf",
    "blog", "news", "shop", "store", "pay", "payment", "order", "cart",
    "dev", "test", "qa", "uat", "stage", "staging", "pre", "preview", "demo",
    "beta", "alpha", "sandbox", "prod", "production", "release",
    "git", "gitlab", "github", "svn", "jenkins", "ci", "cd", "build", "repo",
    "db", "mysql", "sql", "redis", "mongo", "es", "elastic", "kibana",
    "static", "cdn", "img", "image", "images", "pic", "video", "media",
    "upload", "download", "file", "files", "pan", "cloud", "s3", "oss",
    "monitor", "zabbix", "grafana", "prometheus", "log", "logs", "elk",
    "ldap", "ad", "sso", "auth", "login", "passport", "id",
    "ns3", "ns4", "resolver", "cache", "backup", "bak", "old", "new",
    "intranet", "internal", "office", "home", "m", "wap", "mobile",
    "status", "health", "ping", "whois", "host", "server", "node",
)


def _ips(name: str, server: Optional[str],
         timeout: float) -> Tuple[List[str], bool]:
    """Return (addresses, query_succeeded).

    "Answered with no record" and "the query failed" have to stay apart, or a
    dead DNS server is reported as "no subdomain exists".
    """
    try:
        parsed = query(name, "A", server=server, timeout=timeout)
    except Exception:  # noqa: BLE001 - one bad name must not stop the run
        return [], False
    if parsed["rcode"] == 3:      # NXDOMAIN: the query worked, the name is absent
        return [], True
    if parsed["rcode"] != 0:      # SERVFAIL / REFUSED: the server's problem
        return [], False
    return sorted({x["data"] for x in parsed["answers"]
                   if x["type"] == "A" and x["data"]}), True


@guard("subdomain")
def subdomain(domain: str, words: Optional[Iterable[str]] = None,
              wordlist: Optional[str] = None, workers: int = 30,
              timeout: float = 2.0, server: Optional[str] = None,
              check_wildcard: bool = True) -> Result:
    """Brute-force subdomains of a domain over DNS.

    Args:
        domain: the base domain, e.g. "example.com".
        words: iterable of labels to try. A bare string is treated as one
            label, not split into characters.
        wordlist: path to a wordlist file, one label per line. Takes
            precedence over words.
        workers: parallel DNS queries, default 30, capped at 200.
        timeout: seconds per query, default 2.
        server: DNS server to ask. None means "pick one" (system, then public
            resolvers).
        check_wildcard: probe a random name first and drop answers identical to
            it. Default True; turn it off only if you want the raw list.

    Returns:
        A Result. r.data is a list of {"sub": name, "ips": [...]} dicts,
        sorted. r.empty means every query was answered and nothing was found.
        r.failed means the run itself could not happen: empty domain, missing
        wordlist, no usable DNS server, or every single query failing - which
        is a DNS problem, not an absence of subdomains.

    Example:
        >>> r = sec.subdomain("example.com", wordlist="subs.txt",
        ...                   workers=50)
        >>> for hit in r.data:
        ...     print(hit["sub"], hit["ips"])

    Note:
        This is a DNS wordlist run: it only finds names whose A record exists
        and is reachable through the resolver you use. CNAME-only hosts, names
        that need a different resolver, and names not in the wordlist are all
        missed. Wildcard filtering compares one random probe, so a wildcard
        that returns a different address per query still produces noise.
        Hammering a resolver with 200 workers may get you rate-limited; keep
        workers modest unless you own the server.
    """
    started = time.perf_counter()
    action = "subdomain"
    domain = (domain or "").strip().strip(".").lower()
    workers = as_workers(workers, 30, 200)
    timeout = as_timeout(timeout, "timeout", 2.0)

    if not domain:
        return emit(Result(action=action, target=domain, status=Status.ERROR,
                           error="domain is empty",
                           elapsed=time.perf_counter() - started))

    if wordlist:
        try:
            word_list = load_wordlist(wordlist)
        except (OSError, ValueError) as exc:
            return emit(Result(action=action, target=domain, status=Status.ERROR,
                               error=f"cannot read wordlist: {exc}",
                               hint="make sure the path exists and is plain "
                                    "text, one word per line",
                               elapsed=time.perf_counter() - started))
    elif words is not None:
        # Accepts a list, a wordlist path, or a newline-separated string;
        # a bare string is one word, never split into characters.
        word_list = [w.strip() for w in as_wordlist(words) if w.strip()]
    else:
        word_list = list(DEFAULT_WORDS)

    if not word_list:
        return emit(Result(action=action, target=domain, status=Status.ERROR,
                           error="wordlist is empty",
                           elapsed=time.perf_counter() - started))

    dns_server = server or default_server()
    if not dns_server:
        return emit(Result(
            action=action, target=domain, status=Status.ERROR, data=[],
            error="no usable DNS server found",
            hint="check the network, or pass server= explicitly",
            elapsed=time.perf_counter() - started,
        ))

    wildcard_ips: List[str] = []
    if check_wildcard:
        probe = "".join(random.choices(string.ascii_lowercase + string.digits, k=12))
        wildcard_ips, _ok = _ips(f"{probe}.{domain}", dns_server, timeout)

    found: List[dict] = []
    failed = 0
    with ThreadPoolExecutor(max_workers=workers) as pool:
        futures = {
            pool.submit(_ips, f"{w}.{domain}", dns_server, timeout): w
            for w in word_list
        }
        for fut in as_completed(futures):
            word = futures[fut]
            try:
                ips, ok = fut.result()
            except Exception:  # noqa: BLE001
                ips, ok = [], False
            if not ok:
                failed += 1
                continue
            if not ips:
                continue
            if wildcard_ips and ips == wildcard_ips:
                continue  # wildcard DNS: same address for every name, drop it
            found.append({"sub": f"{word}.{domain}", "ips": ips})

    found.sort(key=lambda x: x["sub"])
    elapsed = time.perf_counter() - started

    if found:
        return emit(Result(
            action=action, target=domain, status=Status.OK, data=found,
            message=f"found {len(found)} subdomain(s)"
            + (" (wildcard records excluded)" if wildcard_ips else ""),
            reason=f"tried {len(word_list)} word(s) on DNS server {dns_server}"
            + (f", {failed} query/queries failed" if failed else ""),
            engine="udp", elapsed=elapsed,
        ))

    if failed and failed == len(word_list):
        return emit(Result(
            action=action, target=domain, status=Status.ERROR, data=[],
            error=f"all {failed} queries failed; DNS server {dns_server} "
                  f"looks unusable",
            hint="check the network and DNS, or pass server= explicitly",
            engine="udp", elapsed=elapsed,
        ))

    return emit(Result(
        action=action, target=domain, status=Status.EMPTY, data=[],
        message="no subdomain found",
        reason=f"tried {len(word_list)} word(s)"
        + (f", {failed} query/queries failed" if failed else "")
        + ("; the domain has a wildcard record, all hits filtered"
           if wildcard_ips else ""),
        hint="try a bigger wordlist, or check that the base domain resolves",
        engine="udp", elapsed=elapsed,
    ))
