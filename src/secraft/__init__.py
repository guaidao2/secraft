"""secraft simplifies the security workflow.

    import secraft as sec

    r = sec.portscan("192.168.1.1")
    print(r)
    if 22 in r.ports:
        sec.ssh("192.168.1.1", user="root", wordlist="pass.txt")

Port scanning, service banners, web probing, DNS recon, credential checks and
raw packets are each one call here, and each returns the same Result object
with three clear states (done / done-but-empty / failed). A one-off script no
longer needs five libraries and five ways of deciding whether the thing it just
did actually worked.

Three design rules: one function is one scenario; every action returns Result,
so print(r) always works; a failure says why it failed and what to try next.

Use it only on hosts you own or are authorized to test.
"""

from . import brute
from . import crypto
from . import net as _net
from . import recon as _recon
from . import web as _web
from .brute import (ftp, http_basic, http_form, imap, ldap, mongodb, mssql,
                    mysql, pop3, postgres, redis, smb, smtp, ssh, telnet)
from .ledger import clear as clear_log
from .ledger import log, records, report
from .batch import Batch
from .net import (TCP, UDP, banner, fingerprint, identify, parse_ports, ping,
                  portscan, synscan, tcp, udp)
from .recon import dns, subdomain
from .result import Result, Status
from . import cli, jwt
from .util import codec, text, wordlist
from . import shell
from .web import csrf, fuzz, http, raw, serve

__version__ = "0.1.2"

__all__ = [
    "Result", "Status", "Batch",
    "portscan", "synscan", "banner", "ping", "fingerprint", "identify",
    "parse_ports",
    "http", "raw", "fuzz", "csrf", "serve",
    "shell",
    "tcp", "udp", "TCP", "UDP",
    "dns", "subdomain",
    "brute", "ssh", "ftp", "smtp", "pop3", "imap", "telnet", "redis",
    "mysql", "postgres", "mongodb", "smb", "ldap", "mssql",
    "http_basic", "http_form",
    "crypto", "jwt",
    "codec", "text", "wordlist",
    "log", "report", "records", "clear_log",
    "__version__",
]
