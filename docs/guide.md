# secraft user guide

`secraft` simplifies the security workflow: port scans, banners, host
discovery, web probing, DNS recon and credential checks are single function
calls, and every call answers in the same three-state shape.

This guide is the practical one: what each function does, what it returns, and
how to chain them.

---

## 1. Install

```
pip install secraft
```

Python 3.10+. The only dependencies are requests, paramiko, pymysql,
psycopg2-binary, pymongo, impacket and cryptoexp. No nmap, no external
binaries, no root.

```python
import secraft as sec
```

---

## 2. The three states

Every call returns a `Result`. It is never `None`, and it never mixes "it
worked" with "there was nothing there":

```python
r = sec.portscan("192.168.1.10", ports=[22, 80])

r.ok        # the call ran and found something
r.empty     # the call ran, nothing was there
r.failed    # the call could not run; r.error says why in plain language
```

`bool(r)` is `False` only for a failed call. That means `if r:` answers "did it
run", not "did it find something" — use `r.found` (an alias of `r.ok`) when you
mean the latter.

Useful attributes:

| attribute | meaning |
| --- | --- |
| `r.data` | the payload: a list of dicts for scans, a dict for single facts |
| `r.text` / `r.content` / `r.status_code` / `r.json()` | forwarded to the HTTP response when there is one |
| `r.raw` | the underlying `requests.Response`, for anything not wrapped |
| `r.message` | one line, human readable |
| `r.reason` | why it is what it is (evidence, baseline, aggregation) |
| `r.error` / `r.hint` | what went wrong and what to change |
| `r.params` | the settings it actually ran with |
| `r.found` | it ran and found something (alias of `r.ok`) |
| `r.table()` | render r.data as an aligned table; `limit=` / `columns=` |
| `r.to_dict()` | JSON-ready dict |

Rendering is included:

```python
print(r)
# ── portscan 192.168.1.10 ───────────────────────────────
#  Status   done
#  Elapsed  0.31s   engine connect
#  Message  2 port(s) open
#  Result   22 ssh  80 http
```

That one-line summary is deliberately short: eight records and an ellipsis.
When you need every row, ask for a table:

```python
r = sec.subdomain("example.com")
print(r.table())
# sub                ips
# -----------------  -----------------------
# ad.example.com     104.1.2.3, 104.1.2.4
# api.example.com    104.1.2.5
# … (55 rows, showing 20)

print(r.table(columns=["sub"], limit=5))   # fewer columns, fewer rows
b.table()                                  # Batch: same, with a host column
```

Long cells are cut at 48 characters (``max_col``) with an ellipsis, so a
nested field never wrecks the alignment. On the command line the same choice
is a flag: `--table` for the table, `--json` for the machine-readable form.

---

## 3. One target or many

A single target returns a `Result`. Many targets return a `Batch`:

```python
r = sec.portscan("192.168.1.10")                     # Result
b = sec.portscan(["192.168.1.10", "192.168.1.11"])   # Batch
```

The rule is "one host gives a Result, several give a Batch": `"10.0.0.1/32"`
and `"10.0.0.1-1"` collapse to a single host and return a `Result`, while a
list or a file always returns a `Batch` even with one line in it.

Anything that takes a host accepts, in every scan/discovery/credential
function:

- one string: `"192.168.1.10"`, `"example.com"`, `"192.168.1.0/24"`,
  `"192.168.1.10-20"`
- a list: `["10.0.0.1", "10.0.0.2"]`
- an address range: `"10.0.0.5-10"` or `"10.0.0.5-10.0.0.20"`
  (a network or range written wrongly raises instead of being treated as a
  hostname, and blocks are capped at 256 addresses)
- a file with one target per line (`#` starts a comment)

`Batch` does not pretend to be a `Result`, because the questions are different:

```python
b.items              # [Result, Result]
b.open_ports         # {"192.168.1.10": [22, 80]}
b.counts             # {"ok": 1, "empty": 1, "error": 0}
b.partial            # True when the targets did not all end the same way
b.failures           # the Results that errored
"192.168.1.10" in b  # is this target in the batch (not: is this port open)
b["192.168.1.10"]    # the Result for that host
print(b)             # one line per host
b.table()            # every row as an aligned table, with a host column
```

---

## 4. Network

### `sec.portscan(target, ports=None, timeout=1.0, workers=200, hosts_at_once=4)`

TCP connect scan. No privileges needed, no nmap.

```python
sec.portscan("10.0.0.5")                       # ~90 common TCP ports
sec.portscan("10.0.0.5", ports="1-1024")
sec.portscan("10.0.0.5", ports="all")
sec.portscan("10.0.0.0/24", ports=[22, 80, 443])   # returns a Batch
```

`workers` is the total probe budget; it is split across the hosts in flight.

### `sec.synscan(target, ports=None, timeout=2.0, fallback=True)`

Native SYN half-open scan, built on the library's own packet code. It works
only on Linux with root (or CAP_NET_RAW). Elsewhere it falls back to a connect
scan and says so in `r.engine` (`connect(fallback)`).

```python
r = sec.synscan("10.0.0.5", ports="1-1024")
r.engine    # "syn" on Linux+root, "connect(fallback)" otherwise
```

### `sec.banner(target, ports=None, timeout=2.0, hosts_at_once=4)`

Reads what each open port says about itself, then parses it.

```python
r = sec.banner("10.0.0.5", ports=[22, 80])
r.data
# [{"port": 22, "state": "open", "service": "ssh",
#   "banner": "SSH-2.0-OpenSSH_8.2p1 Ubuntu-4ubuntu0.5",
#   "fingerprint": {"product": "OpenSSH", "version": "8.2p1",
#                   "os": "Ubuntu", ...}}]
```

Services that greet first (SSH, SMTP, POP3, IMAP, FTP, Telnet, MySQL) are read
passively; silent ports are then probed as HTTP, and as TLS on TLS ports.

### `sec.ping(target, ports=None, timeout=1.0, workers=6, hosts_at_once=8)`

Host discovery over TCP. No ICMP and no root. `ports` takes the same syntax
as `sec.portscan`; the default probes 80, 443, 22, 445, 3389 and 8080.

```python
r = sec.ping("10.0.0.5")
r = sec.ping("10.0.0.5", ports="22,445")
r.data["alive"]      # True
r.data["evidence"]   # "port 445 answered with RST (could be an intermediary)"
```

An open port is the strong proof; a RST means something answered. Silence is
reported as "filtered or down", never as "down".

### `sec.fingerprint(banner)`

Parse a banner you already have, or a whole banner `Result`:

```python
sec.fingerprint("SSH-2.0-OpenSSH_8.2p1 Ubuntu-4ubuntu0.5").data
# {"product": "OpenSSH", "version": "8.2p1", "os": "Ubuntu", "service": "", "raw": ...}
```

### `sec.tcp(host, port, timeout=5.0)` / `sec.udp(host, port, timeout=2.0)`

Raw sockets for services with no client here.

```python
with sec.tcp("10.0.0.5", 6379) as c:
    print(c.request(b"PING\r\n").data)     # b"+PONG\r\n"
```

These are one exception to "everything returns a Result": they return a
connection object with `.connected`, `.failed`, `.ok`, `.error`, `.hint`, and
`send/recv/request/close`. Bad arguments raise `ValueError`. `sec.serve` is the
other constructor-style API and raises `OSError` when the port cannot be
bound.

---

## 5. Recon

### `sec.dns`

A hand-built resolver: A, AAAA, NS, CNAME, MX, TXT, SOA, SRV, PTR and AXFR.

```python
sec.dns.a("example.com")            # all A records
sec.dns.mx("example.com")
sec.dns.axfr("example.com")         # zone transfer attempt
sec.dns.a("example.com", server="8.8.8.8")
```

### `sec.subdomain(domain, words=None, wordlist=None, workers=30, timeout=2.0, server=None, check_wildcard=True)`

```python
r = sec.subdomain("example.com", wordlist="subdomains.txt")
r.data      # [{"name": "mail.example.com", "type": "A", "value": "1.2.3.4"}]
```

Wildcard DNS is detected first; a rotating wildcard is reported as such
instead of silently producing noise.

---

## 6. Web

### `sec.http`

```python
r = sec.http.get("https://example.com")
r = sec.http.post(url, data={"user": "a"}, json=None, headers={...},
                  timeout=10, verify=False, allow_redirects=True, params={...})
```

Any keyword `requests` understands can be passed through (`params`, `cookies`,
`proxies`, `files`). A misspelled keyword raises `TypeError` instead of
returning a Result nobody prints.

### `sec.web.session(base_url="", headers=None, timeout=10, verify=False, auth=None)`

A session that keeps cookies across calls.

```python
with sec.web.session("http://10.0.0.5") as s:
    s.post("/login", data={"user": "admin", "pass": "admin"})
    r = s.get("/admin")            # authenticated
    s.cookies                      # {"PHPSESSID": "..."}
    s.set_cookie("role", "admin")  # inject one without a round trip
```

### `sec.web.diff(left, right, similarity_floor=0.90, size_tolerance=None)`

Compare two responses. Both can be `Result`, `bytes` or `str`.

```python
d = sec.web.diff(base, test)
d.data["changed"], d.data["why"], d.data["similarity"]
# (True, "status,size", 0.42)
```

### `sec.web.fuzz(url, payloads=None, method="GET", keyword="FUZZ", data=None, headers=None, timeout=10, workers=10, baseline="1", baseline_samples=3, include_body=False)`

Replaces one marker with each payload and compares every response against a
control request.

```python
r = sec.web.fuzz("http://10.0.0.5/item?id=FUZZ", payloads="sqli.txt")
[r["payload"] for r in r.data if r["differs"]]
r.data[0]["why"]     # "reflection" / "status" / "size" / "content"
```

The control requests are real requests: on an endpoint that counts failures or
rate-limits, lower `baseline_samples` or pass `baseline=None`.

### `sec.web.poc(raw_request, url=None, auto_submit=True)` (also `sec.csrf.poc`)

Build an auto-submitting HTML form from a captured request, for CSRF checks.

```python
html = sec.csrf.poc(raw_http_text).data["html"]
```

JSON and multipart bodies are refused: a plain form cannot reproduce them.

### `sec.serve(host="127.0.0.1", port=0, response=b"ok", status=200, timeout=10)`

A throwaway HTTP server that records every request — for callbacks and tests.

```python
with sec.serve() as srv:
    sec.http.get(srv.url + "/probe")
    srv.requests[0]["path"]     # "/probe"
```

It raises `OSError` when the port cannot be bound.

---

## 7. Credentials

Fifteen protocols, one skeleton: `ssh`, `ftp`, `smtp`, `pop3`, `imap`,
`telnet`, `redis`, `mysql`, `postgres`, `mongodb`, `smb`, `ldap`, `mssql`,
`http_basic`, `http_form`.

```python
sec.ssh("10.0.0.5", user="root", password="toor")
sec.ssh("10.0.0.5", user=["root", "admin"], wordlist="pass.txt", workers=16)
sec.mysql("10.0.0.5", user="root", passwords=["", "root", "123456"])
sec.ssh(["10.0.0.5", "10.0.0.6"], user="root", wordlist="pass.txt")   # Batch
sec.brute.run("ftp", "10.0.0.5", user="admin", wordlist="pass.txt")
sec.brute.supported()   # the names run() accepts
```

Every protocol accepts `user`, `password`, `passwords`, `wordlist`, `port`,
`timeout`, `delay`, `max_tries` and `workers`.

- `workers` (default 16) is the global concurrency; `workers=1` is strictly
  serial.
- `delay` is the minimum gap between attempt *starts*, globally.
- A hit stops the remaining attempts; queued attempts are abandoned.
- A target that needs no authentication is reported as such instead of being
  "cracked" with the first password.

---

## 8. Use the credentials, not just check them

`sec.ssh` answers "does this work"; `sec.shell` answers "now run something".

```python
with sec.shell.ssh("10.0.0.5", user="root", password="toor") as s:
    print(s.run("id").data["stdout"])
    s.run_many(["whoami", "uname -a"])
    s.shell()        # interactive: one command per line, exit/quit/Ctrl-D
```

```python
with sec.shell.mysql("10.0.0.6", user="root", password="root") as q:
    q.query("select user()").data          # {"columns", "rows", "rowcount", ...}
    q.tables()
    q.shell()        # interactive SQL, one statement per line
```

Many hosts give a `Shells` container whose batch helpers return a `Batch`:

```python
shells = sec.shell.ssh(["10.0.0.5", "10.0.0.6"], user="root", wordlist="pass.txt")
```

`sec.shell.postgres()` is the same shape as `mysql()`.

Data shapes, the same for every dialect:

| call | `r.data` |
| --- | --- |
| `s.run(command)` | `{"command", "stdout", "stderr", "exit_code", "host", "user"}` |
| `s.run_many([...])` | `{"host", "user", "rows": [{"command", "stdout", "exit_code", ...}]}` |
| `q.query(sql)` | `{"statement", "columns", "rows", "rowcount", "host", "user", "database", "dialect"}` |
| `q.query_many([...])` | `{"host", "user", "rows": [{"statement", "columns", "rows", ...}]}` |

A command that runs but exits non-zero is `empty` (`r.ok` is False, `r.data`
still holds the output); a session that cannot connect carries `.failed` and
`.error` on the session object, and every call on it returns a failed Result
with that same reason.

## 9. Crypto and tokens

```python
sec.crypto.audit_key(source, effort="normal")   # RSA weakness audit
sec.jwt.decode(token)                            # header/payload, expiry
sec.jwt.none(token, {"sub": "admin"})            # alg=none forgery
sec.jwt.crack(token, wordlist="secrets.txt")     # HMAC secret
sec.jwt.sign({"sub": "admin"}, "secret")         # HS256/384/512
```

---

## 10. Utilities

```python
sec.codec.urle("a b")               # URL encode (urld decodes)
sec.codec.b64e(b"hi")               # base64, hex, gzip, hashes
sec.text.urls(page.text)            # extract URLs, emails, IPs, paths
sec.wordlist.load("words.txt")      # wordlists, cartesian products, merging
sec.log / sec.report / sec.records  # call ledger and a Markdown report
```

`as_list()` rules are the same everywhere a wordlist is accepted: a file path
is read, a multiline string is split, a list is used as is, and a bare string
is one item (never split into characters).

---

## 11. A script is also a command

```python
# tool.py
import secraft as sec

@sec.cli.command
def scan(target, ports: str = "", timeout: float = 1.0):
    """Scan a host for open ports."""
    return sec.portscan(target, ports=ports or None, timeout=timeout)

if __name__ == "__main__":
    raise SystemExit(sec.cli.run())
```

```
$ python tool.py scan 10.0.0.5 --ports 1-1024
$ python tool.py scan 10.0.0.5 --json | jq .data
$ echo $?          # 0 found, 1 empty, 2 failed
```

Arguments come from the signature: type hints pick the argparse type, defaults
make them optional, `bool` becomes `--flag` / `--no-flag`, and a `list` hint
turns the flag into a repeatable one (`--header a --header b`). `json`,
`command`, `table` and `help` are reserved parameter names.

Two knobs cover the rest of the cases:

```python
@sec.cli.command(raw=True)        # the command prints its own output
def dump(url):
    """Stream a body to stdout."""
    r = sec.http.get(url)
    print(r.text)
    return r                      # raw commands must return a Result

sec.cli.run(default="dump")       # `tool.py https://x` without naming it
```

`raw=True` is for tools whose output is a byte stream rather than a Result
(a curl-style client, a file dumper); `run()` then only turns the returned
Result into an exit code. `default=` makes a one-command tool readable: the
subcommand name can be omitted, and an explicit registered name still wins.

### A complete one-command tool

A curl-style client, kept short on purpose: the only things it owns are
argument handling and output, everything else is the library.

```python
# curl.py
import json
import sys

import secraft as sec


def _headers(pairs):
    out = {}
    for raw in pairs or []:
        key, sep, value = raw.partition(":")
        if not sep:
            raise ValueError(f"bad header {raw!r}, want 'Name: value'")
        out[key.strip()] = value.strip()
    return out


@sec.cli.command(raw=True)
def curl(url, method: str = "", header: list = None, data: str = "",
         json_body: str = "", user: str = "", insecure: bool = False,
         location: bool = False, include: bool = False, head: bool = False,
         output: str = "", timeout: float = 10.0, fail: bool = False):
    """Send one HTTP request and print the reply."""
    verb = method.upper() or ("HEAD" if head else
                              ("POST" if (data or json_body) else "GET"))
    result = sec.http.request(
        verb, url,
        headers=_headers(header) or None,
        json=json.loads(json_body) if json_body else None,
        data=data or None,
        verify=not insecure, allow_redirects=location, timeout=timeout)
    if result.failed:
        print(f"curl: {result.error}", file=sys.stderr)
        return result
    if include or head:
        print(f"< HTTP {result.status_code} {result.raw.reason}")
        for key, value in result.raw.headers.items():
            print(f"< {key}: {value}")
    if head:
        return result
    if output:
        with open(output, "wb") as handle:
            handle.write(result.content)
    else:
        sys.stdout.flush()          # headers above are print(), body is bytes
        sys.stdout.buffer.write(result.content)
        sys.stdout.buffer.flush()
    return result


if __name__ == "__main__":
    raise SystemExit(sec.cli.run(default="curl"))
```

```
$ python curl.py https://example.com
$ python curl.py https://t/login --method POST --data 'user=a&pass=b'
$ python curl.py https://t/ --header 'X-Forwarded-For: 127.0.0.1' --header 'A: 1'
$ python curl.py https://t/ --insecure --include
$ python curl.py https://t/big.bin --output big.bin
```

Two details worth copying: `header: list = None` becomes a repeatable flag,
and `sys.stdout.flush()` before writing bytes — `print()` and
`sys.stdout.buffer` are separate buffers, so without it the body jumps ahead
of the headers.

---

## 12. Recipes

**A subnet sweep**

```python
for item in sec.ping("10.0.0.0/24").items:
    if item.data["alive"]:
        print(item.data["host"])
```

**Service inventory**

```python
b = sec.banner("10.0.0.0/24", ports=[22, 80, 443, 445])
for row in b.data:
    print(row["host"], row["port"], row["fingerprint"]["product"])
```

**Union-based SQL injection, manually**

```python
def q(value, param="id"):
    return sec.http.get("http://t/item.php", params={param: value})

def columns(param="id", limit=15):
    for n in range(1, limit + 1):
        r = q(f"1 ORDER BY {n}", param)
        if r.failed or "error" in r.text.lower():
            return n - 1

def extract(expr, param="id"):
    n = columns(param)
    payload = f"-1 UNION SELECT {','.join(['NULL'] * (n - 1))},{expr}"
    return q(payload, param).text
```

**Authenticated testing**

```python
with sec.web.session("http://t") as s:
    s.post("/login", data={"user": "admin", "pass": "admin"})
    base = s.get("/item?id=1")
    test = s.get("/item?id=1'")
    print(sec.web.diff(base, test).data["why"])
```

**Credential spray with a report**

```python
b = sec.ssh(["10.0.0.5", "10.0.0.6"], user="root", wordlist="pass.txt",
            workers=8, delay=0.2)
for item in b.items:
    if item.found:
        print(item.data[0]["user"], item.data[0]["password"])
print(sec.report())
```

---

## 13. Limits worth knowing before you trust a result

- SYN scan needs Linux + root; elsewhere it falls back to a connect scan.
- Banners are self-reported and can be fake; fingerprint parsing only knows
  the shapes in its rule table.
- `fuzz` reports differences, not vulnerabilities: it has no payload
  semantics, no encoding normalisation and no out-of-band verification.
- `http_form` judges a login by comparing the response with a deliberately
  wrong one; a site that renders success and failure identically will fool it.
- `http_basic` treats a 2xx without credentials as unauthenticated access.
- The DNS resolver is hand-written: no DNSSEC, no DoH/DoT.
- `subdomain` compares one random probe for wildcard detection; a rotating
  wildcard still produces noise.
- No IPv6 for scans and host discovery.
- `sec.ping` sends no ICMP: a host that drops TCP but answers ICMP looks down.
- Nothing here is a scanner: there is no vulnerability database, no template
  engine, no exploit chain.

Only use these functions against systems you own or are authorised to test.

---

## 14. Where things live

```
sec.portscan / synscan / banner / ping / fingerprint / tcp / udp
sec.dns.* / subdomain
sec.http / sec.web.{session,diff,fuzz,poc} / sec.serve / sec.raw
sec.{ssh,ftp,smtp,pop3,imap,telnet,redis,mysql,postgres,mongodb,smb,ldap,mssql,http_basic,http_form}
sec.brute.{run,supported}
sec.shell.ssh / sec.shell.mysql / sec.shell.postgres
sec.crypto / sec.jwt / sec.codec / sec.text / sec.wordlist
sec.log / sec.report / sec.records / sec.clear_log
sec.Batch / sec.Result / sec.Status
sec.cli.command / sec.cli.run
```
