"""DNS queries with hand-built packets, no dnspython needed.

Building the wire format here takes a few dozen lines and keeps the DNS
side free of a third-party dependency. Supported types: A, AAAA, NS,
CNAME, MX, TXT, SOA, SRV and PTR, plus zone transfer (AXFR) over TCP.
"""

from __future__ import annotations

import ipaddress
import random
import socket
import struct
import time
from typing import Dict, List, Optional, Tuple

from .._guard import as_timeout, guard
from ..ledger import emit
from ..result import Result, Status

__all__ = ["resolve", "a", "ns", "txt", "mx", "cname", "axfr",
           "TYPES", "query", "default_server"]

TYPES = {
    "A": 1, "NS": 2, "CNAME": 5, "SOA": 6, "PTR": 12, "MX": 15,
    "TXT": 16, "AAAA": 28, "SRV": 33, "AXFR": 252,
}
TYPE_NAMES = {v: k for k, v in TYPES.items()}

RCODE = {
    0: "NOERROR", 1: "FORMERR", 2: "SERVFAIL", 3: "NXDOMAIN",
    4: "NOTIMP", 5: "REFUSED",
}

_FALLBACK_SERVERS = ("223.5.5.5", "8.8.8.8", "1.1.1.1")
_server_cache: Dict[str, Optional[str]] = {}

_MAX_AXFR_RECORDS = 5000
_MAX_AXFR_SECONDS = 30.0


# --------------------------------------------------------------------- packets
def _encode_name(name: str) -> bytes:
    name = (name or "").strip().rstrip(".")
    out = bytearray()
    if name:
        for label in name.split("."):
            try:
                raw = label.encode("idna")
            except UnicodeError:
                raw = label.encode("ascii", "replace")
            if len(raw) > 63:
                raise ValueError(f"label too long: {label}")
            out.append(len(raw))
            out.extend(raw)
    out.append(0)
    return bytes(out)


def build_query(name: str, qtype: int,
                txid: Optional[int] = None) -> Tuple[bytes, int]:
    txid = random.getrandbits(16) if txid is None else txid
    header = struct.pack(">HHHHHH", txid, 0x0100, 1, 0, 0, 0)
    question = _encode_name(name) + struct.pack(">HH", qtype, 1)
    return header + question, txid


def _read_name(data: bytes, offset: int) -> Tuple[str, int]:
    labels: List[str] = []
    jumped = False
    next_offset = offset
    hops = 0
    while True:
        if offset >= len(data):
            raise ValueError("truncated packet while reading a name")
        length = data[offset]
        if length == 0:
            offset += 1
            break
        if length & 0xC0 == 0xC0:
            if offset + 1 >= len(data):
                raise ValueError("truncated packet: incomplete compression pointer")
            pointer = ((length & 0x3F) << 8) | data[offset + 1]
            if not jumped:
                next_offset = offset + 2
            jumped = True
            offset = pointer
            hops += 1
            if hops > 50:
                raise ValueError("compression pointer loops too many times")
            continue
        labels.append(data[offset + 1: offset + 1 + length].decode("latin-1"))
        offset += 1 + length
        if not jumped:
            next_offset = offset
    return ".".join(labels), (next_offset if jumped else offset)


def _parse(data: bytes) -> dict:
    if len(data) < 12:
        raise ValueError("response too short")
    txid, flags, qdcount, ancount, nscount, arcount = struct.unpack(
        ">HHHHHH", data[:12]
    )
    rcode = flags & 0x000F
    truncated = bool(flags & 0x0200)
    offset = 12
    for _ in range(qdcount):
        _name, offset = _read_name(data, offset)
        offset += 4

    answers = []
    for _ in range(ancount + nscount + arcount):
        try:
            name, offset = _read_name(data, offset)
            rtype, rclass, ttl, rdlength = struct.unpack(
                ">HHIH", data[offset: offset + 10]
            )
            offset += 10
            rdata_offset = offset
            rdata = data[offset: offset + rdlength]
            offset += rdlength
            answers.append({
                "name": name,
                "type": TYPE_NAMES.get(rtype, str(rtype)),
                "ttl": ttl,
                "data": _rdata_to_text(data, rtype, rdata, rdata_offset),
            })
        except (ValueError, struct.error):
            break
    return {"id": txid, "rcode": rcode, "truncated": truncated,
            "answers": answers}


def _rdata_to_text(data: bytes, rtype: int, rdata: bytes, offset: int) -> str:
    try:
        if rtype == 1 and len(rdata) == 4:
            return socket.inet_ntoa(rdata)
        if rtype == 28 and len(rdata) == 16:
            return socket.inet_ntop(socket.AF_INET6, rdata)
        if rtype in (2, 5, 12):
            name, _ = _read_name(data, offset)
            return name
        if rtype == 15:
            pref = struct.unpack(">H", rdata[:2])[0]
            name, _ = _read_name(data, offset + 2)
            return f"{pref} {name or '.'}"
        if rtype == 16:
            parts = []
            index = 0
            while index < len(rdata):
                size = rdata[index]
                parts.append(
                    rdata[index + 1: index + 1 + size].decode("utf-8", "replace")
                )
                index += 1 + size
            return "".join(parts)
        if rtype == 33:
            prio, weight, port = struct.unpack(">HHH", rdata[:6])
            name, _ = _read_name(data, offset + 6)
            return f"{prio} {weight} {port} {name}"
        if rtype == 6:
            mname, pos = _read_name(data, offset)
            rname, pos = _read_name(data, pos)
            serial, refresh, retry, expire, minimum = struct.unpack(
                ">IIIII", data[pos: pos + 20]
            )
            return f"{mname} {rname} {serial} {refresh} {retry} {expire} {minimum}"
    except (ValueError, struct.error):
        pass
    return rdata.hex()


# --------------------------------------------------------------------- servers
def _valid_ip(text: str) -> bool:
    try:
        ipaddress.ip_address(text)
        return True
    except ValueError:
        return False


def _windows_servers() -> List[str]:
    r"""Read the system DNS servers from the registry.

    Windows has no /etc/resolv.conf, so the same information lives under
    Tcpip\Parameters and, for DHCP-provided servers, per interface.
    """
    servers: List[str] = []
    try:
        import winreg
    except ImportError:  # pragma: no cover - not Windows
        return servers

    keys = [
        (r"SYSTEM\CurrentControlSet\Services\Tcpip\Parameters", ("NameServer",)),
        (r"SYSTEM\CurrentControlSet\Services\Tcpip6\Parameters", ("NameServer",)),
    ]
    try:
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, keys[0][0]) as key:
            for name in keys[0][1]:
                try:
                    value, _ = winreg.QueryValueEx(key, name)
                except OSError:
                    continue
                servers.extend(str(value).replace(",", " ").split())
    except OSError:
        pass

    # Per-interface servers: the usual case when DNS comes from DHCP
    try:
        base = r"SYSTEM\CurrentControlSet\Services\Tcpip\Parameters\Interfaces"
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, base) as interfaces:
            count = winreg.QueryInfoKey(interfaces)[0]
            for index in range(count):
                try:
                    sub_name = winreg.EnumKey(interfaces, index)
                except OSError:
                    continue
                try:
                    with winreg.OpenKey(interfaces, sub_name) as sub:
                        for value_name in ("DhcpNameServer", "NameServer"):
                            try:
                                value, _ = winreg.QueryValueEx(sub, value_name)
                            except OSError:
                                continue
                            servers.extend(str(value).replace(",", " ").split())
                except OSError:
                    continue
    except OSError:
        pass
    return [s for s in servers if _valid_ip(s)]


def _system_servers() -> List[str]:
    servers: List[str] = []
    try:
        with open("/etc/resolv.conf", "r", encoding="utf-8", errors="ignore") as fh:
            for line in fh:
                stripped = line.strip()
                if stripped.startswith("nameserver"):
                    parts = stripped.split()
                    if len(parts) >= 2 and _valid_ip(parts[1]):
                        servers.append(parts[1])
    except OSError:
        pass
    if not servers:
        servers = _windows_servers()
    return servers


def _probe(server: str, timeout: float = 1.5) -> bool:
    try:
        query("example.com", "A", server=server, timeout=timeout)
        return True
    except Exception:  # noqa: BLE001
        return False


def default_server(timeout: float = 1.5) -> Optional[str]:
    """Pick a DNS server that actually answers.

    Candidates are tried in order: the system-configured servers, then
    223.5.5.5, 8.8.8.8 and 1.1.1.1.

    Args:
        timeout: seconds to wait for each probe, default 1.5.

    Returns:
        The address of the first server that answered, or None when none
        of them did.

    Note:
        Only a success is cached. A failed first attempt does not pin the
        process to "no DNS available", so a laptop that just joined a new
        network can try again on the next call.
    """
    cached = _server_cache.get("server")
    if cached:
        return cached

    candidates = _system_servers() + list(_FALLBACK_SERVERS)
    seen = set()
    for server in candidates:
        if server in seen:
            continue
        seen.add(server)
        if _probe(server, timeout):
            _server_cache["server"] = server
            return server
    return None


# --------------------------------------------------------------------- querying
def query(name: str, rtype: str = "A", server: Optional[str] = None,
          timeout: float = 3.0) -> dict:
    """Send one DNS query and return the parsed reply, unwrapped.

    Args:
        name: the domain to look up, e.g. "example.com".
        rtype: record type, one of TYPES. Case-insensitive, default "A".
        server: DNS server address. None means default_server().
        timeout: seconds to wait, default 3.

    Returns:
        A dict with "id", "rcode", "truncated" and "answers"; each answer
        is a dict with name, type, ttl and data. This is the raw layer -
        use resolve() when you want a Result.

    Raises:
        ValueError: unknown record type, or an empty name.
        ConnectionError: no usable DNS server was found.
        OSError, socket.timeout: the network failed.
    """
    qtype = TYPES.get(str(rtype).upper())
    if qtype is None:
        raise ValueError(
            f"unsupported record type: {rtype} (supported: {', '.join(TYPES)})")
    name = (name or "").strip()
    if not name:
        raise ValueError("domain name is empty")

    dns_server = server or default_server()
    if not dns_server:
        raise ConnectionError("no usable DNS server found")

    packet, txid = build_query(name, qtype)

    if qtype == 252:  # AXFR only exists over TCP
        return _query_tcp(dns_server, packet, txid, timeout)

    result = _query_udp(dns_server, packet, timeout)
    if result.get("truncated"):
        # A truncated UDP reply is retried over TCP. Without this a large
        # TXT set or a multi-address answer would look empty.
        try:
            result = _query_tcp(dns_server, packet, txid, timeout, single=True)
        except (OSError, ValueError):
            pass
    return result


def _query_udp(server: str, packet: bytes, timeout: float) -> dict:
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.settimeout(timeout)
    try:
        sock.sendto(packet, (server, 53))
        data, _addr = sock.recvfrom(4096)
    finally:
        sock.close()
    return _parse(data)


def _query_tcp(server: str, packet: bytes, txid: int, timeout: float,
               single: bool = False) -> dict:
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.settimeout(timeout)
    answers: List[dict] = []
    rcode = 0
    truncated = False
    deadline = time.time() + _MAX_AXFR_SECONDS
    try:
        sock.connect((server, 53))
        sock.sendall(struct.pack(">H", len(packet)) + packet)
        while True:
            if len(answers) >= _MAX_AXFR_RECORDS or time.time() > deadline:
                break
            head = _recv_exact(sock, 2)
            if len(head) < 2:
                break
            (length,) = struct.unpack(">H", head)
            if length == 0:
                break
            body = _recv_exact(sock, length)
            if len(body) < length:
                raise ValueError("truncated TCP response")
            parsed = _parse(body)
            rcode = parsed["rcode"]
            truncated = parsed.get("truncated", False)
            answers.extend(parsed["answers"])
            if single:
                break
            if len(answers) >= 2:
                soa = [x for x in answers if x["type"] == "SOA"]
                if len(soa) >= 2:
                    break
    finally:
        sock.close()
    return {"id": txid, "rcode": rcode, "truncated": truncated,
            "answers": answers}


def _recv_exact(sock: socket.socket, size: int) -> bytes:
    """Read exactly size bytes; let a timeout propagate.

    Silence is not a refusal: the caller has to see the timeout instead
    of a short buffer that looks like an empty answer.
    """
    buf = b""
    while len(buf) < size:
        chunk = sock.recv(size - len(buf))
        if not chunk:
            return buf
        buf += chunk
    return buf


# --------------------------------------------------------------------- public API
@guard("dns.resolve")
def resolve(name: str, rtype: str = "A", server: Optional[str] = None,
            timeout: float = 3.0) -> Result:
    """Look up one DNS record and return a Result.

    Args:
        name: the domain to look up, e.g. "example.com".
        rtype: record type - A, AAAA, NS, CNAME, SOA, PTR, MX, TXT, SRV or
            AXFR. Case-insensitive, default "A".
        server: DNS server address to ask. None means "pick one": the
            system servers first, then 223.5.5.5, 8.8.8.8, 1.1.1.1.
        timeout: seconds to wait for the answer, default 3.

    Returns:
        A Result. r.data is a list of records, each a dict with name,
        type, ttl and data. r.empty means the name does not exist
        (NXDOMAIN) or the reply holds no record of that type - r.message
        says which. r.failed means the query never got a usable answer
        (unreachable server, REFUSED, SERVFAIL), which is a network
        problem, not "no record".

    Example:
        >>> r = sec.dns.resolve("example.com", "A")
        >>> r.found and r.data[0]["type"]
        'A'

    Note:
        NXDOMAIN gets one retry through the system resolver, because an
        internal zone can resolve locally while a public server says the
        name does not exist.
    """
    started = time.perf_counter()
    action = f"dns.{str(rtype).upper()}"
    timeout = as_timeout(timeout, "timeout", 3.0)

    try:
        parsed = query(name, rtype, server=server, timeout=timeout)
    except ValueError as exc:
        return emit(Result(action=action, target=str(name), status=Status.ERROR,
                           error=str(exc), elapsed=time.perf_counter() - started))
    except ConnectionError as exc:
        return emit(Result(action=action, target=str(name), status=Status.ERROR,
                           error=str(exc),
                           hint="check the network, or pass server= explicitly",
                           elapsed=time.perf_counter() - started))
    except socket.timeout:
        return emit(Result(action=action, target=str(name), status=Status.ERROR,
                           error="DNS query timed out",
                           hint="try another server, or raise timeout",
                           elapsed=time.perf_counter() - started))
    except OSError as exc:
        return emit(Result(action=action, target=str(name), status=Status.ERROR,
                           error=f"DNS query failed: {exc}",
                           elapsed=time.perf_counter() - started))

    wanted = str(rtype).upper()
    records = [x for x in parsed["answers"] if x["type"] == wanted]
    rcode = parsed["rcode"]

    if rcode == 3:
        # Ask the system resolver too: an internal zone can answer locally
        # while the public server says NXDOMAIN.
        if wanted == "A":
            try:
                ips = sorted({
                    x[4][0] for x in socket.getaddrinfo(name, None)
                    if x[0] == socket.AF_INET
                })
                if ips:
                    return emit(Result(
                        action=action, target=str(name), status=Status.OK,
                        data=[{"name": name, "type": "A", "ttl": 0, "data": ip}
                              for ip in ips],
                        message=f"{len(ips)} A record(s) (from the system resolver)",
                        reason="the authoritative server said NXDOMAIN, "
                               "but the local resolver answers",
                        elapsed=time.perf_counter() - started,
                    ))
            except OSError:
                pass
        return emit(Result(
            action=action, target=str(name), status=Status.EMPTY, data=[],
            message="domain does not exist (NXDOMAIN)",
            reason="the authoritative server says it has no such name; "
                   "this is not a network problem",
            elapsed=time.perf_counter() - started,
        ))

    if rcode != 0:
        # SERVFAIL / REFUSED is the server failing, not an empty answer.
        return emit(Result(
            action=action, target=str(name), status=Status.ERROR, data=[],
            error=f"DNS server returned {RCODE.get(rcode, rcode)}",
            hint="try another DNS server, or retry later",
            elapsed=time.perf_counter() - started,
        ))

    if not records:
        return emit(Result(
            action=action, target=str(name), status=Status.EMPTY, data=[],
            message=f"no {wanted} record",
            reason="query succeeded (NOERROR) but the answer has no such type",
            elapsed=time.perf_counter() - started,
        ))

    return emit(Result(
        action=action, target=str(name), status=Status.OK, data=records,
        message=f"{len(records)} {wanted} record(s)",
        engine="udp", elapsed=time.perf_counter() - started,
    ))


def a(name: str, **kwargs) -> Result:
    """Look up A records (IPv4 addresses) for a name.

    Args:
        name: the domain to look up.
        **kwargs: passed to resolve - server and timeout.

    Returns:
        A Result whose r.data lists the A records. r.empty when the name
        exists but has no A record; r.failed when the query itself failed.

    Example:
        >>> r = sec.dns.a("example.com")
        >>> print(r)
    """
    return resolve(name, "A", **kwargs)


def ns(name: str, **kwargs) -> Result:
    """Look up NS records (the name servers of the zone) for a name.

    Args:
        name: the domain to look up.
        **kwargs: passed to resolve - server and timeout.

    Returns:
        A Result whose r.data lists the NS records. r.empty when the name has
        no NS record at this level - a delegated subdomain often has none.

    Example:
        >>> r = sec.dns.ns("example.com")
        >>> for rec in r.data:
        ...     print(rec["data"])
    """
    return resolve(name, "NS", **kwargs)


def txt(name: str, **kwargs) -> Result:
    """Look up TXT records (SPF, DKIM, site-verification tokens) for a name.

    Args:
        name: the domain to look up. For DKIM pass the full selector name,
            e.g. "default._domainkey.example.com".
        **kwargs: passed to resolve - server and timeout.

    Returns:
        A Result whose r.data lists the TXT strings, already joined from
        their 255-byte chunks.

    Example:
        >>> r = sec.dns.txt("example.com")
        >>> print(r)
    """
    return resolve(name, "TXT", **kwargs)


def mx(name: str, **kwargs) -> Result:
    """Look up MX records for a domain.

    Args:
        name: the domain to look up.
        **kwargs: passed to resolve - server and timeout.

    Returns:
        A Result whose r.data lists the MX records; each item's "data" is
        "preference host", e.g. "10 mail.example.com".

    Example:
        >>> r = sec.dns.mx("example.com")
        >>> for rec in r.data:
        ...     print(rec["data"])
    """
    return resolve(name, "MX", **kwargs)


def cname(name: str, **kwargs) -> Result:
    """Look up the CNAME record for a name.

    Args:
        name: the name to look up.
        **kwargs: passed to resolve - server and timeout.

    Returns:
        A Result whose r.data holds the CNAME target. r.empty is normal for a
        name that is not an alias.

    Example:
        >>> r = sec.dns.cname("www.example.com")
        >>> print(r)
    """
    return resolve(name, "CNAME", **kwargs)


@guard("dns.AXFR")
def axfr(domain: str, server: Optional[str] = None,
         timeout: float = 5.0) -> Result:
    """Try a DNS zone transfer (AXFR) and report what leaked.

    Args:
        domain: the zone name, e.g. "example.com".
        server: the name server to ask. None means default_server(),
            which is usually the wrong box for this - pass the NS
            address explicitly.
        timeout: seconds to wait, default 5.

    Returns:
        A Result. r.found means the server transferred the zone and
        r.data holds every record it handed over, which can be thousands.
        r.empty means the server refused or returned nothing, which is
        the normal, secure configuration. r.failed means the connection
        or the query failed.

    Example:
        >>> r = sec.dns.axfr("example.com", server="192.168.1.53")
        >>> if r.found:
        ...     print(len(r.data), "records leaked")

    Note:
        One server per call. A refusal from one name server proves
        nothing about the others in the zone.
    """
    started = time.perf_counter()
    action = "dns.AXFR"
    timeout = as_timeout(timeout, "timeout", 5.0)

    try:
        parsed = query(domain, "AXFR", server=server, timeout=timeout)
    except socket.timeout:
        return emit(Result(action=action, target=str(domain), status=Status.ERROR,
                           error="timed out connecting to the DNS server",
                           hint="check that the NS answers on 53/tcp",
                           elapsed=time.perf_counter() - started))
    except (OSError, ValueError, ConnectionError, struct.error) as exc:
        return emit(Result(action=action, target=str(domain), status=Status.ERROR,
                           error=f"zone transfer failed: {exc}",
                           elapsed=time.perf_counter() - started))

    records = parsed["answers"]
    if parsed["rcode"] != 0 or not records:
        return emit(Result(
            action=action, target=str(domain), status=Status.EMPTY, data=[],
            message="no zone transfer: the server refused",
            reason=f"rcode {RCODE.get(parsed['rcode'], parsed['rcode'])}",
            hint="that is the normal, secure configuration",
            elapsed=time.perf_counter() - started,
        ))
    return emit(Result(
        action=action, target=str(domain), status=Status.OK, data=records,
        message=f"zone transfer succeeded, {len(records)} record(s) leaked",
        engine="tcp", elapsed=time.perf_counter() - started,
    ))
