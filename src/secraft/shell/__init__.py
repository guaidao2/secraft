"""Use a credential instead of just checking it.

`sec.ssh` answers "does this password work". This module answers the next
question: "now that it works, run something".

    s = sec.shell.ssh("10.0.0.5", user="root", password="toor")
    if s.failed:
        print(s.error)
    else:
        print(s.run("id").data["stdout"])
        s.shell()          # interactive, like pwntools' interactive()

    q = sec.shell.mysql("10.0.0.6", user="root", password="root")
    print(q.query("select user()").data["rows"])

Same three states as everywhere else: a session that cannot connect carries
`.failed`/`.error`, a command that runs carries its output in `r.data`, and an
empty result is still `r.ok` because the command did run.

Two shapes, on purpose:

* one host -> a session object you keep using
* many hosts -> a `Shells` container whose `.run_all()` / `.query_all()`
  return a `Batch`, exactly like `sec.portscan(["a", "b"])`

Interactive shells read stdin and exit on `exit`, `quit` or Ctrl-D. When stdin
is not a terminal (a pipe, CI, a test) they read lines anyway, so the code
path is testable instead of being a special case.
"""

from __future__ import annotations

import os
import socket
import sys
import time
from typing import Any, Iterable, List, Optional

from .._guard import as_int, as_port, as_timeout, guard
from ..batch import (Batch, _split_host_port, as_targets, expand_targets,
                     is_multi, record)
from ..ledger import emit
from ..result import Result, Status

__all__ = ["Shell", "OSShell", "SQLShell", "Shells", "ssh", "mysql",
           "postgres"]


def _result(action: str, target: str, status: str, data: Any = None,
            message: str = "", error: str = "", hint: str = "",
            reason: str = "", elapsed: float = 0.0) -> Result:
    return Result(action=action, target=target, status=status, data=data,
                  message=message, error=error, hint=hint, reason=reason,
                  elapsed=elapsed, engine="shell")


_READ_ONLY_WORDS = ("select", "show", "explain", "describe", "desc",
                    "values", "table")
_WRITE_WORDS = ("insert", "update", "delete", "merge", "truncate", "into",
                "create", "drop", "alter", "grant", "revoke")


def _strip_sql_noise(statement: str):
    """Remove comments and quoted literals; None when one is left unclosed."""
    out = []
    i = 0
    quote = None
    length = len(statement)
    while i < length:
        char = statement[i]
        if quote:
            if char == quote:
                if i + 1 < length and statement[i + 1] == quote:
                    i += 2
                    continue
                quote = None
            i += 1
            continue
        if char in ("'", '"', "`"):
            quote = char
            out.append(" ")
            i += 1
            continue
        if statement.startswith("--", i) or char == "#":
            end = statement.find("\n", i)
            if end < 0:
                break                    # a line comment may end at EOF
            i = end + 1
            out.append(" ")
            continue
        if statement.startswith("/*", i):
            end = statement.find("*/", i + 2)
            if end < 0:
                return None              # unterminated block comment
            i = end + 2
            out.append(" ")
            continue
        out.append(char)
        i += 1
    if quote:
        return None                      # unterminated literal
    return "".join(out)


def _READ_ONLY(statement: str) -> bool:
    """True when the statement cannot change data.

    This is a heuristic, not a SQL parser: comments and quoted literals are
    removed first, then a read-looking statement is a write if a write
    keyword appears before its first ``from`` (so ``SELECT ... INTO`` counts)
    or, for anything else, anywhere at all (so ``EXPLAIN ANALYZE INSERT``
    counts).
    """
    stripped = _strip_sql_noise(statement)
    if stripped is None:
        # An unterminated quote or comment: the server will reject it, and
        # treating it as a write keeps the decision on the safe side.
        return False
    text = stripped.strip()
    if not text:
        return False
    first = text.split(None, 1)[0].lower()
    if first not in _READ_ONLY_WORDS:
        return False
    if first == "select":
        head = text.lower().split(" from ", 1)[0].split()
        return "into" not in head
    words = text.lower().split()
    return not any(word in words for word in _WRITE_WORDS)


def _print_repl_output(result: Result) -> None:
    """Print what a command returned, the way an interactive shell would."""
    if result.failed:
        print(f"error: {result.error}", file=sys.stderr)
        return
    data = result.data if isinstance(result.data, dict) else {}
    text = data.get("stdout")
    if text:
        print(text, end="" if str(text).endswith("\n") else "\n")
    rows = data.get("rows")
    if rows:
        columns = data.get("columns") or []
        if columns:
            print("\t".join(str(col) for col in columns))
        for row in rows:
            print("\t".join(str(value) for value in row))
    elif "rowcount" in data and data.get("rowcount") is not None:
        # A write with no result set: say so, otherwise the prompt looks dead.
        print(f"{data['rowcount']} row(s) affected")


class Shell:
    """Common behaviour: a connect Result, a close, a context manager."""

    kind = "shell"

    def __init__(self, host: str, port: int, user: str, timeout: float):
        self.host = host
        self.port = port
        self.user = user
        self.timeout = timeout
        self.connect_result: Optional[Result] = None
        self._handle: Any = None

    @property
    def target(self) -> str:
        return f"{self.host}:{self.port}"

    @property
    def connected(self) -> bool:
        return self._handle is not None

    @property
    def ok(self) -> bool:
        return (self.connect_result is not None
                and self.connect_result.status == Status.OK)

    @property
    def failed(self) -> bool:
        return (self.connect_result is not None
                and self.connect_result.status == Status.ERROR)

    @property
    def error(self) -> str:
        return self.connect_result.error if self.connect_result is not None else ""

    @property
    def hint(self) -> str:
        return self.connect_result.hint if self.connect_result is not None else ""

    def close(self) -> None:
        handle, self._handle = self._handle, None
        if handle is not None:
            try:
                handle.close()
            except Exception:  # noqa: BLE001 - closing must never raise
                pass

    def __enter__(self) -> "Shell":
        return self

    def __exit__(self, *exc_info: Any) -> None:
        self.close()

    def __repr__(self) -> str:
        state = "open" if self.connected else "closed"
        return f"{type(self).__name__}({self.target}, {state})"

    # ---------------------------------------------------------------- repl
    def _repl(self, action: str, prompt: str, execute,
              stream: Any = None) -> Result:
        """Run one command per line until exit/quit/EOF."""
        started = time.perf_counter()
        source = stream if stream is not None else sys.stdin
        count = 0
        last = None
        print(f"{self.kind} shell on {self.target} - type exit to leave")
        while True:
            try:
                if source is sys.stdin:
                    line = input(prompt)
                else:
                    line = source.readline()
                    if not line:
                        break
                    line = line.rstrip("\n")
                    print(f"{prompt}{line}")
            except (EOFError, KeyboardInterrupt):
                print()
                break
            command = line.strip()
            if command.lower() in ("exit", "quit", "\\q"):
                break
            if not command:
                continue
            last = execute(command)
            count += 1
            if last is not None:
                _print_repl_output(last)
        return emit(_result(
            action, self.target, Status.OK,
            data={"commands": count, "interactive": True},
            message=f"{count} command(s) in the {self.kind} shell",
            elapsed=time.perf_counter() - started,
        ))


class OSShell(Shell):
    """An SSH session you can run commands on."""

    kind = "os"

    def run(self, command: str, timeout: Optional[float] = None) -> Result:
        """Run one command and capture stdout, stderr and the exit code."""
        if self._handle is None:
            return _result("os.run", self.target, Status.ERROR,
                           error=self.error or "not connected",
                           hint=self.hint or "open the session first")
        wait = as_timeout(timeout, "timeout", self.timeout)
        started = time.perf_counter()
        try:
            _stdin, stdout, stderr = self._handle.exec_command(
                command, timeout=wait)
            channel = stdout.channel
            # Pump both streams until the command exits: reading stdout to the
            # end before touching stderr can deadlock when stderr fills up,
            # and recv_exit_status() alone has no timeout. The deadline is
            # checked inside the drain loops too, otherwise a command that
            # never stops writing (`yes`, `cat /dev/zero`) keeps us here
            # forever.
            out_parts: List[bytes] = []
            err_parts: List[bytes] = []
            deadline = time.monotonic() + wait

            def _timed_out() -> Result:
                channel.close()
                return _result(
                    "os.run", self.target, Status.ERROR,
                    data={"command": command, "stdout": b"".join(
                        out_parts).decode("utf-8", "replace"),
                        "stderr": b"".join(err_parts).decode("utf-8",
                                                             "replace"),
                        "exit_code": None, "host": self.host,
                        "user": self.user},
                    error=f"command did not finish within {wait:g}s",
                    hint="raise timeout, or run it detached on the target",
                    reason="the channel was still open when the waiting "
                           "limit was reached",
                    elapsed=time.perf_counter() - started)

            while True:
                while channel.recv_ready():
                    out_parts.append(channel.recv(65536))
                    if time.monotonic() > deadline:
                        return _timed_out()
                while channel.recv_stderr_ready():
                    err_parts.append(channel.recv_stderr(65536))
                    if time.monotonic() > deadline:
                        return _timed_out()
                if channel.exit_status_ready():
                    # The exit status can be ready before the last bytes are
                    # readable, and the tail can be bigger than one chunk.
                    # Keep reading in blocking mode (bounded by the same
                    # deadline) until both streams report EOF, so nothing is
                    # dropped and nothing hangs.
                    remaining = deadline - time.monotonic()
                    if remaining <= 0:
                        return _timed_out()
                    try:
                        channel.settimeout(min(remaining, 1.0))
                    except Exception:       # noqa: BLE001 - fake channels
                        pass
                    try:
                        tail = channel.recv(65536)
                        if tail:
                            out_parts.append(tail)
                            continue
                        tail_err = channel.recv_stderr(65536)
                        if tail_err:
                            err_parts.append(tail_err)
                            continue
                    except socket.timeout:
                        # The 1s sub-timeout only paces the loop: the command
                        # is done, so keep draining until the caller's own
                        # deadline instead of calling it a timeout early.
                        if time.monotonic() >= deadline:
                            return _timed_out()
                        continue
                    except Exception as exc:  # noqa: BLE001 - real read error
                        channel.close()
                        return _result(
                            "os.run", self.target, Status.ERROR,
                            data={"command": command, "stdout": b"".join(
                                out_parts).decode("utf-8", "replace"),
                                "stderr": b"".join(err_parts).decode(
                                    "utf-8", "replace"),
                                "exit_code": None, "host": self.host,
                                "user": self.user},
                            error=f"{type(exc).__name__}: {exc}",
                            hint="the channel broke while reading the tail",
                            reason="the output could not be read to the end",
                            elapsed=time.perf_counter() - started)
                    break                    # both streams reached EOF
                if time.monotonic() > deadline:
                    return _timed_out()
                time.sleep(0.01)
            out = b"".join(out_parts).decode("utf-8", "replace")
            err = b"".join(err_parts).decode("utf-8", "replace")
            code = channel.recv_exit_status()
        except Exception as exc:  # noqa: BLE001 - paramiko raises many types
            return _result("os.run", self.target, Status.ERROR,
                           error=f"{type(exc).__name__}: {exc}",
                           hint="the session may have dropped; reconnect")
        data = {"command": command, "stdout": out, "stderr": err,
                "exit_code": code, "host": self.host, "user": self.user}
        status = Status.OK if code == 0 else Status.EMPTY
        return emit(_result(
            "os.run", self.target, status, data=data,
            message=(out.strip().splitlines()[0][:80] if out.strip()
                     else f"exit {code}"),
            reason=f"exit code {code}",
            elapsed=time.perf_counter() - started,
        ))

    def run_many(self, commands: Iterable[str], timeout: Optional[float] = None,
                 stop_on_error: bool = False) -> Result:
        """Run several commands in order on this one session.

        Pass a list: a bare string is one command, not one per character.
        """
        if isinstance(commands, str):
            commands = [commands]
        started = time.perf_counter()
        rows = []
        errors = 0
        for command in commands:
            result = self.run(command, timeout)
            data = result.data or {}
            rows.append({"command": command,
                         "stdout": data.get("stdout", ""),
                         "stderr": data.get("stderr", ""),
                         "exit_code": data.get("exit_code"),
                         "failed": result.failed,
                         "error": result.error})
            if result.failed:
                errors += 1
            if result.failed or (stop_on_error
                                 and data.get("exit_code") not in (0, None)):
                break
        if errors:
            status = Status.ERROR
        elif all(row["exit_code"] == 0 for row in rows):
            status = Status.OK
        else:
            status = Status.EMPTY
        return emit(_result(
            "os.run_many", self.target, status,
            data={"host": self.host, "user": self.user, "rows": rows},
            message=f"{len(rows)} command(s), {errors} could not run, "
                    f"{sum(1 for r in rows if r['exit_code'] not in (0, None))}"
                    f" non-zero",
            elapsed=time.perf_counter() - started,
        ))

    def shell(self, stream: Any = None) -> Result:
        """Interactive command prompt; exit with exit/quit/Ctrl-D."""
        if self._handle is None:
            return _result("os.shell", self.target, Status.ERROR,
                           error=self.error or "not connected")
        return self._repl("os.shell", f"{self.user}@{self.host}$ ",
                          self.run, stream)


class SQLShell(Shell):
    """A database session you can query."""

    kind = "sql"

    def __init__(self, host: str, port: int, user: str, timeout: float,
                 database: str = "", dialect: str = "mysql"):
        super().__init__(host, port, user, timeout)
        self.database = database
        self.dialect = dialect

    def query(self, statement: str) -> Result:
        """Run one statement and return columns, rows and rowcount."""
        if self._handle is None:
            return _result("sql.query", self.target, Status.ERROR,
                           error=self.error or "not connected",
                           hint=self.hint or "open the session first")
        started = time.perf_counter()
        clean = statement.strip().rstrip(";")
        if not clean:
            return _result("sql.query", self.target, Status.ERROR,
                           error="empty statement")
        cursor = None
        try:
            cursor = self._handle.cursor()
            cursor.execute(clean)
            columns: List[str] = []
            rows: List[list] = []
            if cursor.description:
                columns = [str(col[0]) for col in cursor.description]
                rows = [list(row) for row in cursor.fetchall()]
            rowcount = cursor.rowcount
            # Commit unless the statement is read-only. A prefix list used to
            # decide this, which silently dropped writes such as "replace",
            # "truncate" and "with ... insert" when the session closed.
            if not _READ_ONLY(clean):
                self._handle.commit()
        except Exception as exc:  # noqa: BLE001 - driver errors vary
            try:
                self._handle.rollback()      # postgres aborts the transaction
            except Exception:                # noqa: BLE001
                pass
            return _result("sql.query", self.target, Status.ERROR,
                           error=f"{type(exc).__name__}: {exc}",
                           hint="check the statement; the session may have dropped")
        finally:
            # Close even when the statement failed: a long REPL would leak
            # one cursor per error otherwise.
            if cursor is not None:
                try:
                    cursor.close()
                except Exception:  # noqa: BLE001
                    pass
        data = {"statement": statement, "columns": columns, "rows": rows,
                "rowcount": rowcount, "host": self.host, "user": self.user,
                "database": self.database, "dialect": self.dialect}
        message = (f"{len(rows)} row(s)" if columns
                   else f"{rowcount} row(s) affected")
        return emit(_result(
            "sql.query", self.target, Status.OK, data=data, message=message,
            elapsed=time.perf_counter() - started,
        ))

    def query_many(self, statements: Iterable[str]) -> Result:
        """Run several statements in order on this one session.

        Pass a list: a bare string is one statement, not one per character.
        """
        if isinstance(statements, str):
            statements = [statements]
        started = time.perf_counter()
        rows = []
        errors = 0
        for statement in statements:
            result = self.query(statement)
            data = result.data or {}
            if result.failed:
                errors += 1
            rows.append({"statement": statement,
                         "columns": data.get("columns", []),
                         "rows": data.get("rows", []),
                         "rowcount": data.get("rowcount"),
                         "failed": result.failed,
                         "error": result.error})
        return emit(_result(
            "sql.query_many", self.target,
            Status.ERROR if errors else Status.OK,
            data={"host": self.host, "user": self.user, "rows": rows},
            message=f"{len(rows)} statement(s), {errors} failed",
            elapsed=time.perf_counter() - started,
        ))

    def tables(self, schema: Optional[str] = None) -> Result:
        """List tables.

        Args:
            schema: optional schema/database name to restrict to. Default is
                mysql's current database, or every non-system schema on
                postgres.
        """
        if self.dialect == "postgres":
            where = ("where table_schema not in "
                     "('pg_catalog','information_schema')")
            if schema:
                escaped = schema.replace("'", "''")
                where = f"where table_schema = '{escaped}'"
            statement = ("select table_schema, table_name from "
                         f"information_schema.tables {where} order by 1,2")
        else:
            if schema:
                escaped = schema.replace("'", "''")
                condition = f"table_schema = '{escaped}'"
            else:
                condition = "table_schema = database()"
            statement = ("select table_name from information_schema.tables"
                         f" where {condition} order by 1")
        return self.query(statement)

    def shell(self, stream: Any = None) -> Result:
        """Interactive SQL prompt; end each statement with any of exit/quit."""
        if self._handle is None:
            return _result("sql.shell", self.target, Status.ERROR,
                           error=self.error or "not connected")
        return self._repl("sql.shell", f"{self.dialect}> ", self.query, stream)


class Shells:
    """Many sessions, one container - the batch shape for shells."""

    def __init__(self, sessions: List[Shell]):
        self.sessions = sessions

    def __iter__(self):
        return iter(self.sessions)

    def __len__(self) -> int:
        return len(self.sessions)

    @property
    def failed(self) -> bool:
        return bool(self.sessions) and all(s.failed for s in self.sessions)

    @property
    def ok(self) -> bool:
        return any(session.ok for session in self.sessions)

    @property
    def errors(self) -> List[str]:
        return [session.error for session in self.sessions if session.failed]

    def run_all(self, command: str, timeout: Optional[float] = None) -> Batch:
        """Run one command on every session; Batch of Results."""
        results = [session.run(command, timeout) for session in self.sessions]
        return record(Batch("os.run", results),
                      {"command": command, "sessions": len(results)},
                      emit_items=False)

    def query_all(self, statement: str) -> Batch:
        """Run one statement on every session; Batch of Results."""
        results = [session.query(statement) for session in self.sessions]
        return record(Batch("sql.query", results),
                      {"statement": statement, "sessions": len(results)},
                      emit_items=False)

    def close(self) -> None:
        for session in self.sessions:
            session.close()

    def __enter__(self) -> "Shells":
        return self

    def __exit__(self, *exc_info: Any) -> None:
        self.close()

    def __repr__(self) -> str:
        return f"Shells({len(self.sessions)} session(s))"


def _split_auth(user: Any, password: Any) -> tuple:
    return str(user), password


@guard("shell.ssh")
def ssh(host: Any, port: int = 22, user: str = "root",
        password: Optional[str] = None, key: Optional[str] = None,
        passphrase: Optional[str] = None, timeout: float = 10.0,
        hosts_at_once: int = 4):
    """Open an SSH session (or one per host) and keep it.

    Args:
        host: one host, a list, a file, a CIDR block or a range.
        port: SSH port, default 22.
        user: username, default "root".
        password: password to authenticate with.
        key: path to a private key file, used when password is None.
        passphrase: passphrase for the key.
        timeout: seconds for connect and for each command, default 10.
        hosts_at_once: how many sessions to open in parallel.

    Returns:
        One host: an OSShell with `.run()`, `.run_many()`, `.shell()` and
        `.close()`, carrying `.ok`/`.failed`/`.error` for the connect.
        Many hosts: a Shells container with `.run_all()` returning a Batch.

    Example:
        >>> with sec.shell.ssh("10.0.0.5", user="root", password="toor") as s:
        ...     print(s.run("id").data["stdout"])
        uid=0(root) gid=0(root) groups=0(root)

    Note:
        Invalid arguments (port 0, an empty target list) come back as a failed
        Result, while a failed login comes back as a session with `.failed`
        set - the two are deliberately different: one is a bug in the script,
        the other is a fact about the target.
        Only use this on hosts you own or are authorised to test.
    """
    import paramiko

    port = as_port(port)
    timeout = as_timeout(timeout, "timeout", 10.0)
    hosts_at_once = as_int(hosts_at_once, "hosts_at_once", 1, 64)

    def connect_one(target: str) -> OSShell:
        host_only, explicit = _split_host_port(target)
        use_port = explicit or port
        session = OSShell(host_only, use_port, str(user), timeout)
        client = paramiko.SSHClient()
        client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
        try:
            client.connect(host_only, port=use_port, username=str(user),
                           password=password if password is not None else None,
                           key_filename=key, passphrase=passphrase,
                           timeout=timeout, allow_agent=False,
                           look_for_keys=bool(key))
        except Exception as exc:  # noqa: BLE001 - paramiko raises many types
            client.close()
            message = f"{type(exc).__name__}: {exc}"
            hint = "check the credentials; sec.ssh can verify them first"
            if "banner" in message.lower():
                hint = ("the peer dropped the connection before the SSH "
                        "greeting: it may not be SSH, or sshd is refusing "
                        "this source for a moment (rate limiting)")
            session.connect_result = _result(
                "os.connect", session.target, Status.ERROR,
                error=message, hint=hint)
            return session
        session._handle = client
        session.connect_result = _result(
            "os.connect", session.target, Status.OK,
            message=f"connected as {user}")
        return session

    if not is_multi(host):
        return connect_one(str(host).strip())

    targets = expand_targets(host)
    if (len(targets) == 1 and isinstance(host, str)
            and not os.path.isfile(host.strip())):
        return connect_one(targets[0])
    limit = max(1, min(hosts_at_once, len(targets)))
    from concurrent.futures import ThreadPoolExecutor
    with ThreadPoolExecutor(max_workers=limit) as pool:
        sessions = list(pool.map(connect_one, targets))
    return Shells(sessions)


@guard("shell.mysql")
def mysql(host: Any, port: int = 3306, user: str = "root",
          password: Optional[str] = None, database: str = "",
          timeout: float = 10.0, hosts_at_once: int = 4):
    """Open a MySQL session (or one per host) and keep it.

    Args:
        host: one host, a list, a file, a CIDR block or a range.
        port: default 3306.
        user: username, default "root".
        password: password to authenticate with.
        database: database to select; empty means the server default.
        timeout: seconds for connect, default 10.
        hosts_at_once: how many sessions to open in parallel.

    Returns:
        One host: a SQLShell with `.query()`, `.query_many()`, `.tables()`,
        `.shell()` and `.close()`. Many hosts: a Shells container with
        `.query_all()` returning a Batch.
    """
    import pymysql

    port = as_port(port)
    timeout = as_timeout(timeout, "timeout", 10.0)
    hosts_at_once = as_int(hosts_at_once, "hosts_at_once", 1, 64)

    def connect_one(target: str) -> SQLShell:
        host_only, explicit = _split_host_port(target)
        use_port = explicit or port
        session = SQLShell(host_only, use_port, str(user), timeout,
                           database=database, dialect="mysql")
        try:
            handle = pymysql.connect(host=host_only, port=use_port,
                                     user=str(user),
                                     password=password or "",
                                     database=database or None,
                                     connect_timeout=timeout,
                                     read_timeout=timeout,
                                     write_timeout=timeout,
                                     charset="utf8mb4")
        except Exception as exc:  # noqa: BLE001
            session.connect_result = _result(
                "sql.connect", session.target, Status.ERROR,
                error=f"{type(exc).__name__}: {exc}",
                hint="check the credentials; sec.mysql can verify them first")
            return session
        session._handle = handle
        session.connect_result = _result(
            "sql.connect", session.target, Status.OK,
            message=f"connected as {user}")
        return session

    if not is_multi(host):
        return connect_one(str(host).strip())

    targets = expand_targets(host)
    if (len(targets) == 1 and isinstance(host, str)
            and not os.path.isfile(host.strip())):
        return connect_one(targets[0])
    limit = max(1, min(hosts_at_once, len(targets)))
    from concurrent.futures import ThreadPoolExecutor
    with ThreadPoolExecutor(max_workers=limit) as pool:
        sessions = list(pool.map(connect_one, targets))
    return Shells(sessions)


@guard("shell.postgres")
def postgres(host: Any, port: int = 5432, user: str = "postgres",
             password: Optional[str] = None, database: str = "postgres",
             timeout: float = 10.0, hosts_at_once: int = 4):
    """Open a PostgreSQL session (or one per host) and keep it.

    Args:
        host: one host, a list, a file, a CIDR block or a range.
        port: default 5432.
        user: username, default "postgres".
        password: password to authenticate with.
        database: database to connect to, default "postgres".
        timeout: seconds for connect, default 10.
        hosts_at_once: how many sessions to open in parallel.

    Returns:
        One host: a SQLShell with `.query()`, `.query_many()`, `.tables()`,
        `.shell()` and `.close()`. Many hosts: a Shells container with
        `.query_all()` returning a Batch.
    """
    import psycopg2

    port = as_port(port)
    timeout = as_timeout(timeout, "timeout", 10.0)
    hosts_at_once = as_int(hosts_at_once, "hosts_at_once", 1, 64)

    def connect_one(target: str) -> SQLShell:
        host_only, explicit = _split_host_port(target)
        use_port = explicit or port
        session = SQLShell(host_only, use_port, str(user), timeout,
                           database=database, dialect="postgres")
        try:
            handle = psycopg2.connect(host=host_only, port=use_port,
                                      user=str(user),
                                      password=password or "",
                                      dbname=database or None,
                                      connect_timeout=max(1, int(timeout)))
        except Exception as exc:  # noqa: BLE001
            session.connect_result = _result(
                "sql.connect", session.target, Status.ERROR,
                error=f"{type(exc).__name__}: {exc}",
                hint="check the credentials; sec.postgres can verify them first")
            return session
        session._handle = handle
        session.connect_result = _result(
            "sql.connect", session.target, Status.OK,
            message=f"connected as {user}")
        return session

    if not is_multi(host):
        return connect_one(str(host).strip())

    targets = expand_targets(host)
    if (len(targets) == 1 and isinstance(host, str)
            and not os.path.isfile(host.strip())):
        return connect_one(targets[0])
    limit = max(1, min(hosts_at_once, len(targets)))
    from concurrent.futures import ThreadPoolExecutor
    with ThreadPoolExecutor(max_workers=limit) as pool:
        sessions = list(pool.map(connect_one, targets))
    return Shells(sessions)
