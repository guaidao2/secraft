"""Command execution and database sessions (sec.shell)."""

import io
import sys
import types

import pytest

import secraft as sec


# ------------------------------------------------------------------ fakes
class _Channel:
    def __init__(self, out: bytes, err: bytes, code: int):
        self._out = out
        self._err = err
        self._code = code
        self.closed = False

    def recv_ready(self):
        return bool(self._out)

    def recv(self, size):
        chunk, self._out = self._out[:size], self._out[size:]
        return chunk

    def recv_stderr_ready(self):
        return bool(self._err)

    def recv_stderr(self, size):
        chunk, self._err = self._err[:size], self._err[size:]
        return chunk

    def exit_status_ready(self):
        return not self._out and not self._err

    def recv_exit_status(self):
        return self._code

    def close(self):
        self.closed = True


class _Stream:
    def __init__(self, channel):
        self.channel = channel


class _FakeSSHClient:
    def __init__(self, fail=False, outputs=None):
        self.fail = fail
        self.outputs = outputs or {}

    def set_missing_host_key_policy(self, policy):
        pass

    def connect(self, host, **kwargs):
        if self.fail:
            raise PermissionError("Authentication failed")

    def exec_command(self, command, timeout=None):
        out, code = self.outputs.get(command, (b"", 0))
        channel = _Channel(out, b"", code)
        return None, _Stream(channel), _Stream(channel)

    def close(self):
        pass


def _fake_paramiko(monkeypatch, **client_kwargs):
    module = types.ModuleType("paramiko")
    module.SSHClient = lambda: _FakeSSHClient(**client_kwargs)
    module.AutoAddPolicy = lambda: None
    monkeypatch.setitem(sys.modules, "paramiko", module)


class _Cursor:
    def __init__(self, columns=None, rows=None, rowcount=0):
        self.description = [(c,) for c in columns] if columns else None
        self._rows = rows or []
        self.rowcount = rowcount

    def execute(self, statement):
        pass

    def fetchall(self):
        return self._rows

    def close(self):
        pass


class _Conn:
    def __init__(self, fail=False, columns=None, rows=None, rowcount=0):
        self.fail = fail
        self.columns = columns
        self.rows = rows
        self.rowcount = rowcount
        self.committed = False

    def cursor(self):
        return _Cursor(self.columns, self.rows, self.rowcount)

    def commit(self):
        self.committed = True

    def close(self):
        pass


def _fake_pymysql(monkeypatch, **conn_kwargs):
    module = types.ModuleType("pymysql")

    def connect(**kwargs):
        if conn_kwargs.pop("fail", False):
            raise PermissionError("Access denied")
        return _Conn(**conn_kwargs)

    module.connect = connect
    monkeypatch.setitem(sys.modules, "pymysql", module)


# ------------------------------------------------------------------ os shell
def test_ssh_runs_a_command(monkeypatch):
    _fake_paramiko(monkeypatch, outputs={"id": (b"uid=0(root)\n", 0)})
    s = sec.shell.ssh("10.0.0.5", user="root", password="toor")
    assert s.ok and not s.failed
    r = s.run("id")
    assert r.ok
    assert r.data["stdout"] == "uid=0(root)\n"
    assert r.data["exit_code"] == 0
    s.close()


def test_ssh_nonzero_exit_is_empty(monkeypatch):
    _fake_paramiko(monkeypatch, outputs={"ls /nope": (b"", 2)})
    s = sec.shell.ssh("h", user="u", password="p")
    r = s.run("ls /nope")
    assert r.empty
    assert r.data["exit_code"] == 2


def test_ssh_failed_login_carries_reason(monkeypatch):
    _fake_paramiko(monkeypatch, fail=True)
    s = sec.shell.ssh("h", user="u", password="bad")
    assert s.failed
    assert "Authentication failed" in s.error
    r = s.run("id")
    assert r.failed and "Authentication failed" in r.error


def test_ssh_many_hosts_returns_shells(monkeypatch):
    _fake_paramiko(monkeypatch, outputs={"id": (b"ok\n", 0)})
    shells = sec.shell.ssh(["a", "b"], user="u", password="p")
    assert isinstance(shells, sec.shell.Shells)
    assert len(shells) == 2
    batch = shells.run_all("id")
    assert isinstance(batch, sec.Batch)
    assert batch.counts["ok"] == 2
    shells.close()


def test_ssh_run_many(monkeypatch):
    _fake_paramiko(monkeypatch, outputs={"a": (b"1\n", 0), "b": (b"2\n", 3)})
    s = sec.shell.ssh("h", user="u", password="p")
    r = s.run_many(["a", "b"])
    assert r.ok
    assert [row["exit_code"] for row in r.data["rows"]] == [0, 3]


def test_os_shell_repl(monkeypatch, capsys):
    _fake_paramiko(monkeypatch, outputs={"id": (b"root\n", 0)})
    s = sec.shell.ssh("h", user="u", password="p")
    r = s.shell(stream=io.StringIO("id\nexit\n"))
    assert r.ok
    assert r.data["commands"] == 1
    assert "root" in capsys.readouterr().out


# ------------------------------------------------------------------ sql shell
def test_mysql_query_returns_columns_and_rows(monkeypatch):
    _fake_pymysql(monkeypatch, columns=["user"], rows=[("root@localhost",)],
                  rowcount=1)
    q = sec.shell.mysql("h", user="root", password="root")
    assert q.ok
    r = q.query("select user()")
    assert r.ok
    assert r.data["columns"] == ["user"]
    assert r.data["rows"] == [["root@localhost"]]
    assert r.data["rowcount"] == 1
    q.close()


def test_mysql_failed_login(monkeypatch):
    _fake_pymysql(monkeypatch, fail=True)
    q = sec.shell.mysql("h", user="root", password="bad")
    assert q.failed
    assert "Access denied" in q.error
    assert q.query("select 1").failed


def test_mysql_query_many(monkeypatch):
    _fake_pymysql(monkeypatch, columns=["x"], rows=[(1,)], rowcount=1)
    q = sec.shell.mysql("h", user="root", password="root")
    r = q.query_many(["select 1", "select 2"])
    assert r.ok
    assert len(r.data["rows"]) == 2


def test_mysql_tables_statement(monkeypatch):
    seen = {}

    class _C(_Cursor):
        def execute(self, statement):
            seen["sql"] = statement

    class _C2(_Conn):
        def cursor(self):
            return _C(["t"], [], 0)

    module = types.ModuleType("pymysql")
    module.connect = lambda **kw: _C2()
    monkeypatch.setitem(sys.modules, "pymysql", module)

    q = sec.shell.mysql("h", user="root", password="root")
    q.tables()
    assert "information_schema.tables" in seen["sql"]


def test_sql_shell_repl(monkeypatch, capsys):
    _fake_pymysql(monkeypatch, columns=["n"], rows=[(1,)], rowcount=1)
    q = sec.shell.mysql("h", user="root", password="root")
    r = q.shell(stream=io.StringIO("select 1\nquit\n"))
    assert r.ok
    assert r.data["commands"] == 1
    out = capsys.readouterr().out
    assert "select 1" in out      # the echoed statement
    assert "n\n1\n" in out        # header row then value row


def test_mysql_many_hosts_query_all(monkeypatch):
    _fake_pymysql(monkeypatch, columns=["n"], rows=[(1,)], rowcount=1)
    shells = sec.shell.mysql(["a", "b"], user="root", password="root")
    assert len(shells) == 2
    batch = shells.query_all("select 1")
    assert isinstance(batch, sec.Batch)
    assert batch.counts["ok"] == 2
    shells.close()


# ------------------------------------------------- failures and edge cases
def test_run_many_on_dead_session_is_error_not_crash(monkeypatch):
    _fake_paramiko(monkeypatch, fail=True)
    s = sec.shell.ssh("h", user="u", password="bad")
    r = s.run_many(["id", "whoami"])
    assert r.failed
    assert r.data["rows"][0]["failed"] is True
    assert "Authentication failed" in r.data["rows"][0]["error"]


def test_query_many_on_dead_session_is_error_not_crash(monkeypatch):
    _fake_pymysql(monkeypatch, fail=True)
    q = sec.shell.mysql("h", user="u", password="bad")
    r = q.query_many(["select 1"])
    assert r.failed
    assert r.data["rows"][0]["failed"] is True


def test_cidr_and_range_expand_for_shells(monkeypatch):
    _fake_paramiko(monkeypatch)
    shells = sec.shell.ssh("127.0.0.0/30", user="u", password="p")
    assert len(shells) == 2
    assert [s.host for s in shells] == ["127.0.0.1", "127.0.0.2"]

    shells2 = sec.shell.ssh("127.0.0.1-2", user="u", password="p")
    assert len(shells2) == 2


def test_host_port_is_split_for_a_list_entry(monkeypatch):
    seen = {}

    class _C(_FakeSSHClient):
        def connect(self, host, **kwargs):
            seen["host"] = host
            seen["port"] = kwargs.get("port")

    module = types.ModuleType("paramiko")
    module.SSHClient = lambda: _C()
    module.AutoAddPolicy = lambda: None
    monkeypatch.setitem(sys.modules, "paramiko", module)

    sec.shell.ssh(["example.com:2222"], user="u", password="p")
    assert seen == {"host": "example.com", "port": 2222}


def test_shells_empty_failed_is_false():
    shells = sec.shell.Shells([])
    assert shells.failed is False
    assert shells.ok is False


def test_run_all_records_a_batch_summary(monkeypatch):
    _fake_paramiko(monkeypatch, outputs={"id": (b"ok", 0)})
    sec.clear_log()
    shells = sec.shell.ssh(["a", "b"], user="u", password="p")
    shells.run_all("id")
    records = sec.records()
    assert len(records) == 3          # two items + one batch summary
    assert any(rec.action.endswith(".batch") for rec in records)


# ------------------------------------------------- sql transaction handling
class _TxnCursor:
    def __init__(self, conn, columns=None, rows=None, rowcount=0):
        self.conn = conn
        self.description = [(c,) for c in columns] if columns else None
        self._rows = rows or []
        self.rowcount = rowcount

    def execute(self, statement):
        self.conn.statements.append(statement)
        if self.conn.boom and "boom" in statement:
            raise RuntimeError("syntax error")

    def fetchall(self):
        return self._rows

    def close(self):
        pass


class _TxnConn:
    def __init__(self, boom=False, columns=None, rows=None, rowcount=0):
        self.boom = boom
        self.columns = columns
        self.rows = rows
        self.rowcount = rowcount
        self.statements = []
        self.commits = 0
        self.rollbacks = 0

    def cursor(self):
        return _TxnCursor(self, self.columns, self.rows, self.rowcount)

    def commit(self):
        self.commits += 1

    def rollback(self):
        self.rollbacks += 1

    def close(self):
        pass


def _txn_shell(monkeypatch, **kwargs):
    conn = _TxnConn(**kwargs)
    module = types.ModuleType("pymysql")
    module.connect = lambda **kw: conn
    monkeypatch.setitem(sys.modules, "pymysql", module)
    return conn, sec.shell.mysql("h", user="u", password="p")


def test_writes_commit_even_with_unusual_prefixes(monkeypatch):
    for statement in ("replace into t values (1)", "truncate table t",
                      "with x as (select 1) insert into t select * from x",
                      "/* note */ delete from t"):
        conn, q = _txn_shell(monkeypatch)
        q.query(statement)
        assert conn.commits == 1, statement


def test_select_does_not_commit(monkeypatch):
    conn, q = _txn_shell(monkeypatch, columns=["n"], rows=[(1,)])
    q.query("select 1")
    assert conn.commits == 0


def test_error_rolls_back_and_session_keeps_working(monkeypatch):
    conn, q = _txn_shell(monkeypatch, boom=True)
    bad = q.query("boom")
    assert bad.failed
    assert conn.rollbacks == 1
    assert q.query("insert into t values (1)").ok
    assert conn.commits == 1


def test_tables_accepts_a_schema(monkeypatch):
    conn, q = _txn_shell(monkeypatch)
    q.tables(schema="myschema")
    assert "table_schema = 'myschema'" in conn.statements[0]


def test_repl_prints_rowcount_for_writes(monkeypatch, capsys):
    conn, q = _txn_shell(monkeypatch, rowcount=1)
    r = q.shell(stream=io.StringIO("insert into t values (1)\nquit\n"))
    assert r.ok
    assert "1 row(s) affected" in capsys.readouterr().out


# ---------------------------------------------------------------- pump edges
class _FloodChannel:
    """Always has more output and never exits: `yes` in channel form."""

    def __init__(self):
        self.closed = False

    def recv_ready(self):
        return True

    def recv(self, size):
        return b"x" * 64

    def recv_stderr_ready(self):
        return False

    def recv_stderr(self, size):
        return b""

    def exit_status_ready(self):
        return False

    def recv_exit_status(self):
        return 0

    def close(self):
        self.closed = True


def test_endless_output_hits_the_timeout(monkeypatch):
    channel = _FloodChannel()

    class _Client(_FakeSSHClient):
        def exec_command(self, command, timeout=None):
            stream = _Stream(channel)
            return None, stream, stream

    module = types.ModuleType("paramiko")
    module.SSHClient = lambda: _Client()
    module.AutoAddPolicy = lambda: None
    monkeypatch.setitem(sys.modules, "paramiko", module)

    import time as _time
    s = sec.shell.ssh("h", user="u", password="p")
    started = _time.monotonic()
    r = s.run("yes", timeout=0.2)
    elapsed = _time.monotonic() - started
    assert r.failed
    assert "did not finish" in r.error
    assert elapsed < 2.0
    assert channel.closed is True


class _LateChannel:
    """Exit status is ready before the last bytes, and the tail is big."""

    def __init__(self, blocks=None):
        self.blocks = list(blocks if blocks is not None
                           else [b"a" * 65536, b"b" * 65536, b"c" * 65536])

    def recv_ready(self):
        return False

    def recv(self, size):
        return self.blocks.pop(0) if self.blocks else b""

    def recv_stderr_ready(self):
        return False

    def recv_stderr(self, size):
        return b""

    def exit_status_ready(self):
        return True

    def recv_exit_status(self):
        return 0

    def settimeout(self, value):
        pass

    def close(self):
        pass


class _BlockingChannel(_LateChannel):
    """Exit status is ready but reading the tail never returns."""

    def __init__(self):
        super().__init__([])

    def recv(self, size):
        raise TimeoutError("read timed out")

    def recv_stderr(self, size):
        raise TimeoutError("read timed out")


def _client_with(channel):
    class _Client(_FakeSSHClient):
        def exec_command(self, command, timeout=None):
            stream = _Stream(channel)
            return None, stream, stream
    return _Client


def test_big_tail_is_not_lost(monkeypatch):
    channel = _LateChannel()
    module = types.ModuleType("paramiko")
    module.SSHClient = lambda: _client_with(channel)()
    module.AutoAddPolicy = lambda: None
    monkeypatch.setitem(sys.modules, "paramiko", module)

    s = sec.shell.ssh("h", user="u", password="p")
    r = s.run("big")
    assert r.ok
    assert len(r.data["stdout"]) == 3 * 65536


def test_blocking_tail_respects_the_timeout(monkeypatch):
    channel = _BlockingChannel()
    module = types.ModuleType("paramiko")
    module.SSHClient = lambda: _client_with(channel)()
    module.AutoAddPolicy = lambda: None
    monkeypatch.setitem(sys.modules, "paramiko", module)

    import time as _time
    s = sec.shell.ssh("h", user="u", password="p")
    started = _time.monotonic()
    r = s.run("blocked", timeout=0.3)
    assert r.failed
    assert _time.monotonic() - started < 2.0


# --------------------------------------------------------------- misc edges
def test_single_address_cidr_returns_a_session(monkeypatch):
    _fake_paramiko(monkeypatch)
    s = sec.shell.ssh("127.0.0.1/32", user="u", password="p")
    assert isinstance(s, sec.shell.OSShell)


def test_partial_batch_says_so(monkeypatch):
    _fake_paramiko(monkeypatch, fail=False)
    from secraft.result import Result

    good = Result(action="os.run", target="a:22", status="ok")
    bad = Result(action="os.run", target="b:22", status="error", error="x")
    batch = sec.Batch("os.run", [good, bad])
    assert "partial" in batch.summary()


def test_read_only_detection():
    from secraft.shell import _READ_ONLY

    assert _READ_ONLY("select 1") is True
    assert _READ_ONLY("/* c */ select 1") is True
    assert _READ_ONLY("-- c\nselect 1") is True
    assert _READ_ONLY("# c\nselect 1") is True
    assert _READ_ONLY("/* c */ insert into t values (1)") is False
    assert _READ_ONLY("EXPLAIN ANALYZE INSERT INTO t SELECT 1") is False
    assert _READ_ONLY("select * into t2 from t") is False
    assert _READ_ONLY("truncate table t") is False


def test_cursor_is_closed_after_an_error(monkeypatch):
    closed = {}

    class _C(_TxnCursor):
        def close(self):
            closed["yes"] = True

    class _Conn2(_TxnConn):
        def cursor(self):
            return _C(self)

    module = types.ModuleType("pymysql")
    module.connect = lambda **kw: _Conn2(boom=True)
    monkeypatch.setitem(sys.modules, "pymysql", module)

    q = sec.shell.mysql("h", user="u", password="p")
    assert q.query("boom").failed
    assert closed.get("yes") is True


def test_a_file_with_one_line_is_still_shells(monkeypatch, tmp_path):
    _fake_paramiko(monkeypatch)
    path = tmp_path / "one.txt"
    path.write_text("127.0.0.1\n", encoding="utf-8")

    shells = sec.shell.ssh(str(path), user="u", password="p")
    assert isinstance(shells, sec.shell.Shells)
    assert len(shells) == 1


def test_render_does_not_repeat_the_partial_line():
    from secraft.result import Result

    batch = sec.Batch("os.run", [
        Result(action="os.run", target="a:22", status="ok"),
        Result(action="os.run", target="b:22", status="error", error="x"),
    ])
    text = batch.render()
    assert text.count("partial") == 1


class _SlowTailChannel(_LateChannel):
    """The tail reads time out once before the final bytes arrive."""

    def __init__(self):
        super().__init__([b"slow tail"])
        self.timeouts = 1

    def recv(self, size):
        if self.timeouts:
            self.timeouts -= 1
            raise TimeoutError("sub-timeout")
        return super().recv(size)


def test_slow_tail_is_not_reported_as_a_timeout(monkeypatch):
    channel = _SlowTailChannel()
    module = types.ModuleType("paramiko")
    module.SSHClient = lambda: _client_with(channel)()
    module.AutoAddPolicy = lambda: None
    monkeypatch.setitem(sys.modules, "paramiko", module)

    import time as _time
    s = sec.shell.ssh("h", user="u", password="p")
    started = _time.monotonic()
    r = s.run("slow", timeout=5)
    assert r.ok, r.error
    assert r.data["stdout"] == "slow tail"
    assert _time.monotonic() - started < 3


def test_read_only_treats_explain_into_and_unclosed_as_writes():
    from secraft.shell import _READ_ONLY

    assert _READ_ONLY("EXPLAIN ANALYZE SELECT * INTO t2 FROM t") is False
    assert _READ_ONLY("select 'unclosed into") is False
    assert _READ_ONLY("select /* unclosed into") is False
    assert _READ_ONLY("select 1") is True


def test_line_comment_may_end_at_eof():
    from secraft.shell import _READ_ONLY

    assert _READ_ONLY("select 1 -- into") is True
    assert _READ_ONLY("select 1 # into") is True
    assert _READ_ONLY("select 'unclosed") is False
