"""Table views: Result.table, Batch.table, and CLI --table."""

import secraft as sec
from secraft.result import Result


def _subdomain_result():
    return Result(
        action="subdomain", target="example.com", status="ok",
        data=[
            {"sub": "ad.example.com", "ips": ["104.1.2.3", "104.1.2.4"]},
            {"sub": "api.example.com", "ips": ["104.1.2.5"]},
        ],
    )


def test_table_renders_columns_and_rows():
    text = _subdomain_result().table()
    lines = text.splitlines()
    assert lines[0].split() == ["sub", "ips"]
    assert set(lines[1]) <= {"-", " "}
    assert "ad.example.com" in lines[2]
    assert "104.1.2.3, 104.1.2.4" in lines[2]


def test_table_column_selection_and_limit():
    text = _subdomain_result().table(columns=["sub"], limit=1)
    assert "ips" not in text
    assert "ad.example.com" in text
    assert "api.example.com" not in text
    assert "2 rows" in text


def test_table_truncates_long_cells():
    long_name = "x" * 200 + ".example.com"
    r = Result(action="t", target="t", status="ok",
               data=[{"sub": long_name, "ip": "1.1.1.1"}])
    text = r.table(max_col=20)
    assert long_name not in text
    assert "…" in text


def test_table_handles_a_single_dict():
    r = Result(action="ping", target="h", status="ok",
               data={"host": "h", "alive": True})
    text = r.table()
    assert "host" in text.splitlines()[0]
    assert "h" in text


def test_batch_table():
    b = sec.portscan(["127.0.0.1", "127.0.0.2"], ports=[1], timeout=0.2)
    text = b.table(limit=5)
    assert isinstance(text, str) and text.strip()


def test_cli_table_flag(capsys):
    from secraft import cli

    cli._REGISTRY.clear()

    @cli.command
    def rows():
        """Two rows."""
        return _subdomain_result()

    try:
        assert cli.run(["rows", "--table"]) == 0
        out = capsys.readouterr().out
        assert "ad.example.com" in out
        assert "sub" in out.splitlines()[0]
    finally:
        cli._REGISTRY.clear()
