"""The CLI layer: decorator, argument mapping, output, exit codes."""

import json

import pytest

import secraft as sec
from secraft import cli
from secraft.result import Result


@pytest.fixture(autouse=True)
def _clean_registry():
    cli._REGISTRY.clear()
    yield
    cli._REGISTRY.clear()


def _res(status, message="msg", data=None):
    return Result(action="t", target="t", status=status, message=message,
                  data=data or {})


def test_register_and_run_ok(capsys):
    @cli.command
    def hello(name, times: int = 1):
        """Say hello."""
        return _res("ok", message=f"hi {name} x{times}", data={"n": times})

    code = cli.run(["hello", "bob", "--times", "3"])
    out = capsys.readouterr().out
    assert code == 0
    assert "hi bob x3" in out
    assert cli.commands() == ["hello"]


def test_json_output(capsys):
    @cli.command
    def show(value: str = "x"):
        """Show a value."""
        return _res("ok", data={"value": value})

    code = cli.run(["--json", "show", "--value", "y"])
    payload = json.loads(capsys.readouterr().out)
    assert code == 0
    assert payload["data"]["value"] == "y"
    assert payload["status"] == "ok"


def test_exit_codes_follow_status():
    @cli.command
    def nothing():
        """Empty result."""
        return _res("empty")

    @cli.command
    def broken():
        """Failed result."""
        return _res("error")

    assert cli.run(["nothing"]) == 1
    assert cli.run(["broken"]) == 2


def test_bool_flag_and_named_command(capsys):
    @cli.command(name="loud")
    def shout(text, upper: bool = False):
        """Shout text."""
        return _res("ok", message=text.upper() if upper else text)

    cli.run(["loud", "hi", "--upper"])
    assert "HI" in capsys.readouterr().out

    cli.run(["loud", "hi"])
    assert "hi" in capsys.readouterr().out


def test_float_and_type_conversion():
    seen = {}

    @cli.command
    def timed(seconds: float = 1.0):
        """Record a float."""
        seen["seconds"] = seconds
        return _res("ok")

    cli.run(["timed", "--seconds", "2.5"])
    assert seen["seconds"] == 2.5


def test_missing_required_argument_exits():
    @cli.command
    def need(target):
        """Needs a target."""
        return _res("ok")

    with pytest.raises(SystemExit) as exc:
        cli.run(["need"])
    assert exc.value.code == 2


def test_run_without_commands(capsys):
    assert cli.run([]) == 2
    assert "no command registered" in capsys.readouterr().err


def test_json_flag_after_subcommand(capsys):
    @cli.command
    def show(value: str = "x"):
        """Show a value."""
        return _res("ok", data={"value": value})

    assert cli.run(["show", "--value", "z", "--json"]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["data"]["value"] == "z"


def test_reserved_parameter_names_rejected():
    with pytest.raises(ValueError):
        @cli.command
        def bad(json: bool = False):
            """Reserved."""
            return _res("ok")

    with pytest.raises(ValueError):
        @cli.command
        def bad2(command: str = "x"):
            """Reserved."""
            return _res("ok")


def test_bool_default_true_can_be_turned_off(capsys):
    @cli.command
    def shout(text, upper: bool = True):
        """Shout text."""
        return _res("ok", message=text.upper() if upper else text)

    cli.run(["shout", "hi"])
    assert "HI" in capsys.readouterr().out
    cli.run(["shout", "hi", "--no-upper"])
    assert "hi" in capsys.readouterr().out


def test_raw_command_prints_its_own_output(capsys):
    @cli.command(raw=True)
    def dump(text):
        """Print text as-is."""
        print(text)
        return _res("ok", message="printed")

    assert cli.run(["dump", "raw bytes"]) == 0
    assert capsys.readouterr().out.strip() == "raw bytes"


def test_raw_command_exit_code_follows_status():
    @cli.command(raw=True)
    def boom():
        """Fail."""
        return _res("error")

    assert cli.run(["boom"]) == 2


def test_repeatable_flag_collects_values():
    seen = {}

    @cli.command
    def collect(header: list = None):
        """Collect headers."""
        seen["header"] = header
        return _res("ok")

    cli.run(["collect", "--header", "A: 1", "--header", "B: 2"])
    assert seen["header"] == ["A: 1", "B: 2"]


def test_default_command_can_be_omitted(capsys):
    @cli.command(name="curl")
    def curl(url, include: bool = False):
        """Fetch a URL."""
        print(("HEAD " if include else "") + url)
        return _res("ok")

    assert cli.run(["https://x"], default="curl") == 0
    assert "https://x" in capsys.readouterr().out

    assert cli.run(["--include", "https://x"], default="curl") == 0
    assert "HEAD https://x" in capsys.readouterr().out


def test_table_and_help_are_reserved_names():
    def with_table(table: bool = False):
        return _res("ok")

    def with_help(help: bool = False):
        return _res("ok")

    with pytest.raises(ValueError):
        cli.command(with_table)
    with pytest.raises(ValueError):
        cli.command(with_help)


def test_default_not_fooled_by_a_value_equal_to_a_command_name():
    seen = {}

    @cli.command
    def curl(url, header: list = None):
        """Fetch."""
        seen["url"] = url
        seen["header"] = header
        return _res("ok")

    @cli.command
    def scan(target):
        """Scan."""
        return _res("ok")

    cli.run(["--header", "scan", "https://x"], default="curl")
    assert seen["url"] == "https://x"
    assert seen["header"] == ["scan"]

    # An explicit command name still wins over the default.
    assert cli.run(["scan", "10.0.0.1"], default="curl") == 0


def test_list_default_is_preserved_and_required_works():
    got = {}

    @cli.command
    def optional(header: list = None, tags: list = []):
        """Collect."""
        got["header"] = header
        got["tags"] = tags
        return _res("ok")

    cli.run(["optional"])
    assert got["header"] is None
    assert got["tags"] == []

    cli.run(["optional", "--header", "a", "--header", "b"])
    assert got["header"] == ["a", "b"]

    @cli.command
    def needed(items: list):
        """Needs items."""
        got["items"] = items
        return _res("ok")

    with pytest.raises(SystemExit):
        cli.run(["needed"])

    cli.run(["needed", "--items", "x"])
    assert got["items"] == ["x"]


def test_raw_command_returning_none_is_an_error(capsys):
    @cli.command(raw=True)
    def forgetful():
        """Forgets to return a Result."""
        print("did something")

    assert cli.run(["forgetful"]) == 2
    assert "must return a Result" in capsys.readouterr().err


def test_reregistering_clears_the_raw_flag():
    @cli.command(raw=True)
    def thing():
        """Raw."""
        return _res("ok")

    assert "thing" in cli._RAW

    @cli.command
    def thing():          # noqa: F811 - re-registration is the point
        """Not raw."""
        return _res("ok")

    assert "thing" not in cli._RAW
