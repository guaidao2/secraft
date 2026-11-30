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
