"""Turn a function into a command, so a script is also a tool.

    import secraft as sec

    @sec.cli.command
    def scan(target, ports: str = "", timeout: float = 1.0):
        \"\"\"Scan a host for open ports.\"\"\"
        return sec.portscan(target, ports=ports or None, timeout=timeout)

    if __name__ == "__main__":
        raise SystemExit(sec.cli.run())

    $ python tool.py scan 10.0.0.1 --ports 1-1024
    $ python tool.py scan 10.0.0.1 --json

Arguments come from the signature: a type hint picks the argparse type, a
default makes it optional, and a bool becomes a flag. Values are printed as a
Result normally, or as JSON with --json, so a script can be piped into jq.

A tool whose output is a byte stream instead of a Result (a curl-style
client, a file dumper) asks for raw output and prints its own:

    @sec.cli.command(raw=True)
    def curl(url, header: list = None, include: bool = False):
        \"\"\"Send one request, print what came back.\"\"\"
        import sys                      # raw output writes bytes, not text
        r = sec.http.request("GET", url, headers=header or None)
        if include:
            print(f"< HTTP {r.status_code}")
        sys.stdout.flush()
        sys.stdout.buffer.write(r.content)
        return r                        # raw commands must return a Result

    if __name__ == "__main__":
        raise SystemExit(sec.cli.run(default="curl"))

    $ python curl.py https://example.com --header 'A: 1' --header 'B: 2'

Three things only: the decorator, run(), and the output. No plugin runtime,
no config file, no command discovery - those belong to platforms, not here.
"""

from __future__ import annotations

import argparse
import inspect
import json
import sys
from typing import Any, Callable, Dict, List, Optional

from .result import Result, Status

__all__ = ["command", "run", "commands"]

_REGISTRY: Dict[str, Callable[..., Any]] = {}
_RAW: set = set()      # commands that print their own output

EXIT_CODES = {Status.OK: 0, Status.EMPTY: 1, Status.ERROR: 2}


def _annotation_type(param: inspect.Parameter) -> Optional[type]:
    ann = param.annotation
    if ann in (inspect.Parameter.empty, None):
        return None
    if ann in (int, float, str):
        return ann
    if ann is bool:
        return bool
    text = str(ann).lower()
    if "list" in text or "sequence" in text or "tuple" in text:
        return list          # a repeatable flag
    if "int" in text:
        return int
    if "float" in text:
        return float
    return str


RESERVED = {"json", "command", "table", "help"}
GLOBAL_FLAGS = {"--json", "--table", "--help", "-h"}


def command(func: Optional[Callable[..., Any]] = None, *,
            name: Optional[str] = None,
            raw: bool = False) -> Callable[..., Any]:
    """Register a function as a CLI subcommand.

    Used bare (``@sec.cli.command``) or with a name
    (``@sec.cli.command(name="ports")``). The function's first line of
    docstring becomes the help text.

    ``raw=True`` means the command prints its own output (a curl-style tool
    that streams bytes, for example): run() then only turns the returned
    Result into an exit code instead of rendering it.
    """
    def register(fn: Callable[..., Any]) -> Callable[..., Any]:
        for pname in inspect.signature(fn).parameters:
            if pname in RESERVED:
                raise ValueError(
                    f"{fn.__name__}: the parameter name {pname!r} is reserved "
                    f"by the CLI layer; rename it")
        if name in RESERVED:
            raise ValueError(f"{name!r} is reserved by the CLI layer")
        key = name or fn.__name__
        _REGISTRY[key] = fn
        # Registering the same name twice must not leave a stale raw flag.
        _RAW.discard(key)
        if raw:
            _RAW.add(key)
        return fn

    if func is not None:
        return register(func)
    return register


def commands() -> List[str]:
    """Names registered so far, in definition order."""
    return list(_REGISTRY)


def _add_arguments(parser: argparse.ArgumentParser,
                   fn: Callable[..., Any]) -> None:
    signature = inspect.signature(fn)
    for pname, param in signature.parameters.items():
        if param.kind in (inspect.Parameter.VAR_POSITIONAL,
                          inspect.Parameter.VAR_KEYWORD):
            continue
        ptype = _annotation_type(param)
        default = param.default
        flag = f"--{pname.replace('_', '-')}"
        help_text = ""

        if ptype is bool:
            parser.add_argument(
                flag, action=argparse.BooleanOptionalAction,
                default=bool(default) if default is not inspect.Parameter.empty
                else False,
                help=help_text)
            continue

        if ptype is list:
            # Repeat the flag once per value: --header a --header b.
            # The function's own default decides what "not passed" means:
            # None stays None, a list default is copied, and no default at
            # all makes the flag required.
            if default is inspect.Parameter.empty:
                parser.add_argument(flag, action="append", required=True,
                                    metavar="VALUE", help=help_text)
            elif default is None:
                parser.add_argument(flag, action="append", default=None,
                                    metavar="VALUE", help=help_text)
            else:
                parser.add_argument(flag, action="append",
                                    default=list(default),
                                    metavar="VALUE", help=help_text)
            continue

        required = default is inspect.Parameter.empty
        if required:
            parser.add_argument(pname, type=ptype or str, help=help_text)
        else:
            parser.add_argument(flag, type=ptype or str, default=default,
                                help=help_text)


def _print_result(result: Any, as_json: bool) -> int:
    if as_json:
        payload = result.to_dict() if hasattr(result, "to_dict") else result
        print(json.dumps(payload, ensure_ascii=False, indent=2,
                         default=str))
    else:
        print(result)
    status = getattr(result, "status", Status.OK)
    return EXIT_CODES.get(status, 0)


def run(argv: Optional[List[str]] = None,
        prog: Optional[str] = None,
        default: Optional[str] = None) -> int:
    """Parse sys.argv (or ``argv``), call one command, print the Result.

    Args:
        argv: argument list; None means sys.argv[1:].
        prog: program name shown in --help; None lets argparse guess.
        default: command to use when the first argument is not a registered
            name. A tool that *is* one command can then be run as
            ``python curl.py https://x`` instead of ``python curl.py curl ...``.

    Returns:
        A process exit code: 0 for a Result with a hit, 1 for empty,
        2 for failed. Returning it from __main__ keeps shell pipelines honest.

    Example:
        >>> import sys
        >>> sys.exit(sec.cli.run())
    """
    if not _REGISTRY:
        print("no command registered; decorate a function with "
              "@sec.cli.command", file=sys.stderr)
        return 2

    args = list(sys.argv[1:] if argv is None else argv)
    if default and default in _REGISTRY:
        # A one-command tool: "tool.py https://x --include" and
        # "tool.py --include https://x" both work. Skip leading global flags
        # first so "--json some-command" still dispatches normally; an
        # explicit registered command name is never overridden.
        rest = list(args)
        while rest and rest[0] in GLOBAL_FLAGS:
            rest.pop(0)
        if not rest or rest[0] not in _REGISTRY:
            args.insert(0, default)
    parser = argparse.ArgumentParser(prog=prog or sys.argv[0])
    parser.add_argument("--json", action="store_true",
                        help="print the whole Result as JSON")
    parser.add_argument("--table", action="store_true",
                        help="print the rows as an aligned table")
    sub = parser.add_subparsers(dest="_command", metavar="command")
    sub.required = True
    for name, fn in _REGISTRY.items():
        doc = (inspect.getdoc(fn) or "").strip().splitlines()
        helptext = doc[0] if doc else ""
        child = sub.add_parser(name, help=helptext, description=helptext)
        # Also accepted after the subcommand: people write it both ways.
        # SUPPRESS keeps a leading --json from being overwritten by a False
        # default when the child parser runs.
        child.add_argument("--json", action="store_true",
                           default=argparse.SUPPRESS,
                           help="print the whole Result as JSON")
        child.add_argument("--table", action="store_true",
                           default=argparse.SUPPRESS,
                           help="print the rows as an aligned table")
        _add_arguments(child, fn)

    parsed = parser.parse_args(args)
    fn = _REGISTRY[parsed._command]
    values = {k: v for k, v in vars(parsed).items()
              if k not in ("_command", "json", "table")}
    result = fn(**values)
    if parsed._command in _RAW:
        # The command already printed its output; only the exit code is ours.
        # A raw command must return a Result: None means it forgot, and
        # reporting success for that would hide a bug.
        if result is None:
            print(f"{parsed._command}: a raw command must return a Result",
                  file=sys.stderr)
            return 2
        status = getattr(result, "status", Status.OK)
        return EXIT_CODES.get(status, 0)
    if getattr(parsed, "table", False) and hasattr(result, "table"):
        print(result.table())
        status = getattr(result, "status", Status.OK)
        return EXIT_CODES.get(status, 0)
    return _print_result(result, getattr(parsed, "json", False))
