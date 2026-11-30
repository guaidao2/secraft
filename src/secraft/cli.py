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
    if "int" in text:
        return int
    if "float" in text:
        return float
    return str


RESERVED = {"json", "command"}


def command(func: Optional[Callable[..., Any]] = None, *,
            name: Optional[str] = None) -> Callable[..., Any]:
    """Register a function as a CLI subcommand.

    Used bare (``@sec.cli.command``) or with a name
    (``@sec.cli.command(name="ports")``). The function's first line of
    docstring becomes the help text.
    """
    def register(fn: Callable[..., Any]) -> Callable[..., Any]:
        for pname in inspect.signature(fn).parameters:
            if pname in RESERVED:
                raise ValueError(
                    f"{fn.__name__}: the parameter name {pname!r} is reserved "
                    f"by the CLI layer; rename it")
        if name in RESERVED:
            raise ValueError(f"{name!r} is reserved by the CLI layer")
        _REGISTRY[name or fn.__name__] = fn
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
        prog: Optional[str] = None) -> int:
    """Parse sys.argv (or ``argv``), call one command, print the Result.

    Args:
        argv: argument list; None means sys.argv[1:].
        prog: program name shown in --help; None lets argparse guess.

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

    args = parser.parse_args(argv)
    fn = _REGISTRY[args._command]
    values = {k: v for k, v in vars(args).items()
              if k not in ("_command", "json", "table")}
    result = fn(**values)
    if getattr(args, "table", False) and hasattr(result, "table"):
        print(result.table())
        status = getattr(result, "status", Status.OK)
        return EXIT_CODES.get(status, 0)
    return _print_result(result, getattr(args, "json", False))
