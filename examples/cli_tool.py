"""A two-command tool built from library functions.

    $ python examples/cli_tool.py --help
    $ python examples/cli_tool.py ping 10.0.0.0/24
    $ python examples/cli_tool.py scan 10.0.0.5 --ports 1-1024 --json
"""

import secraft as sec


@sec.cli.command
def scan(target, ports: str = "", timeout: float = 1.0):
    """Scan one host or a list for open ports."""
    return sec.portscan(target, ports=ports or None, timeout=timeout)


@sec.cli.command
def ping(target, timeout: float = 1.0):
    """Check whether hosts answer on TCP."""
    return sec.ping(target, timeout=timeout)


@sec.cli.command
def whois_banner(target, ports: str = "22,80,443", timeout: float = 2.0):
    """Grab banners and identify the product behind them."""
    return sec.banner(target, ports=ports, timeout=timeout)


if __name__ == "__main__":
    raise SystemExit(sec.cli.run())
