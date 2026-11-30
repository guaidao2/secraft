"""Information gathering: DNS records and subdomains."""

from __future__ import annotations

from . import dns as dns
from .dns import a as dns_a
from .dns import axfr as dns_axfr
from .dns import ns as dns_ns
from .dns import resolve as dns_resolve
from .subdomain import subdomain

__all__ = ["dns", "dns_resolve", "dns_a", "dns_ns", "dns_axfr", "subdomain"]
