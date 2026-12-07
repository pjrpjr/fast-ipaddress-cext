"""Zero-copy CPython C-API dual-stack IPv4/IPv6 drop-in & Longest-Prefix-Match engine."""

from __future__ import annotations

from typing import Any, Iterable, Iterator

from fast_ipaddress._omega_cext import (
    AddressValueError,
    IPv4Address,
    IPv4Network,
    IPv4PrefixTable,
    IPv6Address,
    IPv6Network,
    IPv6PrefixTable,
    NetmaskValueError,
    address_in_network,
    batch_is_private,
    collapse_addresses as _collapse_addresses,
    dotted_netmask,
    ip_address,
    ip_network,
    is_ipv4_address,
    is_ipv6_address,
    is_valid_cidr,
    lpm_batch,
    summarize_address_range as _summarize_address_range,
)

__version__ = "1.3.2"

__all__ = [
    "__version__",
    "AddressValueError",
    "IPv4Address",
    "IPv4Network",
    "IPv4PrefixTable",
    "IPv6Address",
    "IPv6Network",
    "IPv6PrefixTable",
    "NetmaskValueError",
    "address_in_network",
    "batch_is_private",
    "collapse_addresses",
    "dotted_netmask",
    "ip_address",
    "ip_network",
    "is_ipv4_address",
    "is_ipv6_address",
    "is_valid_cidr",
    "lpm_batch",
    "patch_requests",
    "summarize_address_range",
]


def collapse_addresses(addresses: Iterable[Any]) -> Iterator[IPv4Network | IPv6Network]:
    """Collapse a sequence of IPv4Network or IPv6Network objects, matching stdlib ipaddress semantics."""
    return iter(_collapse_addresses(addresses))


def summarize_address_range(first: Any, last: Any) -> Iterator[IPv4Network | IPv6Network]:
    """Summarize an IPv4 or IPv6 address range into minimal CIDR blocks, matching stdlib ipaddress."""
    return iter(_summarize_address_range(first, last))


def patch_requests() -> bool:
    """Install zero-copy C-API drop-ins into requests.utils when `requests` is installed."""
    try:
        import requests.utils as req_u  # type: ignore[import-untyped]
    except ImportError:
        return False
    req_u.is_ipv4_address = is_ipv4_address
    req_u.dotted_netmask = dotted_netmask
    req_u.address_in_network = address_in_network
    req_u.is_valid_cidr = is_valid_cidr
    return True
