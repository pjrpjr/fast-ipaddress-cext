# Changelog

## v1.1.2 (2026-12-07)
- Replaced compile-time `PY_VERSION_HEX` branching in `IPv4Network.__hash__` with a one-time runtime stdlib probe (`hash(ipaddress.IPv4Network("0.0.0.0/0"))`) at module import, guaranteeing exact hash parity across all CPython 3.10–3.15 patch releases regardless of tuple-hash backports.

## v1.1.1 (2026-12-06)
- Fixed `IPv4Network.__hash__` parity on CPython 3.10 and 3.11 (`hash(network_address ^ netmask)` pre-3.12 vs `hash((network_address, netmask))` on 3.12+), caught via cross-version GitHub Actions CI matrix.

## v1.1.0 (2026-12-06)
- Added cross-version Python 3.10–3.15 constant loader gracefully handling optional `ipaddress._IPv4Constants._private_networks_exceptions` (Python >=3.12.4 / CVE-2024-4032).
- Added verified `psf/requests` drop-in utilities (`is_ipv4_address`, `dotted_netmask`, `address_in_network`, `is_valid_cidr`, `patch_requests()`).
- Hardened strict RFC octet bounds (`0..255`, rejecting `"192.168.1.256"` and leading zeros `"01.2.3.4"`).
- Added cross-platform GitHub Actions CI matrix (Ubuntu Linux + macOS ARM64, Python 3.10–3.13) and reproducible benchmark suite.

## v1.0.0 (2026-12-06)
- Initial zero-copy CPython C-API drop-in implementation of `IPv4Address`, `IPv4Network`, `ip_address`, `ip_network`, `collapse_addresses`, and `summarize_address_range`.
