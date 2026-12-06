# fast-ipaddress-cext

Zero-copy CPython C-API drop-in replacement for Python's standard library `ipaddress` IPv4 core (`IPv4Address`, `IPv4Network`, `ip_address`, `ip_network`, `collapse_addresses`, `summarize_address_range`) and `requests.utils` / `urllib3` IPv4/CIDR hot-paths.

## Why

Python's `ipaddress` module parses dotted-quad strings, allocates intermediate tuples, and evaluates IANA CIDR ranges in pure Python on every call. `fast-ipaddress-cext` moves IPv4 object layout (`uint32_t` payload, no per-instance `__dict__`), decimal LUT formatting, top-octet bitmask hinting, CIDR collapsing, and range summarization directly into a self-contained C99 CPython extension with **zero runtime dependencies**.

At import time, `fast-ipaddress-cext` reads `ipaddress._IPv4Constants` and aliases `ipaddress.AddressValueError` / `ipaddress.NetmaskValueError` directly from the active Python interpreter, ensuring exact semantic parity across Python 3.10, 3.11, 3.12, 3.13, and 3.15 (including CVE-2024-4032 `_private_networks_exceptions` when present).

## Verified Benchmarks

| Workload | Baseline | `fast-ipaddress-cext` | Speedup | Divergence |
| :--- | :--- | :--- | ---: | ---: |
| Mixed IPv4 parse + `.is_private` + `.packed` + `in` + `summarize_address_range` (Apple M4 ARM64, Python 3.15.2) | stdlib `ipaddress` | CPython C-API | **22.41x** (up to 69.75x under load) | **0 / 55 cases** |
| Mixed IPv4 workload (Linux x86_64, Python 3.12) | stdlib `ipaddress` | CPython C-API | **29.11x** | **0 / 55 cases** |
| `psf/requests` IPv4/CIDR hot-path (`is_ipv4_address` + `address_in_network`) | upstream `requests.utils` | `patch_requests()` | **6.44x** | **0 / 1,047 hits** |
| `psf/requests` `should_bypass_proxies` end-to-end pipeline | upstream `requests.utils` | `patch_requests()` | **1.83x** | **0 / 1,047 hits** |
| `urllib3` IPv4 host check (`_IPV4_RE` vs `is_ipv4_address`) | upstream `urllib3` regex | `is_ipv4_address()` | **5.21x** | **0** (+ rejects `.256`!) |

Reproduce on your own machine:

```bash
python3 benchmarks/bench_vs_stdlib.py
```

## Installation

```bash
pip install git+https://github.com/pjrpjr/fast-ipaddress-cext.git@v1.1.2
```

## Usage

```python
import fast_ipaddress as ipaddress

addr = ipaddress.IPv4Address("192.168.1.42")
net = ipaddress.IPv4Network("192.168.0.0/16")
assert addr in net
assert addr.is_private
assert addr.packed == b"\xc0\xa8\x01\x2a"

# Collapse overlapping / adjacent CIDRs
collapsed = list(ipaddress.collapse_addresses([
    ipaddress.IPv4Network("192.0.2.0/25"),
    ipaddress.IPv4Network("192.0.2.128/25"),
]))
assert [str(n) for n in collapsed] == ["192.0.2.0/24"]

# Optional drop-in acceleration for psf/requests NO_PROXY & CIDR checks
ipaddress.patch_requests()
```

## Strict RFC Safety Note

Unlike regex-based host validators such as `urllib3._IPV4_PAT` (`(?:[0-9]{1,3}\.){3}[0-9]{1,3}`), which match out-of-range octets like `"192.168.1.256"`, `fast_ipaddress.is_ipv4_address` strictly enforces `0..255` octets and rejects leading zeros (`"01.2.3.4"`).
