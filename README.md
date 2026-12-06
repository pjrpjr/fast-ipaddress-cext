# fast-ipaddress-cext

Zero-copy CPython C-API drop-in replacement for Python's standard library `ipaddress` IPv4 core (`IPv4Address`, `IPv4Network`, `ip_address`, `ip_network`, `collapse_addresses`, `summarize_address_range`), `requests.utils` / `urllib3` IPv4/CIDR hot-paths, and an **L2-cache-resident DIR-16-16 `IPv4PrefixTable`** Longest-Prefix-Match (LPM) routing table (`29.7M lookups/sec`, **3.15x–6.31x faster than C `pytricia`**).

## Why

1. **Drop-in `ipaddress` IPv4 core**: Python's `ipaddress` module parses dotted-quad strings, allocates intermediate tuples, and evaluates IANA CIDR ranges in pure Python on every call. `fast-ipaddress-cext` moves IPv4 object layout (`uint32_t` payload, no per-instance `__dict__`), decimal LUT formatting, top-octet bitmask hinting, CIDR collapsing, and range summarization directly into a self-contained C99 CPython extension with **zero runtime dependencies**.
2. **DIR-16-16 `IPv4PrefixTable` LPM engine (`v1.2.0`)**: Classic binary Patricia tries (such as C `pytricia`) chase pointers bit-by-bit across up to 32 tree levels. `IPv4PrefixTable` precomputes a flat 65,536-entry `/0../16` L1 array (`256 KB`, L2-cache resident) plus compact 16-byte `/17../32` prefix buckets sorted by descending prefix length — resolving `/0../16` routes in **1 memory read** and `/17../32` routes in 1–2 cache lines, with zero per-lookup Python object allocation and `METH_FASTCALL` dispatch.

At import time, `fast-ipaddress-cext` reads `ipaddress._IPv4Constants`, aliases `ipaddress.AddressValueError` / `ipaddress.NetmaskValueError`, and probes `hash(ipaddress.IPv4Network("0.0.0.0/0"))` directly from the active Python interpreter, ensuring exact semantic parity across Python 3.10, 3.11, 3.12, 3.13, and 3.15 (including CVE-2024-4032 `_private_networks_exceptions`).

## Verified Benchmarks

### 1. Longest-Prefix-Match (`IPv4PrefixTable`) Head-to-Head vs Real SOTA (`pytricia`, `netaddr`, `stdlib`)

Measured on clean-room Linux x86_64 (Python `3.12.16`, `10,000` IPv4 queries, median of 7 runs, **0 / 30,000 divergence** asserted against all competitors):

| Rule Table | `stdlib` dict-LPM | C `pytricia` | `fast_ipaddress` `.lookup()` | `fast_ipaddress` `.batch_lookup()` | vs `pytricia` (single / batch) | vs `stdlib` (batch) | Throughput |
| :--- | ---: | ---: | ---: | ---: | :---: | ---: | ---: |
| **50 rules** | 34.94 ms | 1.79 ms | **0.57 ms** | **0.34 ms** | **3.15x / 5.33x** | **103.9x** | **29.7M /s** |
| **500 rules** | 34.79 ms | 2.16 ms | **0.63 ms** | **0.35 ms** | **3.42x / 6.17x** | **99.3x** | **28.6M /s** |
| **5,000 rules** | 35.15 ms | 2.87 ms | **0.85 ms** | **0.45 ms** | **3.37x / 6.31x** | **77.3x** | **22.0M /s** |

- Versus `netaddr` (`IPNetwork` scan): **395.9x** faster at 50 rules and **3,024.5x** faster at 500 rules.
- Build time at 5,000 rules: **1.30 ms** (`fast_ipaddress`) vs **1.71 ms** (`pytricia`).
- Apple M4 ARM64 (Python `3.15.2`, 5,000 rules): **0.38 ms** batch (`26.4M lookups/sec`, **92.7x** vs stdlib dict-LPM).

### 2. Core `ipaddress` & `requests`/`urllib3` Drop-In

| Workload | Baseline | `fast-ipaddress-cext` | Speedup | Divergence |
| :--- | :--- | :--- | ---: | ---: |
| Mixed IPv4 parse + `.is_private` + `.packed` + `in` + `summarize_address_range` (Apple M4 ARM64, Python 3.15.2) | stdlib `ipaddress` | CPython C-API | **25.9x** | **0 / 55 cases** |
| Mixed IPv4 workload (Linux x86_64, Python 3.12.16) | stdlib `ipaddress` | CPython C-API | **23.1x–29.1x** | **0 / 55 cases** |
| `psf/requests` IPv4/CIDR hot-path (`is_ipv4_address` + `address_in_network`) | upstream `requests.utils` | `patch_requests()` | **6.44x** | **0 / 1,047 hits** |
| `psf/requests` `should_bypass_proxies` end-to-end pipeline | upstream `requests.utils` | `patch_requests()` | **1.83x** | **0 / 1,047 hits** |
| `urllib3` IPv4 host check (`_IPV4_RE` vs `is_ipv4_address`) | upstream `urllib3` regex | `is_ipv4_address()` | **5.21x** | **0** (+ rejects `.256`!) |

Reproduce on your own machine:

```bash
python3 benchmarks/bench_vs_stdlib.py
python3 benchmarks/bench_lpm_vs_sota.py
```

## Installation

```bash
pip install git+https://github.com/pjrpjr/fast-ipaddress-cext.git@v1.2.1
```

## Usage

```python
import fast_ipaddress as ipaddress

# 1. Zero-copy stdlib drop-in
addr = ipaddress.IPv4Address("192.168.1.42")
net = ipaddress.IPv4Network("192.168.0.0/16")
assert addr in net and addr.is_private

# 2. DIR-16-16 O(1) Longest-Prefix-Match routing / firewall / VPC table
table = ipaddress.IPv4PrefixTable({
    "0.0.0.0/0": "internet",
    "10.0.0.0/8": "corp-backbone",
    "10.20.0.0/16": "vpc-us-east",
    "10.20.30.0/24": "prod-subnet",
    "10.20.30.40/32": "gateway-vip",
})
assert table["10.20.30.40"] == "gateway-vip"
assert table.lookup("10.20.30.99") == "prod-subnet"
assert table.batch_lookup(["8.8.8.8", "10.20.1.5", "10.20.30.40"]) == [
    "internet", "vpc-us-east", "gateway-vip"
]

# 3. Optional drop-in acceleration for psf/requests NO_PROXY & CIDR checks
ipaddress.patch_requests()
```

## Strict RFC Safety Note

Unlike regex-based host validators such as `urllib3._IPV4_PAT` (`(?:[0-9]{1,3}\.){3}[0-9]{1,3}`), which match out-of-range octets like `"192.168.1.256"`, `fast_ipaddress.is_ipv4_address` strictly enforces `0..255` octets and rejects leading zeros (`"01.2.3.4"`).
