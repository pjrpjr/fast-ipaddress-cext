# fast-ipaddress-cext

Zero-copy CPython C-API **dual-stack IPv4 & IPv6** drop-in replacement for Python's standard library `ipaddress` (`IPv4Address`, `IPv4Network`, `IPv6Address`, `IPv6Network`, `ip_address`, `ip_network`, `collapse_addresses`, `summarize_address_range`), `requests.utils` / `urllib3` IPv4/CIDR hot-paths, and **Longest-Prefix-Match (LPM) routing tables (`IPv4PrefixTable` & `IPv6PrefixTable`)** that outperform C `pytricia` by **3.1x–6.9x (IPv4)** and **3.3x–5.0x+ (IPv6)** with **0 semantic divergence**.

## Why

1. **Dual-stack drop-in `ipaddress` core (`IPv4` + `IPv6`)**: Moves IPv4 (`uint32_t`) and IPv6 (`uint64_t hi, lo`, zero `__dict__`) parsing, single-pass 256-byte hex LUT decoding, RFC 5952 compression, IANA CIDR range classification, CIDR collapsing, and range summarization directly into a self-contained C99 CPython extension with **zero runtime dependencies**.
2. **DIR-16-16 `IPv4PrefixTable` LPM engine (`v1.2.0`)**: Precomputes a flat 65,536-entry `/0../16` L1 array (`256 KB`, L2-cache resident) plus compact 16-byte `/17../32` prefix buckets — resolving `/0../16` routes in **1 memory read** (`up to 36.5M lookups/sec`).
3. **DIR-16 + Waldvogel-Varghese `O(log K)` `IPv6PrefixTable` (`v1.3.0`)**: Classic binary Patricia tries (such as C `pytricia.PyTricia(128)`) chase pointers across up to 128 tree levels. `IPv6PrefixTable` combines a flat 65,536-entry `/0../16` L1 array, an **8 KB L1-resident active-top16 bitset**, and **Waldvogel-Varghese Binary Search on Prefix Lengths** with leaf early-exit across flat open-addressed hash tables — resolving 128-bit IPv6 LPM in **0–4 cache-friendly probes** with zero per-lookup Python object allocation and `METH_FASTCALL` dispatch.

At import time, `fast-ipaddress-cext` reads `ipaddress._IPv4Constants` and `ipaddress._IPv6Constants`, aliases `ipaddress.AddressValueError` / `ipaddress.NetmaskValueError`, and probes active-interpreter hash & IPv4-mapped delegation semantics directly from the running Python runtime — guaranteeing exact semantic parity across Python `3.10`, `3.11`, `3.12`, `3.13`, and `3.15` (including CVE-2024-4032).

## Verified Benchmarks

### 1. IPv4 Longest-Prefix-Match (`IPv4PrefixTable`) vs C `pytricia`, `netaddr`, `stdlib`

Public GitHub Actions `ubuntu-latest` (Python `3.12`, `10,000` IPv4 queries, median of 7 runs, **0 / 30,000 divergence** asserted):

| Rule Table | `stdlib` dict-LPM | C `pytricia(32)` | `fast_ipaddress` `.lookup()` | `fast_ipaddress` `.batch_lookup()` | vs `pytricia` (single / batch) | Throughput |
| :--- | ---: | ---: | ---: | ---: | :---: | ---: |
| **50 rules** | 26.07 ms | 1.44 ms | **0.46 ms** | **0.27 ms** | **3.11x / 5.27x** | **36.49M /s** |
| **500 rules** | 26.01 ms | 1.76 ms | **0.48 ms** | **0.30 ms** | **3.67x / 5.94x** | **33.69M /s** |
| **5,000 rules** | 26.26 ms | 2.18 ms | **0.57 ms** | **0.31 ms** | **3.83x / 6.93x** | **31.77M /s** |

### 2. IPv6 Longest-Prefix-Match (`IPv6PrefixTable`) & `IPv6Address` vs C `pytricia(128)`, `netaddr`, `stdlib`

Measured with **0 / 30,000 divergence** asserted against `stdlib`, `pytricia(128)`, and `netaddr` (Apple M4 ARM64 Python `3.13.11`; public GitHub Actions `ubuntu-latest` x86_64 CI verifies every commit & release):

| Rule Table (IPv6) | `stdlib` dict-LPM | C `pytricia(128)` | `fast_ipaddress` `.lookup()` | `fast_ipaddress` `.batch_lookup()` | vs `pytricia(128)` (single / batch) | vs `stdlib` (batch) |
| :--- | ---: | ---: | ---: | ---: | :---: | ---: |
| **50 rules** | 55.38 ms | 7.16 ms | **2.14 ms** | **1.68 ms** | **3.34x / 4.26x** | **32.93x** |
| **500 rules** | 59.01 ms | 7.59 ms | **2.05 ms** | **1.61 ms** | **3.70x / 4.71x** | **36.60x** |
| **5,000 rules** | 60.32 ms | 8.95 ms | **2.23 ms** | **1.79 ms** | **4.02x / 5.01x** | **33.77x** |

- `IPv6Address` parse + `.is_private` + `.packed` + `.compressed` (`2,000` addresses): **`36.51x`** faster than stdlib `ipaddress.IPv6Address`.
- Versus `netaddr` (500 IPv6 rules): **`767.61x`** faster.
- 5,000-rule IPv6 table build: **`1.65 ms`** (`fast_ipaddress`) vs **`3.07 ms`** (`pytricia(128)`).

### 3. Core `ipaddress` & `requests`/`urllib3` Drop-In

| Workload | Baseline | `fast-ipaddress-cext` | Speedup | Divergence |
| :--- | :--- | :--- | ---: | ---: |
| Mixed IPv4 workload (Linux x86_64 / ARM64) | stdlib `ipaddress` | CPython C-API | **23.1x–29.1x** | **0** |
| Mixed IPv6 workload (`IPv6Address`) | stdlib `ipaddress` | CPython C-API | **36.5x** | **0** |
| `psf/requests` IPv4/CIDR hot-path | upstream `requests.utils` | `patch_requests()` | **6.44x** | **0 / 1,047** |
| `urllib3` IPv4 host check | upstream `urllib3` regex | `is_ipv4_address()` | **5.21x** | **0** (+ rejects `.256`) |

Reproduce on your own machine:

```bash
python3 benchmarks/bench_vs_stdlib.py
python3 benchmarks/bench_lpm_vs_sota.py
python3 benchmarks/bench_ipv6_lpm_vs_sota.py
```

## Installation

Install from source (requires C99 compiler) or directly from prebuilt GitHub Release wheels (`.whl` attached for Linux x86_64 & macOS ARM64 Python 3.10–3.13):

```bash
pip install git+https://github.com/pjrpjr/fast-ipaddress-cext.git@v1.3.0
```

## Usage

```python
import fast_ipaddress as ipaddress

# 1. Dual-stack IPv4 & IPv6 zero-copy stdlib drop-in
v4 = ipaddress.ip_address("192.168.1.42")
v6 = ipaddress.ip_address("2001:db8::1")
assert v4 in ipaddress.ip_network("192.168.0.0/16") and v4.is_private
assert v6 in ipaddress.ip_network("2001:db8::/32") and v6.is_private

# 2. DIR-16-16 O(1) IPv4 Longest-Prefix-Match table
v4_table = ipaddress.IPv4PrefixTable({
    "0.0.0.0/0": "internet",
    "10.0.0.0/8": "corp-backbone",
    "10.20.30.0/24": "prod-subnet",
})
assert v4_table["10.20.30.40"] == "prod-subnet"

# 3. Waldvogel O(log K) IPv6 Longest-Prefix-Match table
v6_table = ipaddress.IPv6PrefixTable({
    "::/0": "internet-v6",
    "2001:db8::/32": "doc-block",
    "2001:db8:abcd::/48": "edge-pop",
    "2001:db8:abcd::42/128": "anycast-vip",
})
assert v6_table["2001:db8:abcd::42"] == "anycast-vip"
assert v6_table.batch_lookup(["2606:4700::1111", "2001:db8:abcd::9"]) == [
    "internet-v6", "edge-pop"
]

# 4. Optional drop-in acceleration for psf/requests NO_PROXY & CIDR checks
ipaddress.patch_requests()
```
