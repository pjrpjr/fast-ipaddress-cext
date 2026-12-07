# Changelog

## 1.3.3 - 2026-12-07

- Fixed `SIGILL` (`Illegal instruction`) on pre-Haswell / baseline KVM x86_64 Linux CPUs (e.g., Intel Xeon E5-2680 v2) caused by runner GCC emitting `BMI1`/`BMI2`/`LZCNT` instructions (`shlx`, `andn`, `lzcnt`) into prebuilt Linux wheels; `setup.py` now pins `-march=x86-64 -mtune=generic` on Linux x86_64 so all prebuilt wheels run across every x86-64 host.
- Added interactive zero-backend GitHub Pages portal (`docs/index.html`) and live Base Mainnet USDC x402 API hand (`fast_ipaddress_cidr_lpm_oracle_live`).

## 1.3.2 - 2026-12-07

- Added independent `::ffff:100.64.0.1.is_global` import-time probe so Python `3.10.11`/`3.11.9` (`is_global = not is_private`) and Python `3.10.15+`/`3.11.10+`/`3.12+`/`3.13+`/`3.15+` (`is_global` delegates to `ipv4_mapped.is_global`) achieve **9/9 GitHub Actions CI green** across all 8 OS×Python builds plus live PyPI `pytricia`/`netaddr` SOTA head-to-head benchmarks.

## 1.3.1 - 2026-12-07

- Hardened import-time IPv4-mapped IPv6 (`::ffff:0:0/96`) property delegation probing with a two-point probe (`::ffff:10.0.0.1` vs `::ffff:8.8.8.8` + `::ffff:127.0.0.1.is_loopback`) achieving 0-divergence parity across pre-CVE-2024-4032 (Python `3.10.11`, `3.11.9`) and post-CVE-2024-4032 (`3.10.15+`, `3.11.10+`, `3.12+`, `3.13+`, `3.15+`) interpreters (9/9 GitHub Actions CI green).

## 1.3.0 - 2026-12-07

- Added full **dual-stack IPv6 C99 CPython C-API core** (`csrc/ipv6_lpm.inc`, zero runtime deps, `-O3 -Wall -Werror` clean across GCC & Clang):
  - **`IPv6Address`** (32-byte zero-`__dict__` object, single-pass 256-byte hex LUT parser, RFC 5952 compression, import-time Python 3.10–3.15 stdlib parity probing for `_IPv6Constants`, `__hash__`, and IPv4-mapped delegation — **~36.5x** faster than stdlib `ipaddress.IPv6Address`).
  - **`IPv6Network`** (strict/non-strict CIDR, containment, `overlaps`, `subnet_of`, `supernet_of`, exact `__hash__` parity).
  - **`IPv6PrefixTable`** (**DIR-16 L1 + 8 KB L1-resident active-top16 bitset + Waldvogel-Varghese Binary Search on Prefix Lengths `O(log K)`** — **3.3x–4.0x** single / **4.3x–5.0x** batch faster than C `pytricia.PyTricia(128)`, **~1.9x** faster build, **0 / 30,000** divergence).
  - Updated dual-stack `ip_address()`, `ip_network()`, and added `is_ipv6_address()`.
- Added `benchmarks/bench_ipv6_lpm_vs_sota.py`, `MANIFEST.in`, and cross-platform wheel building (`.whl` artifacts across `ubuntu-latest` x86_64 and `macos-latest` arm64 for Python `3.10–3.13`).

## 1.2.1 - 2026-12-06

- Isolated `-O3 -Wall -Werror` CI build flags strictly to `fast-ipaddress-cext` in `head-to-head-sota` job (upstream `pytricia 1.3.0` `patricia.c` triggers GCC `-Werror=array-bounds`), achieving 9/9 green CI jobs (`8` cross-platform matrix + `1` live public `pytricia`/`netaddr` SOTA benchmark).

## 1.2.0 - 2026-12-06

- Added **`IPv4PrefixTable`** (`DIR-16-16` L2-cache-resident C99 Longest-Prefix-Match routing table) supporting dict/sequence construction, `IPv4PrefixTable.from_items()`, `table[ip]`, `ip in table`, `lookup()` / `get()` (`METH_FASTCALL`), `lookup_index()`, `batch_lookup()`, and `batch_lookup_indices()`.
- Added module-level `lpm_batch(cidrs, queries)` returning deterministic LPM counts, `checksum_u64`, and `digest_sha256`.
- Added `benchmarks/bench_lpm_vs_sota.py` and dedicated GitHub Actions `head-to-head-sota` job comparing `IPv4PrefixTable` against C `pytricia`, `netaddr`, and dict-hashed stdlib `ipaddress` with zero-divergence assertions (**3.15x–3.42x** single / **5.33x–6.31x** batch faster than C `pytricia`, up to **29.7M lookups/sec**).
- Enabled `-O3 -Wall -Werror` across the full 8-target CI matrix (`ubuntu-latest` + `macos-latest` × Python `3.10–3.13`).

## 1.1.2 - 2026-12-06

- Fixed `IPv4Network.__hash__` parity across Python 3.10/3.11 (where stdlib hashes `int(net_ip) ^ int(netmask)`) and Python 3.12+ (where stdlib hashes `(net_ip, netmask)`) via a single import-time probe of `hash(ipaddress.IPv4Network("0.0.0.0/0"))`.
- Verified 8/8 GitHub Actions CI matrix green across `ubuntu-latest` and `macos-latest` × Python `3.10–3.13`.

## 1.1.1 - 2026-12-06

- Initial public C99 CPython C-API drop-in release (`IPv4Address`, `IPv4Network`, `collapse_addresses`, `summarize_address_range`, `batch_is_private`, `patch_requests()`).
