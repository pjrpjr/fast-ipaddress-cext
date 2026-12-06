# Changelog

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
