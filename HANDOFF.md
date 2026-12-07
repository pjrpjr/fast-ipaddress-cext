# HANDOFF: MAINLINE-M03-FAST-IPADDRESS-FUZZ

## Branch & Worktree
- Worktree: `/home/vscode/work/mainline_wt/ml03_fast_ipaddress_fuzz` (`ml03_fast_ipaddress_fuzz` -> pushed by cloud worker to `cloud/<job_id>`)
- Repo: `https://github.com/pjrpjr/fast-ipaddress-cext.git`

## Files Changed
- `csrc/omega_cext.c`: Surrogate-safe UTF-8 error handling, IPv4 duck-type version checks, leading-zero prefixlen parity, 0/1/3+-tuple parity, `IPv4Network.is_private`/`is_global` supernet & exception parity, cross-version `overlaps`/`subnet_of`/`supernet_of`, `weakreflist` GC support on `IPv4PrefixTable`, and dual-stack `summarize_address_range` + `collapse_addresses` (IPv4 & IPv6).
- `csrc/ipv6_lpm.inc`: Full RFC 4007 `%scope_id` support on `IPv6Address`/`IPv6Network`/`ip_address`/`ip_network`/`is_ipv6_address`/`IPv6PrefixTable`, `IPv6Address` `+`/`-` arithmetic, `IPv6Network.with_netmask`/`with_hostmask` + stdlib `is_private`/`is_global` parity, re-entrancy-safe `v6ptable_clear_internal`, and `weakreflist` GC support on `IPv6PrefixTable`.
- `src/fast_ipaddress/__init__.py`: Dual-stack `IPv4Network | IPv6Network` return annotations on `collapse_addresses` and `summarize_address_range`.
- `tests/test_adversarial_fuzz_and_refcount.py`: Differential IPv4/IPv6/zone-ID/CIDR/malformed-input suite, 1,200-case seeded fuzzer, LPM edge-case oracle tests, per-object `sys.getrefcount`, cyclic GC `weakref`, re-entrant `__del__`, `tracemalloc`, and `sys.gettotalrefcount` (on pydebug builds).
- `benchmarks/bench_adversarial_throughput.py`: Reproducible throughput & memory audit benchmark.
- `SOTA_SCOREBOARD.json`, `HANDOFF.md`: Verification scoreboard & handoff.

## Exact Verification Commands
```bash
gcc -O3 -Wall -Werror -shared -fPIC -I/usr/local/python/current/include/python3.12 csrc/omega_cext.c -lm -o src/fast_ipaddress/_omega_cext.cpython-312-x86_64-linux-gnu.so
PYTHONPATH=src python3 -m unittest discover -s tests -v
PYTHONPATH=src python3 benchmarks/bench_vs_stdlib.py
PYTHONPATH=src python3 benchmarks/bench_lpm_vs_sota.py
PYTHONPATH=src python3 benchmarks/bench_ipv6_lpm_vs_sota.py
PYTHONPATH=src python3 benchmarks/bench_adversarial_throughput.py
```

## Measured Results (Python 3.12.16 Linux x86_64)
- Compile: `gcc -O3 -Wall -Werror` clean (0 warnings).
- Tests: **25 / 25 PASS** (0 failures, 0 errors, 0 skips, 0 semantic divergence vs stdlib `ipaddress`).
- Refcount & Memory: `refcount_delta_sentinel = 0`, `cyclic_gc_reclaimed = true`, `tracemalloc_net_bytes_3k_iters = 712` bytes (`has_gettotalrefcount = false` on release Python 3.12.16).
- Benchmarks (`bench_vs_stdlib` / `bench_lpm` / `bench_ipv6_lpm` / `bench_adversarial_throughput`):
  - Mixed IPv4 core: **23.53x** faster than stdlib (`0.4471 ms` vs `10.5208 ms`).
  - `IPv6Address` (2k addrs): **46.23x** faster than stdlib (`0.7003 ms` vs `32.3732 ms`).
  - 5,000-rule LPM batch: **21.27M /s** IPv4 (**112.7x** vs stdlib), **5.27M /s** IPv6 (**76.92x** vs stdlib).
  - Adversarial throughput: **1.41M ops/s** IPv4 parse (**26.95x**), **906k ops/s** IPv6+zone-ID (**35.89x**), **1.10M ops/s** malformed rejection (**12.84x**).

## Wave+1 Follow-up
- Trigger GitHub Actions CI across Python 3.10–3.13 + a `--with-pydebug` build to assert `sys.gettotalrefcount() == 0` delta natively in CI and validate `pytricia`/`netaddr` live comparisons where installed.
