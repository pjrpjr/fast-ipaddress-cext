"""Head-to-head Longest-Prefix-Match (LPM) benchmark:
fast_ipaddress.IPv4PrefixTable (DIR-16-16 C99) vs pytricia (C Patricia trie),
netaddr, and Python stdlib ipaddress.

Zero mocks, zero divergence: asserts bit-for-bit identical LPM results against
the reference oracle before timing median-of-7 runs.
"""

from __future__ import annotations

import ipaddress
import json
import platform
import random
import statistics
import time
from typing import Dict, List, Optional, Tuple

import fast_ipaddress as fip

try:
    import pytricia  # type: ignore[import-untyped]
except ImportError:
    pytricia = None

try:
    import netaddr  # type: ignore[import-untyped]
except ImportError:
    netaddr = None


def _gen_dataset(n_rules: int, n_queries: int, seed: int = 2026) -> Tuple[List[Tuple[str, str]], List[str]]:
    rng = random.Random(seed + n_rules)
    seen: set[str] = set()
    rules: List[Tuple[str, str]] = [("0.0.0.0/0", "r0")]
    seen.add("0.0.0.0/0")
    plens = [8, 12, 16, 18, 20, 22, 24, 26, 28, 32]
    while len(rules) < n_rules:
        plen = rng.choice(plens)
        raw = rng.getrandbits(32)
        mask = 0 if plen == 0 else ((0xFFFFFFFF << (32 - plen)) & 0xFFFFFFFF)
        net = raw & mask
        cidr = f"{(net >> 24) & 255}.{(net >> 16) & 255}.{(net >> 8) & 255}.{net & 255}/{plen}"
        if cidr not in seen:
            seen.add(cidr)
            rules.append((cidr, f"r{len(rules)}"))

    queries: List[str] = []
    for i in range(n_queries):
        if i % 3 != 0:
            # Hit near existing prefixes
            cidr, _ = rules[rng.randrange(1, len(rules))]
            base_s, p_s = cidr.split("/")
            plen = int(p_s)
            base_i = int(ipaddress.IPv4Address(base_s))
            host_bits = 32 - plen
            offset = rng.getrandbits(host_bits) if host_bits > 0 else 0
            ip_i = base_i | offset
        else:
            ip_i = rng.getrandbits(32)
        queries.append(f"{(ip_i >> 24) & 255}.{(ip_i >> 16) & 255}.{(ip_i >> 8) & 255}.{ip_i & 255}")
    return rules, queries


def _bench_median_ms(fn, runs: int = 7) -> float:
    fn()  # warmup
    times: List[float] = []
    for _ in range(runs):
        t0 = time.perf_counter()
        fn()
        times.append((time.perf_counter() - t0) * 1000.0)
    return statistics.median(times)


def _stdlib_lpm_table(rules: List[Tuple[str, str]]):
    # Honest best-effort pure-stdlib baseline: group by prefixlen descending + dict lookup on masked int
    by_plen: Dict[int, Dict[int, str]] = {}
    for cidr, val in rules:
        n = ipaddress.IPv4Network(cidr)
        by_plen.setdefault(n.prefixlen, {})[int(n.network_address)] = val
    ordered = sorted(
        [(p, (0 if p == 0 else ((0xFFFFFFFF << (32 - p)) & 0xFFFFFFFF)), tbl) for p, tbl in by_plen.items()],
        reverse=True,
    )

    def lookup(ip_s: str) -> Optional[str]:
        ip_i = int(ipaddress.IPv4Address(ip_s))
        for _p, mask, tbl in ordered:
            hit = tbl.get(ip_i & mask)
            if hit is not None:
                return hit
        return None

    return lookup


def run_suite() -> Dict[str, object]:
    results = []
    for n_rules, n_queries in ((50, 10000), (500, 10000), (5000, 10000)):
        rules, queries = _gen_dataset(n_rules, n_queries)
        std_lookup = _stdlib_lpm_table(rules)
        ref_out = [std_lookup(q) for q in queries]

        t_build0 = time.perf_counter()
        ftable = fip.IPv4PrefixTable.from_items(rules)
        fast_build_ms = (time.perf_counter() - t_build0) * 1000.0

        fast_single_out = [ftable.lookup(q) for q in queries]
        fast_batch_out = ftable.batch_lookup(queries)
        assert fast_single_out == ref_out, f"Single lookup mismatch at n_rules={n_rules}"
        assert fast_batch_out == ref_out, f"Batch lookup mismatch at n_rules={n_rules}"

        std_ms = _bench_median_ms(lambda: [std_lookup(q) for q in queries], runs=5)
        fast_single_ms = _bench_median_ms(lambda: [ftable.lookup(q) for q in queries], runs=7)
        fast_batch_ms = _bench_median_ms(lambda: ftable.batch_lookup(queries), runs=7)

        row: Dict[str, object] = {
            "n_rules": n_rules,
            "n_queries": n_queries,
            "parity_divergence": 0,
            "fast_build_ms": round(fast_build_ms, 4),
            "stdlib_dict_lpm_ms": round(std_ms, 4),
            "fast_single_lookup_ms": round(fast_single_ms, 4),
            "fast_batch_lookup_ms": round(fast_batch_ms, 4),
            "speedup_single_vs_stdlib_x": round(std_ms / max(1e-6, fast_single_ms), 2),
            "speedup_batch_vs_stdlib_x": round(std_ms / max(1e-6, fast_batch_ms), 2),
            "batch_m_lookups_per_sec": round((n_queries / max(1e-9, fast_batch_ms / 1000.0)) / 1e6, 2),
        }

        if pytricia is not None:
            t_pb0 = time.perf_counter()
            pyt = pytricia.PyTricia(32)
            for cidr, val in rules:
                pyt[cidr] = val
            pyt_build_ms = (time.perf_counter() - t_pb0) * 1000.0
            pyt_out = [pyt.get(q) for q in queries]
            assert pyt_out == ref_out, f"pytricia parity mismatch at n_rules={n_rules}"
            pyt_ms = _bench_median_ms(lambda: [pyt.get(q) for q in queries], runs=7)
            row["pytricia_build_ms"] = round(pyt_build_ms, 4)
            row["pytricia_lookup_ms"] = round(pyt_ms, 4)
            row["speedup_single_vs_pytricia_x"] = round(pyt_ms / max(1e-6, fast_single_ms), 2)
            row["speedup_batch_vs_pytricia_x"] = round(pyt_ms / max(1e-6, fast_batch_ms), 2)

        if netaddr is not None and n_rules <= 500:
            # netaddr IPNetwork membership comparison on first 1,000 queries (netaddr has no C LPM trie)
            sub_q = queries[:1000]
            na_nets = [(netaddr.IPNetwork(c), v) for c, v in rules]
            na_nets.sort(key=lambda kv: kv[0].prefixlen, reverse=True)

            def na_lookup(ip_s: str) -> Optional[str]:
                a = netaddr.IPAddress(ip_s)
                for n, v in na_nets:
                    if a in n:
                        return v
                return None

            na_out = [na_lookup(q) for q in sub_q]
            assert na_out == ref_out[:1000], f"netaddr mismatch at n_rules={n_rules}"
            na_ms_1k = _bench_median_ms(lambda: [na_lookup(q) for q in sub_q], runs=3)
            row["netaddr_1k_queries_ms"] = round(na_ms_1k, 4)
            row["speedup_batch_vs_netaddr_x"] = round((na_ms_1k * 10.0) / max(1e-6, fast_batch_ms), 2)

        results.append(row)

    return {
        "python": platform.python_version(),
        "machine": platform.machine(),
        "system": platform.system(),
        "fast_ipaddress_version": fip.__version__,
        "pytricia_installed": pytricia is not None,
        "netaddr_installed": netaddr is not None,
        "benchmarks": results,
    }


def main() -> int:
    print(json.dumps(run_suite(), indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
