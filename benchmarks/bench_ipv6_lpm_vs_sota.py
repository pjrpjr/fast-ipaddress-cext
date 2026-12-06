"""Head-to-head IPv6 Longest-Prefix-Match (LPM) & IPv6Address benchmark:
fast_ipaddress.IPv6PrefixTable (DIR-16 + 112-bit active-length bitset + flat
open-addressed hash tables) vs pytricia.PyTricia(128) (C Patricia trie),
netaddr, and Python stdlib ipaddress.

Zero mocks, zero divergence: asserts bit-for-bit identical LPM results against
the stdlib oracle (and pytricia when installed) before timing median-of-7 runs.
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


def _gen_v6_dataset(n_rules: int, n_queries: int, seed: int = 2026) -> Tuple[List[Tuple[str, str]], List[str]]:
    rng = random.Random(seed + n_rules * 17)
    seen: set[str] = set()
    rules: List[Tuple[str, str]] = [("::/0", "r0")]
    seen.add("::/0")
    # Realistic BGP/cloud IPv6 prefix-length mix + full /128 host routes
    plens = [16, 24, 32, 36, 40, 44, 48, 56, 64, 96, 128]
    # Realistic global unicast & ULA /16 anchors (high collision density under 0x2001/0x2606/0x2a00/0xfd00)
    anchors = [0x2001, 0x2400, 0x2600, 0x2606, 0x2800, 0x2A00, 0x2A01, 0x2C00, 0xFC00, 0xFD00]
    while len(rules) < n_rules:
        plen = rng.choice(plens)
        top16 = rng.choice(anchors) if rng.random() < 0.85 else rng.getrandbits(16)
        raw = (top16 << 112) | rng.getrandbits(112)
        mask = 0 if plen == 0 else (((1 << 128) - 1) ^ ((1 << (128 - plen)) - 1))
        net = raw & mask
        cidr = f"{ipaddress.IPv6Address(net)}/{plen}"
        if cidr not in seen:
            seen.add(cidr)
            rules.append((cidr, f"r{len(rules)}"))

    queries: List[str] = []
    for i in range(n_queries):
        if i % 3 != 0:
            cidr, _ = rules[rng.randrange(1, len(rules))]
            base_s, p_s = cidr.split("/")
            plen = int(p_s)
            base_i = int(ipaddress.IPv6Address(base_s))
            host_bits = 128 - plen
            offset = rng.getrandbits(host_bits) if host_bits > 0 else 0
            ip_i = base_i | offset
        else:
            top16 = rng.choice(anchors) if rng.random() < 0.5 else rng.getrandbits(16)
            ip_i = (top16 << 112) | rng.getrandbits(112)
        queries.append(str(ipaddress.IPv6Address(ip_i)))
    return rules, queries


def _bench_median_ms(fn, runs: int = 7) -> float:
    fn()  # warmup
    times: List[float] = []
    for _ in range(runs):
        t0 = time.perf_counter()
        fn()
        times.append((time.perf_counter() - t0) * 1000.0)
    return statistics.median(times)


def _stdlib_v6_lpm_table(rules: List[Tuple[str, str]]):
    by_plen: Dict[int, Dict[int, str]] = {}
    for cidr, val in rules:
        n = ipaddress.IPv6Network(cidr)
        by_plen.setdefault(n.prefixlen, {})[int(n.network_address)] = val
    ordered = sorted(
        [
            (p, (0 if p == 0 else (((1 << 128) - 1) ^ ((1 << (128 - p)) - 1))), tbl)
            for p, tbl in by_plen.items()
        ],
        reverse=True,
    )

    def lookup(ip_s: str) -> Optional[str]:
        ip_i = int(ipaddress.IPv6Address(ip_s))
        for _p, mask, tbl in ordered:
            hit = tbl.get(ip_i & mask)
            if hit is not None:
                return hit
        return None

    return lookup


def _bench_ipv6_addr_vs_stdlib(sample_ips: List[str]) -> Dict[str, object]:
    sub = sample_ips[:2000]

    def run_std():
        c = 0
        for s in sub:
            a = ipaddress.IPv6Address(s)
            if a.is_private:
                c += 1
            _ = a.packed
            _ = a.compressed
        return c

    def run_fast():
        c = 0
        for s in sub:
            a = fip.IPv6Address(s)
            if a.is_private:
                c += 1
            _ = a.packed
            _ = a.compressed
        return c

    assert run_std() == run_fast()
    std_ms = _bench_median_ms(run_std, runs=5)
    fast_ms = _bench_median_ms(run_fast, runs=7)
    return {
        "n_addrs": len(sub),
        "stdlib_ms": round(std_ms, 4),
        "fast_ms": round(fast_ms, 4),
        "speedup_vs_stdlib_x": round(std_ms / max(1e-6, fast_ms), 2),
    }


def run_suite() -> Dict[str, object]:
    results = []
    addr_bench: Dict[str, object] = {}
    for n_rules, n_queries in ((50, 10000), (500, 10000), (5000, 10000)):
        rules, queries = _gen_v6_dataset(n_rules, n_queries)
        if not addr_bench:
            addr_bench = _bench_ipv6_addr_vs_stdlib(queries)

        std_lookup = _stdlib_v6_lpm_table(rules)
        ref_out = [std_lookup(q) for q in queries]

        t_build0 = time.perf_counter()
        ftable = fip.IPv6PrefixTable.from_items(rules)
        fast_build_ms = (time.perf_counter() - t_build0) * 1000.0

        fast_single_out = [ftable.lookup(q) for q in queries]
        fast_batch_out = ftable.batch_lookup(queries)
        assert fast_single_out == ref_out, f"IPv6 single mismatch at n_rules={n_rules}"
        assert fast_batch_out == ref_out, f"IPv6 batch mismatch at n_rules={n_rules}"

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
            pyt = pytricia.PyTricia(128)
            for cidr, val in rules:
                pyt[cidr] = val
            pyt_build_ms = (time.perf_counter() - t_pb0) * 1000.0
            pyt_out = [pyt.get(q) for q in queries]
            assert pyt_out == ref_out, f"pytricia(128) parity mismatch at n_rules={n_rules}"
            pyt_ms = _bench_median_ms(lambda: [pyt.get(q) for q in queries], runs=7)
            row["pytricia_build_ms"] = round(pyt_build_ms, 4)
            row["pytricia_lookup_ms"] = round(pyt_ms, 4)
            row["speedup_single_vs_pytricia_x"] = round(pyt_ms / max(1e-6, fast_single_ms), 2)
            row["speedup_batch_vs_pytricia_x"] = round(pyt_ms / max(1e-6, fast_batch_ms), 2)

        if netaddr is not None and n_rules <= 500:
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
            assert na_out == ref_out[:1000], f"netaddr IPv6 mismatch at n_rules={n_rules}"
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
        "ipv6_addr_vs_stdlib": addr_bench,
        "benchmarks": results,
    }


def main() -> int:
    print(json.dumps(run_suite(), indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
