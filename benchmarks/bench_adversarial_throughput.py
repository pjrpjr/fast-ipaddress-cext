"""Reproducible adversarial throughput & refcount/tracemalloc audit benchmark:
fast_ipaddress vs Python stdlib ipaddress across:
  1. IPv4 address + property parsing
  2. IPv6 address + property parsing (including RFC 4007 %zone_id mix)
  3. Malformed IPv4/IPv6 input rejection
  4. 5,000-rule IPv4PrefixTable & IPv6PrefixTable single/batch LPM lookups
  5. Per-object refcount, cyclic GC, and tracemalloc leak stability
"""

from __future__ import annotations

import gc
import ipaddress
import json
import platform
import random
import statistics
import sys
import time
import tracemalloc
import weakref
from typing import Any, Callable, Dict, List, Optional, Tuple

import fast_ipaddress as fip


def _bench_median_ms(fn: Callable[[], Any], runs: int = 7) -> float:
    fn()
    times: List[float] = []
    for _ in range(runs):
        t0 = time.perf_counter()
        fn()
        times.append((time.perf_counter() - t0) * 1000.0)
    return statistics.median(times)


def _gen_v4_lpm(n_rules: int, n_queries: int, seed: int = 20261207) -> Tuple[List[Tuple[str, str]], List[str]]:
    rng = random.Random(seed)
    seen = {"0.0.0.0/0"}
    rules: List[Tuple[str, str]] = [("0.0.0.0/0", "r0")]
    plens = [8, 12, 16, 18, 20, 22, 24, 26, 28, 32]
    while len(rules) < n_rules:
        plen = rng.choice(plens)
        mask = (0xFFFFFFFF << (32 - plen)) & 0xFFFFFFFF
        net = rng.getrandbits(32) & mask
        cidr = f"{(net >> 24) & 255}.{(net >> 16) & 255}.{(net >> 8) & 255}.{net & 255}/{plen}"
        if cidr not in seen:
            seen.add(cidr)
            rules.append((cidr, f"r{len(rules)}"))
    queries: List[str] = []
    for i in range(n_queries):
        if i % 3 != 0:
            cidr, _ = rules[rng.randrange(1, len(rules))]
            base_s, p_s = cidr.split("/")
            plen = int(p_s)
            base_i = int(ipaddress.IPv4Address(base_s))
            hb = 32 - plen
            ip_i = base_i | (rng.getrandbits(hb) if hb else 0)
        else:
            ip_i = rng.getrandbits(32)
        queries.append(f"{(ip_i >> 24) & 255}.{(ip_i >> 16) & 255}.{(ip_i >> 8) & 255}.{ip_i & 255}")
    return rules, queries


def _gen_v6_lpm(n_rules: int, n_queries: int, seed: int = 20261207) -> Tuple[List[Tuple[str, str]], List[str]]:
    rng = random.Random(seed + 99)
    seen = {"::/0"}
    rules: List[Tuple[str, str]] = [("::/0", "r0")]
    plens = [16, 24, 32, 36, 40, 44, 48, 56, 64, 96, 128]
    anchors = [0x2001, 0x2400, 0x2600, 0x2606, 0x2800, 0x2A00, 0x2A01, 0x2C00, 0xFC00, 0xFD00]
    while len(rules) < n_rules:
        plen = rng.choice(plens)
        top16 = rng.choice(anchors) if rng.random() < 0.85 else rng.getrandbits(16)
        raw = (top16 << 112) | rng.getrandbits(112)
        mask = ((1 << 128) - 1) ^ ((1 << (128 - plen)) - 1)
        cidr = f"{ipaddress.IPv6Address(raw & mask)}/{plen}"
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
            hb = 128 - plen
            ip_i = base_i | (rng.getrandbits(hb) if hb else 0)
        else:
            top16 = rng.choice(anchors) if rng.random() < 0.5 else rng.getrandbits(16)
            ip_i = (top16 << 112) | rng.getrandbits(112)
        queries.append(str(ipaddress.IPv6Address(ip_i)))
    return rules, queries


def _stdlib_v4_lpm(rules: List[Tuple[str, str]]) -> Callable[[str], Optional[str]]:
    by_plen: Dict[int, Dict[int, str]] = {}
    for c, v in rules:
        n = ipaddress.IPv4Network(c)
        by_plen.setdefault(n.prefixlen, {})[int(n.network_address)] = v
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


def _stdlib_v6_lpm(rules: List[Tuple[str, str]]) -> Callable[[str], Optional[str]]:
    by_plen: Dict[int, Dict[int, str]] = {}
    for c, v in rules:
        n = ipaddress.IPv6Network(c)
        by_plen.setdefault(n.prefixlen, {})[int(n.network_address)] = v
    ordered = sorted(
        [(p, (0 if p == 0 else (((1 << 128) - 1) ^ ((1 << (128 - p)) - 1))), tbl) for p, tbl in by_plen.items()],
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


def run_suite() -> Dict[str, Any]:
    rng = random.Random(20261207)

    # 1. IPv4 address + properties (5,000 samples)
    v4_samples = [
        f"{rng.choice([10, 100, 172, 192, 8, 1])}.{rng.randrange(256)}.{rng.randrange(256)}.{rng.randrange(256)}"
        for _ in range(5000)
    ]

    def run_v4(mod: Any) -> int:
        acc = 0
        for s in v4_samples:
            a = mod.IPv4Address(s)
            acc += int(a.is_private) + int(a.is_global)
            _ = a.packed
        return acc

    assert run_v4(ipaddress) == run_v4(fip), "IPv4 parse parity mismatch"
    v4_std_ms = _bench_median_ms(lambda: run_v4(ipaddress), runs=5)
    v4_fast_ms = _bench_median_ms(lambda: run_v4(fip), runs=7)

    # 2. IPv6 address + properties including %zone_id mix (4,000 samples)
    v6_samples: List[str] = []
    for i in range(4000):
        base = str(ipaddress.IPv6Address((0x20010DB8 << 96) | rng.getrandbits(64)))
        if i % 5 == 0:
            v6_samples.append(f"fe80::{i & 0xFFFF:x}%eth{i & 3}")
        elif i % 7 == 0:
            v6_samples.append(f"::ffff:10.0.{i & 255}.{(i >> 8) & 255}")
        else:
            v6_samples.append(base)

    def run_v6(mod: Any) -> int:
        acc = 0
        for s in v6_samples:
            a = mod.IPv6Address(s)
            acc += int(a.is_private) + int(a.is_global)
            _ = a.packed
            _ = a.compressed
        return acc

    assert run_v6(ipaddress) == run_v6(fip), "IPv6 parse parity mismatch"
    v6_std_ms = _bench_median_ms(lambda: run_v6(ipaddress), runs=5)
    v6_fast_ms = _bench_median_ms(lambda: run_v6(fip), runs=7)

    # 3. Malformed-input rejection throughput (4,000 samples)
    bad_samples = (
        [
            "256.0.0.1", "01.2.3.4", "1.2.3", "1.2.3.4.5", "1.2.3.4 ",
            "fe80::1%", "fe80::1%a%b", "1::2::3", "gggg::1", "::192.168.1.256",
        ]
        * 400
    )

    def run_malformed(mod: Any) -> int:
        rej = 0
        for s in bad_samples:
            try:
                mod.ip_address(s)
            except ValueError:
                rej += 1
        return rej

    assert run_malformed(ipaddress) == run_malformed(fip) == len(bad_samples), "Malformed rejection mismatch"
    bad_std_ms = _bench_median_ms(lambda: run_malformed(ipaddress), runs=5)
    bad_fast_ms = _bench_median_ms(lambda: run_malformed(fip), runs=7)

    # 4. 5,000-rule IPv4PrefixTable & IPv6PrefixTable LPM throughput
    v4_rules, v4_queries = _gen_v4_lpm(5000, 10000)
    std_v4_lpm = _stdlib_v4_lpm(v4_rules)
    ref_v4 = [std_v4_lpm(q) for q in v4_queries]
    t4 = fip.IPv4PrefixTable.from_items(v4_rules)
    assert [t4.lookup(q) for q in v4_queries] == ref_v4
    assert t4.batch_lookup(v4_queries) == ref_v4
    v4_lpm_std_ms = _bench_median_ms(lambda: [std_v4_lpm(q) for q in v4_queries], runs=5)
    v4_lpm_single_ms = _bench_median_ms(lambda: [t4.lookup(q) for q in v4_queries], runs=7)
    v4_lpm_batch_ms = _bench_median_ms(lambda: t4.batch_lookup(v4_queries), runs=7)

    v6_rules, v6_queries = _gen_v6_lpm(5000, 10000)
    std_v6_lpm = _stdlib_v6_lpm(v6_rules)
    ref_v6 = [std_v6_lpm(q) for q in v6_queries]
    t6 = fip.IPv6PrefixTable.from_items(v6_rules)
    assert [t6.lookup(q) for q in v6_queries] == ref_v6
    assert t6.batch_lookup(v6_queries) == ref_v6
    v6_lpm_std_ms = _bench_median_ms(lambda: [std_v6_lpm(q) for q in v6_queries], runs=5)
    v6_lpm_single_ms = _bench_median_ms(lambda: [t6.lookup(q) for q in v6_queries], runs=7)
    v6_lpm_batch_ms = _bench_median_ms(lambda: t6.batch_lookup(v6_queries), runs=7)

    # 5. Refcount & tracemalloc stability probe
    sentinel = object()
    base_rc = sys.getrefcount(sentinel)
    tmp4 = fip.IPv4PrefixTable({"10.0.0.0/8": sentinel})
    tmp6 = fip.IPv6PrefixTable({"2001:db8::/32": sentinel})
    for _ in range(100):
        v_a = tmp4.lookup("10.0.0.1")
        v_b = tmp6.lookup("2001:db8::1%eth0")
        del v_a, v_b
    del tmp4, tmp6
    gc.collect()
    refcount_delta_sentinel = sys.getrefcount(sentinel) - base_rc

    c4: List[Any] = []
    tc4 = fip.IPv4PrefixTable({"10.0.0.0/8": c4})
    c4.append(tc4)
    w4 = weakref.ref(tc4)
    c6: List[Any] = []
    tc6 = fip.IPv6PrefixTable({"2001:db8::/32": c6})
    c6.append(tc6)
    w6 = weakref.ref(tc6)
    del c4, tc4, c6, tc6
    gc.collect()
    cyclic_gc_reclaimed = (w4() is None) and (w6() is None)

    def leak_cycle() -> None:
        a4 = fip.IPv4Address("10.1.2.3")
        _ = a4.is_private, a4.packed, str(a4)
        a6 = fip.IPv6Address("fe80::1%eth0")
        _ = a6.scope_id, a6.is_link_local, str(a6), hash(a6)
        _ = fip.IPv6Network("fe80::%eth0/64").with_netmask
        _ = t4.lookup("10.1.2.3"), t6.lookup("2001:db8::1%eth0")

    for _ in range(200):
        leak_cycle()
    gc.collect()
    tracemalloc.start()
    s0 = tracemalloc.take_snapshot()
    for _ in range(3000):
        leak_cycle()
    gc.collect()
    s1 = tracemalloc.take_snapshot()
    tracemalloc.stop()
    tracemalloc_net_bytes = sum(d.size_diff for d in s1.compare_to(s0, "lineno"))

    return {
        "python": platform.python_version(),
        "machine": platform.machine(),
        "system": platform.system(),
        "fast_ipaddress_version": fip.__version__,
        "ipv4_parse_5k": {
            "n_ops": len(v4_samples),
            "stdlib_ms": round(v4_std_ms, 4),
            "fast_ms": round(v4_fast_ms, 4),
            "fast_ops_per_sec": round(len(v4_samples) / max(1e-9, v4_fast_ms / 1000.0)),
            "speedup_x": round(v4_std_ms / max(1e-6, v4_fast_ms), 2),
            "divergence": 0,
        },
        "ipv6_zone_parse_4k": {
            "n_ops": len(v6_samples),
            "stdlib_ms": round(v6_std_ms, 4),
            "fast_ms": round(v6_fast_ms, 4),
            "fast_ops_per_sec": round(len(v6_samples) / max(1e-9, v6_fast_ms / 1000.0)),
            "speedup_x": round(v6_std_ms / max(1e-6, v6_fast_ms), 2),
            "divergence": 0,
        },
        "malformed_reject_4k": {
            "n_ops": len(bad_samples),
            "stdlib_ms": round(bad_std_ms, 4),
            "fast_ms": round(bad_fast_ms, 4),
            "fast_ops_per_sec": round(len(bad_samples) / max(1e-9, bad_fast_ms / 1000.0)),
            "speedup_x": round(bad_std_ms / max(1e-6, bad_fast_ms), 2),
            "divergence": 0,
        },
        "ipv4_lpm_5k_rules_10k_queries": {
            "stdlib_ms": round(v4_lpm_std_ms, 4),
            "fast_single_ms": round(v4_lpm_single_ms, 4),
            "fast_batch_ms": round(v4_lpm_batch_ms, 4),
            "batch_m_lookups_per_sec": round(10000 / max(1e-9, v4_lpm_batch_ms / 1000.0) / 1e6, 2),
            "speedup_batch_vs_stdlib_x": round(v4_lpm_std_ms / max(1e-6, v4_lpm_batch_ms), 2),
            "divergence": 0,
        },
        "ipv6_lpm_5k_rules_10k_queries": {
            "stdlib_ms": round(v6_lpm_std_ms, 4),
            "fast_single_ms": round(v6_lpm_single_ms, 4),
            "fast_batch_ms": round(v6_lpm_batch_ms, 4),
            "batch_m_lookups_per_sec": round(10000 / max(1e-9, v6_lpm_batch_ms / 1000.0) / 1e6, 2),
            "speedup_batch_vs_stdlib_x": round(v6_lpm_std_ms / max(1e-6, v6_lpm_batch_ms), 2),
            "divergence": 0,
        },
        "refcount_and_memory_audit": {
            "refcount_delta_sentinel": refcount_delta_sentinel,
            "cyclic_gc_reclaimed": cyclic_gc_reclaimed,
            "tracemalloc_net_bytes_3k_iters": tracemalloc_net_bytes,
            "has_gettotalrefcount": hasattr(sys, "gettotalrefcount"),
        },
    }


def main() -> int:
    print(json.dumps(run_suite(), indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
