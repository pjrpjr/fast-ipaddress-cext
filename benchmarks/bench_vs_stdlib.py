"""Reproducible public benchmark: fast_ipaddress vs Python stdlib ipaddress."""

from __future__ import annotations

import ipaddress
import json
import platform
import statistics
import time

import fast_ipaddress as fip


def main() -> int:
    sample_ips = [f"10.{(i >> 8) & 255}.{i & 255}.{(i * 7) % 254 + 1}" for i in range(600)] + [
        f"8.8.{i & 255}.{(i * 13) % 254 + 1}" for i in range(600)
    ]
    sample_cidrs = [f"10.{i}.0.0/16" for i in range(64)]
    summarize_pairs = [("192.0.2.0", "192.0.2.255"), ("10.0.0.1", "10.0.3.200")] * 25

    def _run(mod) -> int:
        acc = 0
        nets = [mod.IPv4Network(c) for c in sample_cidrs]
        for s in sample_ips:
            a = mod.IPv4Address(s)
            acc += int(a.is_private)
            _ = a.packed
            if a in nets[0]:
                acc += 1
        for x, y in summarize_pairs:
            acc += len(list(mod.summarize_address_range(mod.IPv4Address(x), mod.IPv4Address(y))))
        return acc

    assert _run(ipaddress) == _run(fip), "Parity mismatch!"

    std_ms, fast_ms = [], []
    for _ in range(7):
        t0 = time.perf_counter()
        _run(ipaddress)
        std_ms.append((time.perf_counter() - t0) * 1000.0)
        t1 = time.perf_counter()
        _run(fip)
        fast_ms.append((time.perf_counter() - t1) * 1000.0)

    base = statistics.median(std_ms)
    cand = max(1e-6, statistics.median(fast_ms))
    print(
        json.dumps(
            {
                "python": platform.python_version(),
                "machine": platform.machine(),
                "system": platform.system(),
                "stdlib_ms": round(base, 4),
                "fast_ipaddress_ms": round(cand, 4),
                "speedup_x": round(base / cand, 2),
            },
            indent=2,
        )
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
