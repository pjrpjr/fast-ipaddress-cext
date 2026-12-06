"""55+ differential equivalence tests comparing fast_ipaddress against Python stdlib ipaddress."""

from __future__ import annotations

import ipaddress
import unittest
from typing import Any, Callable, Tuple

import fast_ipaddress as fip


def _capture(fn: Callable[[], Any]) -> Tuple[bool, Any]:
    try:
        return True, fn()
    except Exception as exc:
        return False, type(exc)


class TestFastIPAddressParity(unittest.TestCase):
    def test_exception_aliases_match_stdlib(self) -> None:
        self.assertIs(fip.AddressValueError, ipaddress.AddressValueError)
        self.assertIs(fip.NetmaskValueError, ipaddress.NetmaskValueError)

    def test_valid_ipv4_addresses_and_all_properties(self) -> None:
        valid_inputs = [
            "0.0.0.0", "10.0.0.1", "100.64.0.1", "127.0.0.1", "169.254.1.2",
            "172.16.0.5", "192.0.0.9", "192.0.0.10", "192.0.0.170", "192.0.2.1",
            "192.168.1.42", "198.18.0.1", "203.0.113.5", "224.0.0.1", "240.0.0.1",
            "255.255.255.255", "8.8.8.8", "1.1.1.1", 0, 167772161, b"\n\x00\x00\x01",
        ]
        for x in valid_inputs:
            sa = ipaddress.IPv4Address(x)
            ca = fip.IPv4Address(x)
            self.assertEqual(str(ca), str(sa))
            self.assertEqual(int(ca), int(sa))
            self.assertEqual(repr(ca), repr(sa))
            self.assertEqual(ca.packed, sa.packed)
            self.assertEqual(hash(ca), hash(sa))
            self.assertEqual(ca.version, sa.version)
            self.assertEqual(ca.is_private, sa.is_private, msg=f"is_private mismatch for {x!r}")
            self.assertEqual(ca.is_global, sa.is_global, msg=f"is_global mismatch for {x!r}")
            self.assertEqual(ca.is_multicast, sa.is_multicast)
            self.assertEqual(ca.is_loopback, sa.is_loopback)
            self.assertEqual(ca.is_link_local, sa.is_link_local)
            self.assertEqual(ca.is_reserved, sa.is_reserved)
            self.assertEqual(ca.is_unspecified, sa.is_unspecified)
            self.assertEqual(str(fip.ip_address(x)), str(sa))

    def test_invalid_ipv4_addresses_match_stdlib_exceptions(self) -> None:
        invalid_inputs = [
            "", "1.2.3", "1.2.3.4.5", "256.0.0.1", "-1.0.0.1", "+1.0.0.1",
            "01.2.3.4", "1.02.3.4", "1.2..4", "1.2.3.4 ", " 1.2.3.4",
            -1, 1 << 32, bytearray(b"\n\x00\x00\x01"),
        ]
        for bad in invalid_inputs:
            self.assertEqual(
                _capture(lambda b=bad: fip.IPv4Address(b)),
                _capture(lambda b=bad: ipaddress.IPv4Address(b)),
                msg=f"Mismatch for invalid input {bad!r}",
            )

    def test_arithmetic_and_ordering(self) -> None:
        a1, a2 = fip.IPv4Address("10.0.0.1"), fip.IPv4Address("10.0.0.5")
        self.assertEqual(str(a1 + 4), "10.0.0.5")
        self.assertEqual(str(4 + a1), "10.0.0.5")
        self.assertEqual(str(a2 - 4), "10.0.0.1")
        self.assertTrue(a1 < a2 and a1 <= a2 and a2 > a1 and a2 >= a1 and a1 != a2 and a1 + 4 == a2)
        with self.assertRaises(TypeError):
            _ = a1 - a2  # type: ignore[operator]
        with self.assertRaises(ipaddress.AddressValueError):
            _ = fip.IPv4Address("255.255.255.255") + 1
        with self.assertRaises(ipaddress.AddressValueError):
            _ = fip.IPv4Address("0.0.0.0") - 1

    def test_networks_strict_masks_containment_and_relations(self) -> None:
        net_cases = [
            ("0.0.0.0/0", True), ("10.0.0.0/8", True), ("192.168.1.0/24", True),
            ("192.168.1.0/255.255.255.0", True), ("192.168.1.0/0.0.0.255", True),
            ("0.0.0.0/0.0.0.0", True), ("192.168.1.0/255.255.255.255", True),
            ("192.0.0.0/08", True), (("10.0.0.0", 8), True), ("192.168.1.55/24", False),
        ]
        for spec, strict in net_cases:
            sn = ipaddress.IPv4Network(spec, strict=strict)
            cn = fip.IPv4Network(spec, strict=strict)
            self.assertEqual(str(cn), str(sn))
            self.assertEqual(repr(cn), repr(sn))
            self.assertEqual(hash(cn), hash(sn))
            self.assertEqual(cn.prefixlen, sn.prefixlen)
            self.assertEqual(cn.num_addresses, sn.num_addresses)
            self.assertEqual(str(cn.network_address), str(sn.network_address))
            self.assertEqual(str(cn.broadcast_address), str(sn.broadcast_address))
            self.assertEqual(str(cn.netmask), str(sn.netmask))
            self.assertEqual(str(cn.hostmask), str(sn.hostmask))
            self.assertEqual(cn.with_netmask, sn.with_netmask)
            self.assertEqual(cn.with_hostmask, sn.with_hostmask)

        for bad_net in ("192.168.1.5/24", "192.168.1.0/255.0.255.0", "192.168.1.0/33", "192.168.1.0/1/2"):
            self.assertEqual(
                _capture(lambda b=bad_net: fip.IPv4Network(b, strict=True)),
                _capture(lambda b=bad_net: ipaddress.IPv4Network(b, strict=True)),
            )

        n_big = fip.IPv4Network("10.0.0.0/8")
        n_sub = fip.IPv4Network("10.20.0.0/16")
        n_dis = fip.IPv4Network("172.16.0.0/12")
        self.assertIn(fip.IPv4Address("10.20.30.40"), n_big)
        self.assertNotIn(fip.IPv4Address("8.8.8.8"), n_big)
        self.assertTrue(n_sub.subnet_of(n_big))
        self.assertTrue(n_big.supernet_of(n_sub))
        self.assertTrue(n_big.overlaps(n_sub))
        self.assertFalse(n_big.overlaps(n_dis))

    def test_summarize_collapse_and_requests_helpers(self) -> None:
        s_sum = [str(n) for n in ipaddress.summarize_address_range(ipaddress.IPv4Address("192.0.2.0"), ipaddress.IPv4Address("192.0.2.130"))]
        c_sum = [str(n) for n in fip.summarize_address_range(fip.IPv4Address("192.0.2.0"), fip.IPv4Address("192.0.2.130"))]
        self.assertEqual(c_sum, s_sum)

        raw_nets = ["192.0.2.0/25", "192.0.2.128/26", "192.0.2.192/26", "10.0.0.0/24", "10.0.1.0/24", "10.0.1.128/25"]
        s_col = [str(n) for n in ipaddress.collapse_addresses([ipaddress.IPv4Network(x) for x in raw_nets])]
        c_col = [str(n) for n in fip.collapse_addresses([fip.IPv4Network(x) for x in raw_nets])]
        self.assertEqual(c_col, s_col)

        self.assertTrue(fip.is_ipv4_address("10.0.0.1"))
        self.assertFalse(fip.is_ipv4_address("192.168.1.256"))
        self.assertFalse(fip.is_ipv4_address("01.2.3.4"))
        self.assertEqual(fip.dotted_netmask(24), "255.255.255.0")
        self.assertTrue(fip.address_in_network("192.168.1.42", "192.168.1.0/24"))
        self.assertFalse(fip.address_in_network("8.8.8.8", "192.168.1.0/24"))
        self.assertTrue(fip.is_valid_cidr("10.0.0.0/8"))
        self.assertFalse(fip.is_valid_cidr("10.0.0.0/33"))
        self.assertEqual(fip.batch_is_private(["10.0.0.1", "8.8.8.8", "192.168.1.1"]), [True, False, True])

    def test_ipv4_prefix_table_lpm_differential_parity(self) -> None:
        rules = [
            ("0.0.0.0/0", "default"),
            ("10.0.0.0/8", "corp-10"),
            ("10.20.0.0/16", "vpc-east"),
            ("10.20.30.0/24", "subnet-a"),
            ("10.20.30.40/32", "host-vip"),
            ("172.16.0.0/12", "rfc1918-172"),
            ("192.168.1.0/24", "lan-1"),
            ("192.168.1.128/25", "lan-1-hi"),
            ("192.168.1.128/25", "duplicate-must-lose-to-first"),
            ("198.51.100.0/24", "doc-net"),
            ("203.0.113.64/26", "edge-64"),
        ]
        table = fip.IPv4PrefixTable.from_items(rules)
        self.assertEqual(len(table), len(rules))
        self.assertEqual(table.rule_count, len(rules))
        self.assertEqual(table.fine_rule_count, 7)

        # Reference oracle using Python stdlib ipaddress (longest prefix, lowest index tiebreak)
        ref_nets = [(ipaddress.IPv4Network(c), v, idx) for idx, (c, v) in enumerate(rules)]

        def ref_lpm(ip_s: str):
            addr = ipaddress.IPv4Address(ip_s)
            best = None
            for net, val, idx in ref_nets:
                if addr in net:
                    if best is None or net.prefixlen > best[0] or (net.prefixlen == best[0] and idx < best[2]):
                        best = (net.prefixlen, val, idx)
            return best

        probes = [
            "8.8.8.8",
            "10.1.2.3",
            "10.20.0.1",
            "10.20.30.1",
            "10.20.30.40",
            "10.20.30.41",
            "172.16.0.1",
            "172.31.255.254",
            "172.32.0.1",
            "192.168.1.5",
            "192.168.1.128",
            "192.168.1.254",
            "198.51.100.99",
            "203.0.113.63",
            "203.0.113.64",
            "203.0.113.127",
            "203.0.113.128",
            "255.255.255.255",
        ]
        for p in probes:
            best = ref_lpm(p)
            assert best is not None
            _, exp_val, exp_idx = best
            self.assertEqual(table.lookup(p), exp_val)
            self.assertEqual(table.get(p), exp_val)
            self.assertEqual(table[p], exp_val)
            self.assertEqual(table.lookup_index(p), exp_idx)
            self.assertIn(p, table)
            self.assertEqual(table.lookup(fip.IPv4Address(p)), exp_val)
            self.assertEqual(table.lookup(int(ipaddress.IPv4Address(p))), exp_val)

        self.assertEqual(table.batch_lookup(probes), [ref_lpm(p)[1] for p in probes])
        self.assertEqual(table.batch_lookup_indices(probes), [ref_lpm(p)[2] for p in probes])

        # Non-default table & unmatched/invalid handling
        no_def = fip.IPv4PrefixTable({"10.0.0.0/8": "priv", "10.0.1.0/24": "sub"})
        self.assertEqual(no_def["10.0.1.5"], "sub")
        self.assertIsNone(no_def.lookup("8.8.8.8"))
        self.assertEqual(no_def.lookup("8.8.8.8", "MISS"), "MISS")
        self.assertNotIn("8.8.8.8", no_def)
        self.assertNotIn("999.0.0.1", no_def)
        with self.assertRaises(KeyError):
            _ = no_def["8.8.8.8"]
        with self.assertRaises(ipaddress.AddressValueError):
            no_def.lookup("192.168.1.256")
        with self.assertRaises(TypeError):
            fip.IPv4PrefixTable("10.0.0.0/8")

        # Empty table and sequence-of-CIDRs constructor
        empty = fip.IPv4PrefixTable()
        self.assertEqual(len(empty), 0)
        self.assertIsNone(empty.lookup("10.0.0.1"))
        self.assertEqual(empty.lookup_index("10.0.0.1"), -1)
        seq_tbl = fip.IPv4PrefixTable(["10.0.0.0/8", "10.20.0.0/16"])
        self.assertEqual(seq_tbl.lookup("10.20.1.1"), "10.20.0.0/16")
        self.assertEqual(
            no_def.batch_lookup_indices(["10.0.1.5", "bad-ip", "8.8.8.8"], ignore_invalid=True),
            [1, -1, -1],
        )

    def test_lpm_batch_deterministic_digest(self) -> None:
        cidrs = ["10.0.0.0/8", "10.1.0.0/16", "10.1.2.0/24", "192.168.0.0/16", "127.0.0.0/8"]
        queries = ["10.1.2.3", "10.2.3.4", "127.0.0.1", "8.8.8.8", "192.168.1.256", "not-ip"]
        r1 = fip.lpm_batch(cidrs, queries)
        r2 = fip.lpm_batch(cidrs, queries)
        self.assertEqual(r1, r2)
        self.assertEqual(r1["valid_count"], 4)
        self.assertEqual(r1["invalid_count"], 2)
        self.assertEqual(r1["rfc1918_count"], 2)
        self.assertEqual(r1["loopback_count"], 1)
        self.assertEqual(r1["matched_count"], 3)
        self.assertEqual(len(r1["digest_sha256"]), 64)

    def test_valid_ipv6_addresses_and_all_properties(self) -> None:
        valid_inputs = [
            "::", "::1", "::ffff:192.0.2.128", "::ffff:8.8.8.8", "::ffff:10.0.0.1",
            "::ffff:127.0.0.1", "::ffff:100.64.0.1", "::ffff:169.254.1.1", "::ffff:224.0.0.1",
            "2001:db8::1", "2001:0db8:0000:0000:0000:0000:0000:0001",
            "2001:db8:0:0:1:0:0:1", "2001:db8:0:1:1:1:1:1",
            "2001:1::1", "2001:20::1", "2001:0000:4136:e378:8000:63bf:3fff:fdd2",
            "2002:c000:0204::1", "2606:4700:4700::1111", "2001:4860:4860::8888",
            "64:ff9b::192.0.2.1", "64:ff9b:1::1", "100::1", "3fff::1",
            "fc00::1", "fd12:3456:789a::1", "fe80::1", "fec0::1", "ff02::1",
            "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff",
            0, 1, (1 << 128) - 1, (0x20010DB8 << 96) | 1,
            b"\x20\x01\x0d\xb8" + b"\x00" * 11 + b"\x01",
        ]
        for x in valid_inputs:
            sa = ipaddress.IPv6Address(x)
            ca = fip.IPv6Address(x)
            self.assertEqual(str(ca), str(sa), msg=f"str mismatch for {x!r}")
            self.assertEqual(ca.compressed, sa.compressed)
            self.assertEqual(ca.exploded, sa.exploded, msg=f"exploded mismatch for {x!r}")
            self.assertEqual(int(ca), int(sa))
            self.assertEqual(repr(ca), repr(sa))
            self.assertEqual(ca.packed, sa.packed)
            self.assertEqual(hash(ca), hash(sa), msg=f"hash mismatch for {x!r}")
            self.assertEqual(ca.version, 6)
            self.assertEqual(ca.max_prefixlen, 128)
            self.assertEqual(ca.is_private, sa.is_private, msg=f"is_private mismatch for {x!r}")
            self.assertEqual(ca.is_global, sa.is_global, msg=f"is_global mismatch for {x!r}")
            self.assertEqual(ca.is_reserved, sa.is_reserved, msg=f"is_reserved mismatch for {x!r}")
            self.assertEqual(ca.is_loopback, sa.is_loopback, msg=f"is_loopback mismatch for {x!r}")
            self.assertEqual(ca.is_unspecified, sa.is_unspecified, msg=f"is_unspecified mismatch for {x!r}")
            self.assertEqual(ca.is_link_local, sa.is_link_local, msg=f"is_link_local mismatch for {x!r}")
            self.assertEqual(ca.is_site_local, sa.is_site_local, msg=f"is_site_local mismatch for {x!r}")
            self.assertEqual(ca.is_multicast, sa.is_multicast, msg=f"is_multicast mismatch for {x!r}")
            self.assertEqual(str(ca.ipv4_mapped), str(sa.ipv4_mapped))
            self.assertEqual(str(ca.sixtofour), str(sa.sixtofour))
            self.assertEqual(
                tuple(str(t) for t in ca.teredo) if ca.teredo else None,
                tuple(str(t) for t in sa.teredo) if sa.teredo else None,
            )
            if isinstance(x, str):
                self.assertTrue(fip.is_ipv6_address(x))
                self.assertEqual(str(fip.ip_address(x)), str(sa))
        self.assertEqual(str(fip.ip_address(1 << 40)), str(ipaddress.ip_address(1 << 40)))
        self.assertEqual(str(fip.ip_address(b"\x00" * 15 + b"\x01")), "::1")

    def test_invalid_ipv6_addresses_match_stdlib_exceptions(self) -> None:
        invalid_inputs = [
            "", ":", ":::", "1:2:3:4:5:6:7::8", "1::2::3", "1:2:3:4:5:6:7:8:9",
            "12345::1", "gggg::1", ":1:2:3:4:5:6:7", "1:2:3:4:5:6:7:",
            "::192.168.01.1", "::192.168.1.256", "::192.0.2.1:1", "2001:db8::1 ",
            -1, 1 << 128, b"\x00" * 15, bytearray(16),
        ]
        for bad in invalid_inputs:
            self.assertEqual(
                _capture(lambda b=bad: fip.IPv6Address(b)),
                _capture(lambda b=bad: ipaddress.IPv6Address(b)),
                msg=f"IPv6 invalid mismatch for {bad!r}",
            )
            if isinstance(bad, str):
                self.assertFalse(fip.is_ipv6_address(bad), msg=f"is_ipv6_address should be False for {bad!r}")

    def test_ipv6_networks_containment_and_relations(self) -> None:
        cases = [
            ("::/0", True),
            ("2001:db8::/32", True),
            ("2606:4700::/32", True),
            ("fc00::/7", True),
            ("fe80::/10", True),
            ("2001:db8::1/128", True),
            ("2001:db8::1/64", False),
            (("2001:db8::", 32), True),
        ]
        for spec, strict in cases:
            sn = ipaddress.IPv6Network(spec, strict=strict)
            cn = fip.IPv6Network(spec, strict=strict)
            self.assertEqual(str(cn), str(sn))
            self.assertEqual(repr(cn), repr(sn))
            self.assertEqual(hash(cn), hash(sn))
            self.assertEqual(cn.prefixlen, sn.prefixlen)
            self.assertEqual(cn.num_addresses, sn.num_addresses)
            self.assertEqual(str(cn.network_address), str(sn.network_address))
            self.assertEqual(str(cn.broadcast_address), str(sn.broadcast_address))
            self.assertEqual(str(cn.netmask), str(sn.netmask))
            self.assertEqual(str(cn.hostmask), str(sn.hostmask))
            self.assertEqual(cn.exploded, sn.exploded)
            self.assertEqual(cn.is_private, sn.is_private)
            self.assertEqual(cn.is_global, sn.is_global)
            if isinstance(spec, str):
                self.assertEqual(str(fip.ip_network(spec, strict=strict)), str(sn))

        for bad_net in ("2001:db8::1/64", "2001:db8::/129", "2001:db8::/32/64", "2001:db8::/abc"):
            self.assertEqual(
                _capture(lambda b=bad_net: fip.IPv6Network(b, strict=True)),
                _capture(lambda b=bad_net: ipaddress.IPv6Network(b, strict=True)),
            )

        n_big = fip.IPv6Network("2001:db8::/32")
        n_sub = fip.IPv6Network("2001:db8:abcd::/48")
        n_dis = fip.IPv6Network("2606:4700::/32")
        self.assertIn(fip.IPv6Address("2001:db8:abcd::42"), n_big)
        self.assertNotIn(fip.IPv6Address("2606:4700::1"), n_big)
        self.assertTrue(n_sub.subnet_of(n_big))
        self.assertTrue(n_big.supernet_of(n_sub))
        self.assertTrue(n_big.overlaps(n_sub))
        self.assertFalse(n_big.overlaps(n_dis))

    def test_ipv6_prefix_table_lpm_differential_parity(self) -> None:
        rules = [
            ("::/0", "default-v6"),
            ("2000::/3", "global-unicast"),
            ("2001::/16", "iana-2001"),
            ("2001:db8::/32", "doc-32"),
            ("2001:db8:1234::/48", "site-48"),
            ("2001:db8:1234:5600::/56", "zone-56"),
            ("2001:db8:1234:5678::/64", "subnet-64"),
            ("2001:db8:1234:5678::/64", "dup-must-lose-to-first"),
            ("2001:db8:1234:5678::42/128", "host-vip"),
            ("2606:4700:4700::/48", "cf-dns"),
            ("fc00::/7", "ula"),
            ("fd00:1234:5678::/48", "corp-ula"),
            ("fe80::/10", "link-local"),
            ("::ffff:192.0.2.0/120", "v4mapped-doc"),
        ]
        table = fip.IPv6PrefixTable.from_items(rules)
        self.assertEqual(len(table), len(rules))
        self.assertEqual(table.rule_count, len(rules))
        self.assertEqual(table.fine_rule_count, 9)

        ref_nets = [(ipaddress.IPv6Network(c), v, idx) for idx, (c, v) in enumerate(rules)]

        def ref_lpm(ip_s: str):
            addr = ipaddress.IPv6Address(ip_s)
            best = None
            for net, val, idx in ref_nets:
                if addr in net:
                    if best is None or net.prefixlen > best[0] or (net.prefixlen == best[0] and idx < best[2]):
                        best = (net.prefixlen, val, idx)
            return best

        probes = [
            "::1",
            "2001:4860:4860::8888",
            "2001:db8::1",
            "2001:db8:1234::9",
            "2001:db8:1234:5601::1",
            "2001:db8:1234:5678::1",
            "2001:db8:1234:5678::42",
            "2001:db8:1234:5678::43",
            "2606:4700:4700::1111",
            "2606:4700:9999::1",
            "fc12::1",
            "fd00:1234:5678::99",
            "fe80::dead:beef",
            "::ffff:192.0.2.77",
            "::ffff:198.51.100.1",
            "ff02::1",
        ]
        for p in probes:
            best = ref_lpm(p)
            assert best is not None
            _, exp_val, exp_idx = best
            self.assertEqual(table.lookup(p), exp_val, msg=f"lookup mismatch for {p}")
            self.assertEqual(table.get(p), exp_val)
            self.assertEqual(table[p], exp_val)
            self.assertEqual(table.lookup_index(p), exp_idx)
            self.assertIn(p, table)
            self.assertEqual(table.lookup(fip.IPv6Address(p)), exp_val)
            self.assertEqual(table.lookup(int(ipaddress.IPv6Address(p))), exp_val)
            self.assertEqual(table.lookup(ipaddress.IPv6Address(p).packed), exp_val)

        self.assertEqual(table.batch_lookup(probes), [ref_lpm(p)[1] for p in probes])
        self.assertEqual(table.batch_lookup_indices(probes), [ref_lpm(p)[2] for p in probes])

        no_def = fip.IPv6PrefixTable({"2001:db8::/32": "doc", "2001:db8:1::/48": "sub"})
        self.assertEqual(no_def["2001:db8:1::9"], "sub")
        self.assertIsNone(no_def.lookup("2606:4700::1"))
        self.assertEqual(no_def.lookup("2606:4700::1", "MISS"), "MISS")
        self.assertNotIn("2606:4700::1", no_def)
        self.assertNotIn("not-ipv6", no_def)
        with self.assertRaises(KeyError):
            _ = no_def["2606:4700::1"]
        with self.assertRaises(ipaddress.AddressValueError):
            no_def.lookup("gggg::1")
        with self.assertRaises(TypeError):
            fip.IPv6PrefixTable("2001:db8::/32")

        empty = fip.IPv6PrefixTable()
        self.assertEqual(len(empty), 0)
        self.assertIsNone(empty.lookup("2001:db8::1"))
        self.assertEqual(empty.lookup_index("2001:db8::1"), -1)
        seq_tbl = fip.IPv6PrefixTable(["2001:db8::/32", "2001:db8:1::/48"])
        self.assertEqual(seq_tbl.lookup("2001:db8:1::5"), "2001:db8:1::/48")
        self.assertEqual(
            no_def.batch_lookup_indices(["2001:db8:1::9", "bad-v6", "2606:4700::1"], ignore_invalid=True),
            [1, -1, -1],
        )

    def test_ipv6_prefix_table_waldvogel_boundary_stress(self) -> None:
        import random

        rng = random.Random(20261207)
        boundary_plens = [0, 1, 7, 15, 16, 17, 23, 32, 33, 47, 48, 63, 64, 65, 95, 96, 127, 128]
        rules = [("::/0", "r0")]
        seen = {"::/0"}
        # Create deeply nested prefix chains across all 64-bit word & DIR-16 boundaries
        base_anchors = [
            0x20010DB8123456789ABCDEF012345678,
            0x26064700470000000000000000001111,
            0xFD123456789ABCDE0011223344556677,
        ]
        for anchor in base_anchors:
            for p in boundary_plens[1:]:
                mask = ((1 << 128) - 1) ^ ((1 << (128 - p)) - 1)
                c = f"{ipaddress.IPv6Address(anchor & mask)}/{p}"
                if c not in seen:
                    seen.add(c)
                    rules.append((c, f"chain_{p}_{len(rules)}"))
        while len(rules) < 220:
            p = rng.choice(boundary_plens[1:])
            raw = rng.getrandbits(128)
            mask = ((1 << 128) - 1) ^ ((1 << (128 - p)) - 1)
            c = f"{ipaddress.IPv6Address(raw & mask)}/{p}"
            if c not in seen:
                seen.add(c)
                rules.append((c, f"rand_{len(rules)}"))

        tbl = fip.IPv6PrefixTable.from_items(rules)
        ref_nets = [(ipaddress.IPv6Network(c), v) for c, v in rules]
        ref_nets.sort(key=lambda kv: kv[0].prefixlen, reverse=True)

        queries = []
        for anchor in base_anchors:
            for flip_bit in (0, 1, 31, 32, 63, 64, 79, 80, 111, 112, 127):
                queries.append(str(ipaddress.IPv6Address(anchor ^ (1 << flip_bit))))
        for _ in range(400):
            c, _ = rules[rng.randrange(len(rules))]
            net = ipaddress.IPv6Network(c)
            hbits = 128 - net.prefixlen
            ip_i = int(net.network_address) | (rng.getrandbits(hbits) if hbits else 0)
            queries.append(str(ipaddress.IPv6Address(ip_i)))
        for _ in range(200):
            queries.append(str(ipaddress.IPv6Address(rng.getrandbits(128))))

        got = tbl.batch_lookup(queries)
        for q, g in zip(queries, got):
            a = ipaddress.IPv6Address(q)
            exp = None
            for net, v in ref_nets:
                if a in net:
                    exp = v
                    break
            self.assertEqual(g, exp, msg=f"Waldvogel LPM mismatch for {q}")


if __name__ == "__main__":
    unittest.main()
