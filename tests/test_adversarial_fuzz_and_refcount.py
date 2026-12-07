"""Adversarial IPv4/IPv6 CIDR, RFC 4007 zone-ID, malformed-input differential fuzzing
against Python stdlib ipaddress, plus refcount, cyclic-GC, re-entrancy, and tracemalloc leak checks.
"""

from __future__ import annotations

import gc
import ipaddress
import random
import sys
import tracemalloc
import unittest
import weakref
from typing import Any, Callable, List, Tuple

import fast_ipaddress as fip


def _capture(fn: Callable[[], Any]) -> Tuple[bool, Any]:
    try:
        return True, fn()
    except Exception as exc:
        return False, type(exc)


class TestAdversarialIPv4Differential(unittest.TestCase):
    def test_iana_boundaries_and_neighbors(self) -> None:
        boundary_u32 = [
            0x00000000, 0x00000001, 0x00FFFFFF, 0x01000000,
            0x09FFFFFF, 0x0A000000, 0x0AFFFFFF, 0x0B000000,
            0x643FFFFF, 0x64400000, 0x647FFFFF, 0x64800000,
            0x7EFFFFFF, 0x7F000000, 0x7FFFFFFF, 0x80000000,
            0xA9FDFFFF, 0xA9FE0000, 0xA9FEFFFF, 0xA9FF0000,
            0xAC0FFFFF, 0xAC100000, 0xAC1FFFFF, 0xAC200000,
            0xC0000000, 0xC0000008, 0xC0000009, 0xC000000A, 0xC000000B,
            0xC00000AA, 0xC00000FF, 0xC0000200, 0xC00002FF,
            0xC0A7FFFF, 0xC0A80000, 0xC0A8FFFF, 0xC0A90000,
            0xC611FFFF, 0xC6120000, 0xC613FFFF, 0xC6140000,
            0xDFFFFFFF, 0xE0000000, 0xEFFFFFFF, 0xF0000000, 0xFFFFFFFF,
        ]
        for v in boundary_u32:
            s_str = str(ipaddress.IPv4Address(v))
            for raw in (v, s_str):
                sa = ipaddress.IPv4Address(raw)
                ca = fip.IPv4Address(raw)
                self.assertEqual(str(ca), str(sa))
                self.assertEqual(int(ca), int(sa))
                self.assertEqual(repr(ca), repr(sa))
                self.assertEqual(ca.packed, sa.packed)
                self.assertEqual(hash(ca), hash(sa))
                self.assertEqual(ca.is_private, sa.is_private, msg=f"v4 is_private {s_str}")
                self.assertEqual(ca.is_global, sa.is_global, msg=f"v4 is_global {s_str}")
                self.assertEqual(ca.is_multicast, sa.is_multicast, msg=f"v4 is_multicast {s_str}")
                self.assertEqual(ca.is_loopback, sa.is_loopback, msg=f"v4 is_loopback {s_str}")
                self.assertEqual(ca.is_link_local, sa.is_link_local, msg=f"v4 is_link_local {s_str}")
                self.assertEqual(ca.is_reserved, sa.is_reserved, msg=f"v4 is_reserved {s_str}")
                self.assertEqual(ca.is_unspecified, sa.is_unspecified, msg=f"v4 is_unspecified {s_str}")

    def test_malformed_ipv4_and_weird_types(self) -> None:
        inputs: List[Any] = [
            "", ".", "...", "0.0.0", "0.0.0.0.0", "256.0.0.0", "0.256.0.0", "0.0.256.0", "0.0.0.256",
            "999.999.999.999", "00.0.0.0", "01.0.0.0", "1.02.3.4", "1.2.03.4", "1.2.3.04",
            "+1.2.3.4", "-1.2.3.4", "1.2.3.-4", " 1.2.3.4", "1.2.3.4 ", "1 .2.3.4",
            "1.2.3.4\n", "1.2.3.4\x00", "\x001.2.3.4", "1.2.\x00.4",
            "0x7f.0.0.1", "0177.0.0.1", "2130706433", "1.2.3.4/24", "1.2.3.4%eth0",
            "١.٢.٣.٤", "\ud800", "1.2.3.\ud800", "::1", "2001:db8::1",
            None, 1.5, [], {}, bytearray(4), b"\x00\x00\x00", b"\x00\x00\x00\x00\x00",
            True, False, -1, (1 << 32), (1 << 128), ipaddress.IPv6Address("::1"),
        ]
        for x in inputs:
            s_res = _capture(lambda x=x: ipaddress.IPv4Address(x))
            c_res = _capture(lambda x=x: fip.IPv4Address(x))
            self.assertEqual(c_res[0], s_res[0], msg=f"IPv4Address ok-mismatch for {x!r}")
            if c_res[0]:
                self.assertEqual(str(c_res[1]), str(s_res[1]), msg=f"IPv4Address str for {x!r}")
            else:
                self.assertIs(c_res[1], s_res[1], msg=f"IPv4Address exc for {x!r}")

            sd_res = _capture(lambda x=x: ipaddress.ip_address(x))
            cd_res = _capture(lambda x=x: fip.ip_address(x))
            self.assertEqual(cd_res[0], sd_res[0], msg=f"ip_address ok-mismatch for {x!r}")
            if cd_res[0]:
                self.assertEqual(str(cd_res[1]), str(sd_res[1]), msg=f"ip_address str for {x!r}")
                self.assertEqual(cd_res[1].version, sd_res[1].version)
            else:
                self.assertIs(cd_res[1], sd_res[1], msg=f"ip_address exc for {x!r}")

    def test_ipv4_cidr_boundary_matrix(self) -> None:
        specs: List[Tuple[Any, bool]] = [
            ("0.0.0.0/0", True), ("0.0.0.0/32", True), ("255.255.255.255/32", True),
            ("10.0.0.0/0", True), ("10.0.0.0/0", False), ("10.0.0.0/00", False),
            ("10.0.0.0/00008", True), ("0.0.0.0/000000", True),
            ("10.0.0.0/0.0.0.0", True), ("10.0.0.0/0.0.0.0", False),
            ("0.0.0.0/0.0.0.0", True), ("255.255.255.255/255.255.255.255", True),
            ("192.168.1.0/255.255.255.0", True), ("192.168.1.0/0.0.0.255", True),
            ("192.168.1.55/24", True), ("192.168.1.55/24", False),
            ("10.0.0.0/+8", True), ("10.0.0.0/-8", True), ("10.0.0.0/ 8", True),
            ("10.0.0.0/8 ", True), ("10.0.0.0/33", True), ("10.0.0.0/", True),
            ("10.0.0.0/255.0.255.0", True), ("10.0.0.0/1/2", True),
            ("10.0.0.0/24\x00", True), ("\ud800/24", True), ("10.0.0.0/\ud800", True),
            (("10.0.0.0",), True), ((), True), (("10.0.0.0", 8, 9), True),
            (("10.0.0.0", True), True), (("10.0.0.0", False), True), (("10.0.0.0", False), False),
            (("10.0.0.0", "00008"), True), (("10.0.0.0", "\ud800"), True),
            (True, True), (False, True),
            (ipaddress.IPv4Address("10.0.0.1"), True),
            (ipaddress.IPv4Network("10.0.0.0/8"), True),
            (ipaddress.IPv6Network("2001:db8::/32"), True),
        ]
        for spec, strict in specs:
            sn_res = _capture(lambda s=spec, st=strict: ipaddress.IPv4Network(s, strict=st))
            cn_res = _capture(lambda s=spec, st=strict: fip.IPv4Network(s, strict=st))
            self.assertEqual(cn_res[0], sn_res[0], msg=f"IPv4Network({spec!r}, strict={strict}) ok mismatch")
            if cn_res[0]:
                cn, sn = cn_res[1], sn_res[1]
                self.assertEqual(str(cn), str(sn))
                self.assertEqual(hash(cn), hash(sn))
                self.assertEqual(cn.is_private, sn.is_private, msg=f"is_private for {spec!r}")
                self.assertEqual(cn.is_global, sn.is_global, msg=f"is_global for {spec!r}")
                self.assertEqual(cn.with_netmask, sn.with_netmask)
                self.assertEqual(cn.with_hostmask, sn.with_hostmask)
            else:
                self.assertIs(cn_res[1], sn_res[1], msg=f"IPv4Network({spec!r}, strict={strict}) exc mismatch")

            sd_res = _capture(lambda s=spec, st=strict: ipaddress.ip_network(s, strict=st))
            cd_res = _capture(lambda s=spec, st=strict: fip.ip_network(s, strict=st))
            self.assertEqual(cd_res[0], sd_res[0], msg=f"ip_network({spec!r}, strict={strict}) ok mismatch")
            if cd_res[0]:
                self.assertEqual(str(cd_res[1]), str(sd_res[1]))
            else:
                self.assertIs(cd_res[1], sd_res[1], msg=f"ip_network({spec!r}, strict={strict}) exc mismatch")

        # Network is_private/is_global supernet/exception boundaries
        for cidr in ("0.0.0.0/0", "10.0.0.0/8", "10.0.0.0/7", "100.64.0.0/10", "100.0.0.0/9",
                     "192.0.0.0/24", "192.0.0.8/30", "192.0.0.9/32", "192.0.0.10/32"):
            sn = ipaddress.IPv4Network(cidr)
            cn = fip.IPv4Network(cidr)
            self.assertEqual(cn.is_private, sn.is_private, msg=f"v4 net is_private {cidr}")
            self.assertEqual(cn.is_global, sn.is_global, msg=f"v4 net is_global {cidr}")

        # Cross-version and invalid-type relations
        n4 = fip.IPv4Network("10.0.0.0/8")
        n6 = fip.IPv6Network("2001:db8::/32")
        self.assertFalse(n4.overlaps(n6))
        self.assertFalse(n4.overlaps(ipaddress.IPv6Network("2001:db8::/32")))
        self.assertTrue(n4.overlaps(ipaddress.IPv4Network("10.20.0.0/16")))
        self.assertIn(ipaddress.IPv4Address("10.0.0.1"), n4)
        self.assertNotIn(ipaddress.IPv6Address("::1"), n4)
        with self.assertRaises(TypeError):
            n4.overlaps("10.0.0.0/8")  # type: ignore[arg-type]
        with self.assertRaises(TypeError):
            n4.subnet_of(n6)  # type: ignore[arg-type]
        with self.assertRaises(TypeError):
            n4.supernet_of(n6)  # type: ignore[arg-type]

    def test_ipv4_summarize_collapse_and_requests_helpers_adversarial(self) -> None:
        # Full-space and single-IP summarize
        for a, b in [("0.0.0.0", "255.255.255.255"), ("255.255.255.255", "255.255.255.255"), ("10.0.0.1", "10.0.3.254")]:
            s_out = [str(n) for n in ipaddress.summarize_address_range(ipaddress.IPv4Address(a), ipaddress.IPv4Address(b))]
            c_out = [str(n) for n in fip.summarize_address_range(fip.IPv4Address(a), fip.IPv4Address(b))]
            self.assertEqual(c_out, s_out)
        with self.assertRaises(TypeError):
            list(fip.summarize_address_range("10.0.0.0", "10.0.0.1"))
        with self.assertRaises(ValueError):
            list(fip.summarize_address_range(fip.IPv4Address("10.0.0.5"), fip.IPv4Address("10.0.0.1")))

        # Collapse addresses including duplicates, supernets, and sibling chains
        nets = ["10.0.0.0/26", "10.0.0.64/26", "10.0.0.128/25", "10.0.1.0/24", "10.0.1.128/25", "192.168.0.0/16", "192.168.0.0/16"]
        self.assertEqual(
            [str(n) for n in fip.collapse_addresses([fip.IPv4Network(x) for x in nets])],
            [str(n) for n in ipaddress.collapse_addresses([ipaddress.IPv4Network(x) for x in nets])],
        )

        # Requests/urllib3 helpers on surrogates, NULs, overflow ints
        for bad in ("\ud800", "1.2.3.4\x00", "01.2.3.4", "192.168.1.256", None, 123):
            self.assertFalse(fip.is_ipv4_address(bad))
            self.assertFalse(fip.address_in_network(bad, "10.0.0.0/8"))
            self.assertFalse(fip.is_valid_cidr(bad))
        with self.assertRaises(ValueError):
            fip.dotted_netmask(1 << 100)
        with self.assertRaises(ValueError):
            fip.dotted_netmask("\ud800")
        with self.assertRaises(ipaddress.AddressValueError):
            fip.batch_is_private(["10.0.0.1", "\ud800"])
        self.assertEqual(fip.dotted_netmask("00024"), "255.255.255.0")


class TestAdversarialIPv6AndZoneIDDifferential(unittest.TestCase):
    def test_ipv6_rfc5952_embedded_v4_and_boundaries(self) -> None:
        valid_strs = [
            "::", "::1", "::ffff:0.0.0.0", "::ffff:255.255.255.255",
            "0:0:0:0:0:ffff:192.0.2.128", "2001:db8:0:0:0::192.0.2.1",
            "2001:db8:0:0:0:0:192.0.2.1", "2001:DB8::ABCD",
            "0000:0000:0000:0000:0000:0000:0000:0001",
            "2001:db8:0:1:0:1:0:1", "2001:0:0:1:0:0:0:1",
            "fe7f:ffff:ffff:ffff:ffff:ffff:ffff:ffff", "fe80::", "febf:ffff:ffff:ffff:ffff:ffff:ffff:ffff", "fec0::",
            "fbff:ffff:ffff:ffff:ffff:ffff:ffff:ffff", "fc00::", "fdff:ffff:ffff:ffff:ffff:ffff:ffff:ffff", "fe00::",
            "feff:ffff:ffff:ffff:ffff:ffff:ffff:ffff", "ff00::",
            "2001:0::1", "2001:0:0::1", "2001:20::", "2001:2f:ffff:ffff:ffff:ffff:ffff:ffff",
            "64:ff9b::", "64:ff9b:1::", "3fff::", "4000::",
        ]
        for s in valid_strs:
            sa = ipaddress.IPv6Address(s)
            ca = fip.IPv6Address(s)
            self.assertEqual(str(ca), str(sa))
            self.assertEqual(ca.compressed, sa.compressed)
            self.assertEqual(ca.exploded, sa.exploded)
            self.assertEqual(int(ca), int(sa))
            self.assertEqual(hash(ca), hash(sa))
            self.assertEqual(ca.is_private, sa.is_private, msg=f"v6 is_private {s}")
            self.assertEqual(ca.is_global, sa.is_global, msg=f"v6 is_global {s}")
            self.assertEqual(ca.is_reserved, sa.is_reserved, msg=f"v6 is_reserved {s}")
            self.assertEqual(ca.is_link_local, sa.is_link_local, msg=f"v6 is_link_local {s}")
            self.assertEqual(ca.is_site_local, sa.is_site_local, msg=f"v6 is_site_local {s}")
            self.assertEqual(ca.is_multicast, sa.is_multicast, msg=f"v6 is_multicast {s}")

        invalid_inputs: List[Any] = [
            "", ":", ":::", "::::", "1::2::3", "1:2:3:4:5:6:7::8",
            "2001:db8:0:0:0:0:0:192.0.2.1", "2001:db8:0:0:0:0::192.0.2.1",
            "1:2:3:4:5:6::192.0.2.1", "::ffff:192.0.2.256", "::ffff:01.0.2.1",
            "::1\x00", "::1 ", " ::1", "1.2.3.4", "2001:db8::١", "\ud800", "2001:db8::\ud800",
            "2001:db8::/32", None, 1.5, [], {}, -1, 1 << 128, b"\x00" * 15, b"\x00" * 17,
            bytearray(16), ipaddress.IPv4Address("10.0.0.1"),
        ]
        for x in invalid_inputs:
            self.assertEqual(
                _capture(lambda x=x: fip.IPv6Address(x)),
                _capture(lambda x=x: ipaddress.IPv6Address(x)),
                msg=f"IPv6Address invalid mismatch for {x!r}",
            )
            if isinstance(x, str):
                self.assertFalse(fip.is_ipv6_address(x), msg=f"is_ipv6_address False expected for {x!r}")

    def test_ipv6_zone_id_addresses_and_networks_differential(self) -> None:
        valid_scoped = [
            "fe80::1%eth0", "fe80::1%1", "fe80::1%en0.12-vlan",
            "2001:db8::1%zone_id_longer_than_45_characters_0123456789abcdef",
            "::1%lo0", "::ffff:192.0.2.1%eth0", "fe80::1%eth\x000", "fe80::1%ethé",
        ]
        for s in valid_scoped:
            sa = ipaddress.IPv6Address(s)
            ca = fip.IPv6Address(s)
            self.assertEqual(str(ca), str(sa))
            self.assertEqual(repr(ca), repr(sa))
            self.assertEqual(ca.scope_id, sa.scope_id)
            self.assertEqual(ca.compressed, sa.compressed)
            self.assertEqual(int(ca), int(sa))
            self.assertEqual(ca.packed, sa.packed)
            self.assertEqual(hash(ca), hash(sa))
            self.assertEqual(ca.is_link_local, sa.is_link_local)
            self.assertEqual(ca.is_private, sa.is_private)
            self.assertEqual(ca.is_global, sa.is_global)
            self.assertTrue(fip.is_ipv6_address(s))

            da = fip.ip_address(s)
            sda = ipaddress.ip_address(s)
            self.assertEqual(str(da), str(sda))
            self.assertEqual(da.scope_id, sda.scope_id)
            self.assertEqual(hash(da), hash(sda))

        # Verify scoped exploded returns canonical exploded + %scope_id
        self.assertEqual(
            fip.IPv6Address("fe80::1%eth0").exploded,
            "fe80:0000:0000:0000:0000:0000:0000:0001%eth0",
        )

        # Comparison & ordering parity across scoped and unscoped addresses
        pairs = [
            ("fe80::1%eth0", "fe80::1%eth0"),
            ("fe80::1%eth0", "fe80::1%eth1"),
            ("fe80::1%eth0", "fe80::1"),
            ("fe80::1%eth0", "fe80::2%eth0"),
            ("fe80::2%eth0", "fe80::1%eth1"),
        ]
        for s1, s2 in pairs:
            c1, c2 = fip.IPv6Address(s1), fip.IPv6Address(s2)
            p1, p2 = ipaddress.IPv6Address(s1), ipaddress.IPv6Address(s2)
            self.assertEqual(c1 == c2, p1 == p2, msg=f"eq {s1} vs {s2}")
            self.assertEqual(c1 != c2, p1 != p2, msg=f"ne {s1} vs {s2}")
            self.assertEqual(c1 < c2, p1 < p2, msg=f"lt {s1} vs {s2}")
            self.assertEqual(c1 <= c2, p1 <= p2, msg=f"le {s1} vs {s2}")
            self.assertEqual(c1 > c2, p1 > p2, msg=f"gt {s1} vs {s2}")
            self.assertEqual(c1 >= c2, p1 >= p2, msg=f"ge {s1} vs {s2}")
            # Cross-compare fast vs stdlib
            self.assertEqual(c1 == p2, p1 == p2)
            self.assertEqual(c1 < p2, p1 < p2)

        # Arithmetic on scoped and unscoped IPv6Address
        c_sc = fip.IPv6Address("fe80::1%eth0")
        p_sc = ipaddress.IPv6Address("fe80::1%eth0")
        self.assertEqual(str(c_sc + 1), str(p_sc + 1))
        self.assertIsNone((c_sc + 1).scope_id)
        self.assertEqual(str(c_sc - 1), str(p_sc - 1))
        self.assertEqual(str(fip.IPv6Address("::") + (1 << 100)), str(ipaddress.IPv6Address("::") + (1 << 100)))
        with self.assertRaises(TypeError):
            _ = 1 + c_sc  # type: ignore[operator]
        with self.assertRaises(TypeError):
            _ = c_sc - fip.IPv6Address("::1")  # type: ignore[operator]
        with self.assertRaises(ipaddress.AddressValueError):
            _ = fip.IPv6Address("ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff") + 1
        with self.assertRaises(ipaddress.AddressValueError):
            _ = fip.IPv6Address("::") - 1

        # Invalid zone IDs
        invalid_scoped = [
            "fe80::1%", "%eth0", "fe80::1%eth0%eth1", "fe80::1%eth0/64",
            "fe80::1%eth\x000%extra", "fe80::1%\x00%a", "fe80::1%%",
        ]
        for bad in invalid_scoped:
            self.assertEqual(
                _capture(lambda b=bad: fip.IPv6Address(b)),
                _capture(lambda b=bad: ipaddress.IPv6Address(b)),
                msg=f"IPv6Address invalid zone mismatch for {bad!r}",
            )
            self.assertEqual(
                _capture(lambda b=bad: fip.ip_address(b)),
                _capture(lambda b=bad: ipaddress.ip_address(b)),
                msg=f"ip_address invalid zone mismatch for {bad!r}",
            )
            self.assertFalse(fip.is_ipv6_address(bad), msg=f"is_ipv6_address False expected for {bad!r}")

        # Scoped IPv6Network strict=True and strict=False
        for spec, strict in [
            ("fe80::%eth0/64", True),
            ("fe80::1%eth0", True),
            ("fe80::1%eth0/64", True),
            ("fe80::1%eth0/64", False),
            ("fe80::%ethé/64", True),
            ("fe80::%eth0/64/32", True),
        ]:
            sn_res = _capture(lambda s=spec, st=strict: ipaddress.IPv6Network(s, strict=st))
            cn_res = _capture(lambda s=spec, st=strict: fip.IPv6Network(s, strict=st))
            self.assertEqual(cn_res[0], sn_res[0], msg=f"IPv6Network({spec!r}, strict={strict})")
            if cn_res[0]:
                cn, sn = cn_res[1], sn_res[1]
                self.assertEqual(str(cn), str(sn))
                self.assertEqual(repr(cn), repr(sn))
                self.assertEqual(hash(cn), hash(sn))
                self.assertEqual(cn.network_address.scope_id, sn.network_address.scope_id)
                self.assertEqual(cn.with_netmask, sn.with_netmask)
                self.assertEqual(cn.with_hostmask, sn.with_hostmask)
            else:
                self.assertIs(cn_res[1], sn_res[1])

        net_scoped = fip.IPv6Network("fe80::%eth0/64")
        net_unscoped = fip.IPv6Network("fe80::/64")
        self.assertNotEqual(net_scoped, net_unscoped)
        self.assertEqual(hash(net_scoped), hash(net_unscoped))
        self.assertIn(fip.IPv6Address("fe80::1%eth0"), net_scoped)
        self.assertIn(fip.IPv6Address("fe80::1%eth1"), net_scoped)
        self.assertIn(fip.IPv6Address("fe80::1%eth0"), net_unscoped)

    def test_ipv6_cidr_matrix_summarize_and_collapse(self) -> None:
        specs: List[Tuple[Any, bool]] = [
            ("::/0", True), ("::/128", True), ("ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff/128", True),
            ("2001:db8::/000032", True), ("2001:db8::/0000", False),
            ("2001:db8::1/64", True), ("2001:db8::1/64", False),
            ("2001:db8::/ffff:ffff::", True), ("2001:db8::/129", True), ("2001:db8::/abc", True),
            (("2001:db8::",), True), ((), True), (("2001:db8::", 32, 64), True),
            (("2001:db8::", "00032"), True), (("2001:db8::", True), True),
            (True, True), (False, True),
            (ipaddress.IPv6Address("2001:db8::1"), True),
            (ipaddress.IPv6Network("2001:db8::/32"), True),
            (ipaddress.IPv4Network("10.0.0.0/8"), True),
            ("\ud800/32", True), ("2001:db8::/\ud800", True),
        ]
        for spec, strict in specs:
            sn_res = _capture(lambda s=spec, st=strict: ipaddress.IPv6Network(s, strict=st))
            cn_res = _capture(lambda s=spec, st=strict: fip.IPv6Network(s, strict=st))
            self.assertEqual(cn_res[0], sn_res[0], msg=f"IPv6Network({spec!r}, strict={strict})")
            if cn_res[0]:
                cn, sn = cn_res[1], sn_res[1]
                self.assertEqual(str(cn), str(sn))
                self.assertEqual(hash(cn), hash(sn))
                self.assertEqual(cn.is_private, sn.is_private, msg=f"v6 net is_private {spec!r}")
                self.assertEqual(cn.is_global, sn.is_global, msg=f"v6 net is_global {spec!r}")
            else:
                self.assertIs(cn_res[1], sn_res[1], msg=f"IPv6Network({spec!r}, strict={strict}) exc")

            sd_res = _capture(lambda s=spec, st=strict: ipaddress.ip_network(s, strict=st))
            cd_res = _capture(lambda s=spec, st=strict: fip.ip_network(s, strict=st))
            self.assertEqual(cd_res[0], sd_res[0], msg=f"ip_network({spec!r}, strict={strict})")
            if cd_res[0]:
                self.assertEqual(str(cd_res[1]), str(sd_res[1]))
            else:
                self.assertIs(cd_res[1], sd_res[1])

        for cidr in ("::/0", "::ffff:0:0/96", "::ffff:8.8.8.0/120", "2001:db8::/32", "2001::/23",
                     "2001:1::/32", "fc00::/7", "fc00::/6", "64:ff9b::/96", "64:ff9b:1::/48"):
            self.assertEqual(
                fip.IPv6Network(cidr).is_private,
                ipaddress.IPv6Network(cidr).is_private,
                msg=f"v6 net is_private {cidr}",
            )
            self.assertEqual(
                fip.IPv6Network(cidr).is_global,
                ipaddress.IPv6Network(cidr).is_global,
                msg=f"v6 net is_global {cidr}",
            )

        n6 = fip.IPv6Network("2001:db8::/32")
        n4 = fip.IPv4Network("10.0.0.0/8")
        self.assertFalse(n6.overlaps(n4))
        self.assertFalse(n6.overlaps(ipaddress.IPv4Network("10.0.0.0/8")))
        self.assertTrue(n6.overlaps(ipaddress.IPv6Network("2001:db8:1::/48")))
        self.assertIn(ipaddress.IPv6Address("2001:db8::1"), n6)
        self.assertNotIn(ipaddress.IPv4Address("10.0.0.1"), n6)
        with self.assertRaises(TypeError):
            n6.overlaps("2001:db8::/32")  # type: ignore[arg-type]
        with self.assertRaises(TypeError):
            n6.subnet_of(n4)  # type: ignore[arg-type]
        with self.assertRaises(TypeError):
            n6.supernet_of(n4)  # type: ignore[arg-type]

        # Dual-stack IPv6 summarize & collapse across 64-bit word boundaries
        ranges = [
            ("::", "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff"),
            ("::", "::"),
            ("ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff", "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff"),
            ("2001:db8::1", "2001:db8:0:2::5"),
            ("2001:db8:ffff:ffff:ffff:ffff:ffff:fffe", "2001:db9::3"),
        ]
        for a, b in ranges:
            self.assertEqual(
                [str(n) for n in fip.summarize_address_range(fip.IPv6Address(a), fip.IPv6Address(b))],
                [str(n) for n in ipaddress.summarize_address_range(ipaddress.IPv6Address(a), ipaddress.IPv6Address(b))],
                msg=f"v6 summarize {a}..{b}",
            )
        with self.assertRaises(TypeError):
            list(fip.summarize_address_range(fip.IPv4Address("10.0.0.1"), fip.IPv6Address("::1")))

        v6_nets = [
            "2001:db8::/33", "2001:db8:8000::/33",
            "2001:db9:0:0::/65", "2001:db9:0:0:8000::/65", "2001:db9:0:1::/64",
            "::/1", "8000::/1",
        ]
        self.assertEqual(
            [str(n) for n in fip.collapse_addresses([fip.IPv6Network(x) for x in v6_nets])],
            [str(n) for n in ipaddress.collapse_addresses([ipaddress.IPv6Network(x) for x in v6_nets])],
        )
        self.assertEqual(list(fip.collapse_addresses([])), [])
        with self.assertRaises(TypeError):
            list(fip.collapse_addresses([fip.IPv4Network("10.0.0.0/8"), fip.IPv6Network("2001:db8::/32")]))


class TestSeededFuzzAndLPMDifferential(unittest.TestCase):
    def test_seeded_string_mutation_fuzz_vs_stdlib(self) -> None:
        rng = random.Random(20261207)
        alphabet = "0123456789abcdefABCDEF.:/%+- \t\x00gGzZ_"
        seeds_v4 = ["10.0.0.1", "192.168.1.0/24", "0.0.0.0/0", "255.255.255.255/32"]
        seeds_v6 = ["::1", "2001:db8::1", "fe80::1%eth0", "2001:db8::/32", "::ffff:192.0.2.1"]

        for _ in range(1200):
            base = rng.choice(seeds_v4 if rng.random() < 0.45 else seeds_v6)
            chars = list(base)
            for _ in range(rng.randint(1, 3)):
                op = rng.randrange(4)
                if op == 0 and chars:
                    chars[rng.randrange(len(chars))] = rng.choice(alphabet)
                elif op == 1:
                    chars.insert(rng.randrange(len(chars) + 1), rng.choice(alphabet))
                elif op == 2 and chars:
                    chars.pop(rng.randrange(len(chars)))
                elif op == 3:
                    chars.append(rng.choice(["/0", "/32", "/64", "/128", "/129", "%eth0", "%", "::", ".."]))
            mut = "".join(chars)

            self.assertEqual(
                _capture(lambda s=mut: fip.ip_address(s))[0],
                _capture(lambda s=mut: ipaddress.ip_address(s))[0],
                msg=f"fuzz ip_address ok mismatch: {mut!r}",
            )
            self.assertEqual(
                _capture(lambda s=mut: fip.ip_network(s, strict=False))[0],
                _capture(lambda s=mut: ipaddress.ip_network(s, strict=False))[0],
                msg=f"fuzz ip_network(strict=False) ok mismatch: {mut!r}",
            )

    def test_lpm_exhaustive_edge_cases_v4_and_v6(self) -> None:
        # IPv4 all prefix lengths 0..32 + duplicate tiebreak + strict=False
        v4_rules = [("0.0.0.0/0", "p0")]
        anchor4 = 0x0A141E28  # 10.20.30.40
        for p in range(1, 33):
            mask = (0xFFFFFFFF << (32 - p)) & 0xFFFFFFFF
            v4_rules.append((f"{ipaddress.IPv4Address(anchor4 & mask)}/{p}", f"p{p}"))
        v4_rules.append(("10.20.30.40/32", "p32_dup"))
        tbl4 = fip.IPv4PrefixTable.from_items(v4_rules)
        for flip in range(32):
            ip_s = str(ipaddress.IPv4Address(anchor4 ^ (1 << flip)))
            exp_p = 31 - flip
            self.assertEqual(tbl4.lookup(ip_s), f"p{exp_p}")
        self.assertEqual(tbl4.lookup("10.20.30.40"), "p32")

        # IPv4 non-strict, coarse-only, fine-only
        self.assertEqual(fip.IPv4PrefixTable.from_items([("10.1.2.3/16", "ok")], strict=False).lookup("10.1.9.9"), "ok")
        self.assertEqual(fip.IPv4PrefixTable(["10.0.0.0/8"]).lookup("10.1.2.3"), "10.0.0.0/8")
        self.assertEqual(fip.IPv4PrefixTable(["10.1.2.0/24"]).lookup("10.1.2.9"), "10.1.2.0/24")

        # IPv6 all fine levels across 17..128 chain + DIR-16 /16 boundary + scoped queries
        v6_rules = [("::/0", "v0"), ("fe80::/10", "ll"), ("fe80::/16", "ll16")]
        anchor6 = 0x20010DB8123456789ABCDEF012345678
        for p in [1, 16, 17, 31, 32, 33, 63, 64, 65, 95, 96, 127, 128]:
            mask = ((1 << 128) - 1) ^ ((1 << (128 - p)) - 1)
            v6_rules.append((f"{ipaddress.IPv6Address(anchor6 & mask)}/{p}", f"v{p}"))
        v6_rules.append((f"{ipaddress.IPv6Address(anchor6)}/128", "v128_dup"))
        tbl6 = fip.IPv6PrefixTable.from_items(v6_rules)

        ref6 = [(ipaddress.IPv6Network(c), v) for c, v in v6_rules]
        for flip in [0, 1, 31, 32, 63, 64, 95, 96, 111, 112, 127]:
            q = str(ipaddress.IPv6Address(anchor6 ^ (1 << flip)))
            a = ipaddress.IPv6Address(q)
            best = None
            for net, val in ref6:
                if a in net and (best is None or net.prefixlen > best[0]):
                    best = (net.prefixlen, val)
            assert best is not None
            self.assertEqual(tbl6.lookup(q), best[1])

        self.assertEqual(tbl6.lookup(str(ipaddress.IPv6Address(anchor6))), "v128")
        self.assertEqual(tbl6.lookup("fe80::1%eth0"), "ll16")
        with self.assertRaises(ipaddress.AddressValueError):
            tbl6.lookup("fe80::1%")
        with self.assertRaises(ipaddress.AddressValueError):
            tbl6.lookup("fe80::1%a%b")
        self.assertEqual(tbl6.batch_lookup_indices(["fe80::1%eth0", "fe80::1%", "2001:db8::1"], ignore_invalid=True), [2, -1, 8])


class TestRefcountLeaksGCAndReentrancy(unittest.TestCase):
    def test_prefix_table_per_object_refcount_and_cyclic_gc(self) -> None:
        sentinel4 = object()
        sentinel6 = object()
        base4 = sys.getrefcount(sentinel4)
        base6 = sys.getrefcount(sentinel6)

        t4 = fip.IPv4PrefixTable({"10.0.0.0/8": sentinel4, "10.1.0.0/16": sentinel4})
        t6 = fip.IPv6PrefixTable({"2001:db8::/32": sentinel6, "2001:db8:1::/48": sentinel6})
        self.assertEqual(sys.getrefcount(sentinel4), base4 + 2)
        self.assertEqual(sys.getrefcount(sentinel6), base6 + 2)

        for _ in range(50):
            r4 = t4.lookup("10.1.2.3")
            r4m = t4.lookup("8.8.8.8", sentinel4)
            r4b = t4.batch_lookup(["10.1.2.3", "8.8.8.8"], sentinel4)
            r6 = t6.lookup("2001:db8:1::1%eth0")
            r6m = t6.lookup("2606:4700::1", sentinel6)
            r6b = t6.batch_lookup(["2001:db8:1::1", "2606:4700::1"], sentinel6)
            del r4, r4m, r4b, r6, r6m, r6b
            with self.assertRaises(KeyError):
                _ = t4["8.8.8.8"]
            with self.assertRaises(KeyError):
                _ = t6["2606:4700::1"]
            with self.assertRaises(ipaddress.AddressValueError):
                t4.lookup("bad")
            with self.assertRaises(ipaddress.AddressValueError):
                t6.lookup("fe80::1%")

        # Re-init and failing re-init must not leak references
        t4.__init__({"192.168.0.0/16": sentinel4})
        t6.__init__({"fc00::/7": sentinel6})
        self.assertEqual(sys.getrefcount(sentinel4), base4 + 1)
        self.assertEqual(sys.getrefcount(sentinel6), base6 + 1)
        with self.assertRaises(ValueError):
            t4.__init__([("bad", sentinel4)])  # type: ignore[list-item]
        with self.assertRaises(ipaddress.AddressValueError):
            t6.__init__({"bad": sentinel6})

        del t4, t6
        gc.collect()
        self.assertEqual(sys.getrefcount(sentinel4), base4)
        self.assertEqual(sys.getrefcount(sentinel6), base6)

        # Cyclic GC reclamation test for both IPv4PrefixTable and IPv6PrefixTable
        cyc4: List[Any] = []
        tbl_c4 = fip.IPv4PrefixTable({"10.0.0.0/8": cyc4})
        cyc4.append(tbl_c4)
        w4 = weakref.ref(tbl_c4)

        cyc6: List[Any] = []
        tbl_c6 = fip.IPv6PrefixTable({"2001:db8::/32": cyc6})
        cyc6.append(tbl_c6)
        w6 = weakref.ref(tbl_c6)

        del cyc4, tbl_c4, cyc6, tbl_c6
        gc.collect()
        self.assertIsNone(w4(), "IPv4PrefixTable reference cycle was not reclaimed by GC")
        self.assertIsNone(w6(), "IPv6PrefixTable reference cycle was not reclaimed by GC")

    def test_reentrant_del_during_prefix_table_dealloc(self) -> None:
        triggered: List[str] = []

        class ReentrantHolder:
            def __init__(self, tbl_ref: List[Any], label: str) -> None:
                self.tbl_ref = tbl_ref
                self.label = label

            def __del__(self) -> None:
                # Attempt to re-inspect or clear while parent table is clearing
                triggered.append(self.label)
                if self.tbl_ref:
                    t = self.tbl_ref[0]
                    _ = len(t)

        holder4: List[Any] = []
        t4 = fip.IPv4PrefixTable({"10.0.0.0/8": ReentrantHolder(holder4, "v4")})
        holder4.append(t4)
        holder4.clear()
        del t4

        holder6: List[Any] = []
        t6 = fip.IPv6PrefixTable({"2001:db8::/32": ReentrantHolder(holder6, "v6")})
        holder6.append(t6)
        holder6.clear()
        del t6

        gc.collect()
        self.assertEqual(triggered, ["v4", "v6"])

    def test_tracemalloc_and_total_refcount_stability(self) -> None:
        t4 = fip.IPv4PrefixTable({"0.0.0.0/0": "d", "10.0.0.0/8": "a", "10.1.2.0/24": "b"})
        t6 = fip.IPv6PrefixTable({"::/0": "d", "2001:db8::/32": "a", "2001:db8:1::/48": "b"})

        def exercise_once() -> None:
            a4 = fip.IPv4Address("10.1.2.3")
            _ = str(a4), repr(a4), hash(a4), a4.packed, a4.is_private, a4.is_global
            _ = a4 + 1, a4 - 1
            n4 = fip.IPv4Network("10.1.0.0/16")
            _ = str(n4), repr(n4), hash(n4), n4.with_netmask, n4.is_private, a4 in n4

            a6 = fip.IPv6Address("fe80::1%eth0")
            _ = str(a6), repr(a6), hash(a6), a6.scope_id, a6.packed, a6.exploded, a6 + 1
            a6b = fip.IPv6Address("fe80::1%eth1")
            _ = (a6 == a6b), (a6 < a6b), (a6 > a6b)
            n6 = fip.IPv6Network("fe80::%eth0/64")
            _ = str(n6), repr(n6), hash(n6), n6.network_address, n6.with_netmask, n6.with_hostmask, a6 in n6

            _ = fip.ip_address("2001:db8::1%en0")
            _ = fip.ip_network("fe80::1%eth0/64", strict=False)
            _ = list(fip.summarize_address_range(fip.IPv6Address("2001:db8::"), fip.IPv6Address("2001:db8::ff")))
            _ = list(fip.collapse_addresses([fip.IPv6Network("2001:db8::/33"), fip.IPv6Network("2001:db8:8000::/33")]))
            _ = t4.lookup("10.1.2.3"), t6.lookup("2001:db8:1::5%eth0")
            _ = fip.lpm_batch(["10.0.0.0/8"], ["10.1.2.3", "bad"])
            for fn in (
                lambda: fip.IPv4Address("\ud800"),
                lambda: fip.IPv6Address("fe80::1%"),
                lambda: fip.IPv6Network("fe80::1%eth0/64"),
                lambda: fip.ip_network("not-a-net"),
                lambda: fip.address_in_network("\ud800", "10.0.0.0/8"),
            ):
                try:
                    fn()
                except Exception:
                    pass

        # Warmup caches & freelists
        for _ in range(200):
            exercise_once()
        gc.collect()

        tracemalloc.start()
        snap_before = tracemalloc.take_snapshot()
        ref_before = sys.gettotalrefcount() if hasattr(sys, "gettotalrefcount") else None  # type: ignore[attr-defined]

        for _ in range(3000):
            exercise_once()
        gc.collect()

        ref_after = sys.gettotalrefcount() if hasattr(sys, "gettotalrefcount") else None  # type: ignore[attr-defined]
        snap_after = tracemalloc.take_snapshot()
        tracemalloc.stop()

        if ref_before is not None and ref_after is not None:
            self.assertEqual(ref_after - ref_before, 0, msg="Global total refcount leaked")

        diffs = snap_after.compare_to(snap_before, "lineno")
        net_delta = sum(d.size_diff for d in diffs)
        # Allow tiny CPython internal freelist/frame jitter (< 32 KB over 3,000 full cycles)
        self.assertLess(net_delta, 32 * 1024, msg=f"tracemalloc net_delta={net_delta} bytes too high")


if __name__ == "__main__":
    unittest.main()
