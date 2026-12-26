# SPDX-License-Identifier: AGPL-3.0-only
import unittest
from unittest.mock import patch
import dns.message
import dns.rrset
from routeleap import dnsproxy as proxy


def query(name="www.shop.org", typ="A"):
    return dns.message.make_query(name, typ, use_edns=True, want_dnssec=True)


def a(name, *addresses, ttl=60):
    return dns.rrset.from_text(name + ".", ttl, "IN", "A", *addresses)


def cname(name, target):
    return dns.rrset.from_text(name + ".", 27, "IN", "CNAME", target + ".")


class ProxyTests(unittest.TestCase):
    def setUp(self):
        self.p = proxy.DNSProxy(1000, True, True)
        self.addCleanup(self.p.close)

    def answer(self, q, reply):
        wire, result = q.to_wire(), reply.to_wire()
        with patch.object(proxy, "_upstream", return_value=result) as send:
            response = self.p._resolve("127.0.0.54", wire, False)
            send.assert_called_once_with("127.0.0.54", wire, False)
        self.assertEqual(response, result)

    def test_cname_and_unrelated_addresses(self):
        q = query("WwW.Shop.OrG")
        r = dns.message.make_response(q)
        r.answer.extend([a("edge.cdn.org", "1.1.1.1"), cname("www.shop.org", "edge.cdn.org"),
                         a("other.org", "2.2.2.2")])
        r.additional.append(a("glue.org", "3.3.3.3"))
        self.answer(q, r)
        self.assertEqual(self.p.drain(), [("www.shop.org", ("1.1.1.1",), 27)])
        self.assertEqual(self.p.drain(), [])

    def test_no_untrusted_observation(self):
        q = query()
        for ip in ("192.0.2.4", "192.0.0.9", "192.88.99.17", "224.1.1.1", "10.0.0.1",
                   "100.64.1.1", "127.0.0.53", "0.0.0.0", "169.254.3.1"):
            r = dns.message.make_response(q)
            r.answer.append(a("www.shop.org", ip, "1.1.1.1"))
            self.answer(q, r)
            self.assertEqual(self.p.drain(), [])
        for records in ([a("ignored.org", "1.1.1.1")], [a("www.shop.org", "1.1.1.1", ttl=0)],
                        [cname("www.shop.org", "www.shop.org")],
                        [cname("www.shop.org", "gov.tr"), a("gov.tr", "1.1.1.1")]):
            r = dns.message.make_response(q)
            r.answer.extend(records)
            self.answer(q, r)
            self.assertEqual(self.p.drain(), [])
        r = dns.message.make_response(q)
        r.answer.append(a("www.shop.org", "1.1.1.1"))
        r.flags |= dns.flags.TC
        self.answer(q, r)
        self.assertFalse(self.p.drain())

    def test_no_upstream_when_blocked(self):
        with patch.object(proxy, "_upstream") as send:
            for typ in ("A", "AAAA", "HTTPS"):
                q = query("a.doubleclick.net", typ)
                r = dns.message.from_wire(self.p._resolve("127.0.0.53", q.to_wire(), True))
                self.assertTrue(q.is_response(r))
                self.assertEqual(r.rcode(), dns.rcode.NXDOMAIN)
                self.assertFalse(r.flags & dns.flags.AD)
            send.assert_not_called()
        self.assertEqual(self.p.status()["blocked"], 3)
        with self.assertRaises(ValueError):
            self.p.update(False, False, "allow **")
        self.assertTrue(self.p.filters.blocked("doubleclick.net"))

    def test_failures(self):
        q = query()
        r = dns.message.make_response(q)
        r.id ^= 1
        for opts in ({"side_effect": TimeoutError()}, {"return_value": b"bad"},
                     {"return_value": r.to_wire()}):
            with patch.object(proxy, "_upstream", **opts):
                response = dns.message.from_wire(self.p._resolve("127.0.0.53", q.to_wire(), False))
                self.assertEqual(response.rcode(), dns.rcode.SERVFAIL)
                self.assertFalse(self.p.drain())

    def test_bound_expiry_and_policy_change(self):
        with patch.object(proxy, "_MAX_OBS", 1), patch.object(proxy.time, "monotonic", return_value=10):
            for name in ("a.org", "b.org"):
                q = query(name)
                r = dns.message.make_response(q)
                r.answer.append(a(name, "8.8.8.8", ttl=900))
                self.answer(q, r)
            self.assertEqual(self.p.drain(), [("b.org", ("8.8.8.8",), 300)])
            self.answer(q, r)
        with patch.object(proxy.time, "monotonic", return_value=310):
            self.assertEqual(self.p.drain(), [])
        self.answer(q, r)
        self.p.update(True, False, "b.org")
        self.assertEqual(self.p.drain(), [])

    def test_unprivileged_upstream_only(self):
        for uid in (0, -1, True, 2**32 - 1, "9"):
            with self.assertRaises(ValueError):
                proxy.DNSProxy(uid)
