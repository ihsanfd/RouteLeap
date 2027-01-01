# SPDX-License-Identifier: AGPL-3.0-only
"""Controlled local resolver outcomes. No machine DNS changes or external requests."""
import unittest
from unittest.mock import patch

import dns.flags
import dns.message
import dns.rcode
import dns.rrset

from routeleap import dnsproxy as proxy, resolver

HOST = "one.routeleap.net"
OTHER = "two.routeleap.net"
STUB = "127.0.0.53"
V4 = "1.1.1.1"
V6 = "2606:4700:4700::1111"


def answer(query, address=None, code=dns.rcode.NOERROR):
    reply = dns.message.make_response(query)
    reply.set_rcode(code)
    if address:
        q = query.question[0]
        reply.answer.append(dns.rrset.from_text(q.name, 60, q.rdclass, q.rdtype, address))
    return reply.to_wire()


class StubTests(unittest.TestCase):
    def setUp(self):
        self.p = proxy.DNSProxy(1000)
        self.addCleanup(self.p.close)
        self.p.dual_stack = True
        self.p.reconfigure([], [], True)
        self.enterContext(patch("routeleap.monitor.resolver_scope", return_value=((), ())))
        resolver.configure(False, [], [])
        self.addCleanup(resolver.configure, False, [], [])
        self.external = self.enterContext(patch.object(resolver, "_post", side_effect=AssertionError))
        self.local = self.enterContext(patch.object(proxy, "_upstream"))

    def query(self, q, stub=STUB, tcp=False):
        return dns.message.from_wire(self.p._resolve(stub, q.to_wire(), tcp))

    def test_one_tcp_retry_on_original_stub_for_either_family(self):
        for typ, ip in (("A", V4), ("AAAA", V6)):
            for stub in proxy._STUBS:
                q = dns.message.make_query(HOST, typ)
                for failure in (TimeoutError(), answer(q, code=dns.rcode.SERVFAIL)):
                    self.local.reset_mock()
                    self.local.side_effect = [failure, answer(q, ip)]
                    self.assertEqual(self.query(q, stub).answer[0][0].address, ip)
                    self.assertEqual([call.args for call in self.local.call_args_list],
                                     [(stub, q.to_wire(), False), (stub, q.to_wire(), True)])
                    self.assertEqual(self.p.drain()[0][1], (ip,))

    def test_valid_negative_refusal_and_truncation_are_final(self):
        for typ in ("A", "AAAA", "TXT", "HTTPS"):
            q = dns.message.make_query(HOST, typ)
            for code in (dns.rcode.NOERROR, dns.rcode.REFUSED, dns.rcode.NXDOMAIN):
                self.local.reset_mock()
                self.local.return_value = answer(q, code=code)
                self.assertEqual(self.query(q).rcode(), code)
                self.local.assert_called_once()
            truncated = dns.message.make_response(q)
            truncated.flags |= dns.flags.TC
            self.local.return_value = truncated.to_wire()
            self.local.reset_mock()
            self.assertTrue(self.query(q).flags & dns.flags.TC)
            self.local.assert_called_once()
        self.assertFalse(self.p.drain())

    def test_udp_budget_preserved_after_large_tcp_reply(self):
        q = dns.message.make_query(HOST, "TXT")
        large = dns.message.make_response(q)
        large.answer.append(dns.rrset.from_text(q.question[0].name, 42, "IN", "TXT",
                                                "a" * 240, "b" * 240, "c" * 240))
        self.local.side_effect = [TimeoutError(), large.to_wire()]
        result = self.query(q)
        self.assertTrue(result.flags & dns.flags.TC)
        self.assertLessEqual(len(result.to_wire()), 512)
        self.assertTrue(q.is_response(result))
        self.assertFalse(self.p.drain())

    def test_tcp_retry_shares_original_deadline(self):
        q = dns.message.make_query(HOST, "A")
        with patch.object(proxy.time, "monotonic", return_value=10) as clock:
            def delayed(*args, **kwargs):
                if not kwargs:
                    clock.return_value += 1.9
                    raise TimeoutError()
                self.assertEqual(kwargs["deadline"], 10 + proxy._STUB_BUDGET)
                clock.return_value = kwargs["deadline"] + .01
                return answer(q, V4)
            self.local.side_effect = delayed
            self.assertEqual(self.query(q, tcp=True).rcode(), dns.rcode.SERVFAIL)
            self.assertEqual(self.local.call_count, 2)
        self.assertFalse(self.p.drain())

    def test_no_retry_after_network_change_or_wrong_response(self):
        q = dns.message.make_query(HOST, "A")
        def changed(*_):
            self.p.invalidate()
            raise TimeoutError()
        self.local.side_effect = changed
        self.assertEqual(self.query(q).rcode(), dns.rcode.SERVFAIL)
        self.local.assert_called_once()
        wrong = dns.message.make_query(OTHER, "A", id=q.id)
        self.local.side_effect = [answer(wrong, V4)]
        self.assertEqual(self.query(q).rcode(), dns.rcode.SERVFAIL)
        self.assertFalse(self.p.drain())

    def test_hidden_aaaa_is_not_learned(self):
        resolver.configure(False, [dict(target=HOST, mode="tunnel")], [], prefer_ipv4=True)
        a = dns.message.make_query(HOST, "A")
        aaaa = dns.message.make_query(HOST, "AAAA")
        self.local.side_effect = [answer(a, V4), answer(aaaa, V6)]
        self.assertTrue(self.query(a).answer)
        self.assertFalse(self.query(aaaa).answer)
        self.assertEqual(self.p.drain()[0][1], (V4,))

    def test_unrelated_edit_does_not_drop_inflight_and_queued_observations(self):
        q = dns.message.make_query(HOST, "A")
        r = dns.message.make_query(OTHER, "AAAA")
        direct = dict(target=OTHER, mode="direct")
        self.local.return_value = answer(r, V6)
        self.query(r)
        def edit(*_):
            self.p.reconfigure([direct], [], True)
            return answer(q, V4)
        self.local.side_effect = edit
        self.assertEqual(self.query(q).answer[0][0].address, V4)
        self.p.reconfigure([], [], True)
        self.assertEqual([(h, ips) for h, ips, ttl in self.p.drain()], [(HOST, (V4,))])

    def test_reverted_ancestor_edit_cannot_restore_old_work(self):
        q = dns.message.make_query(HOST, "AAAA")
        def edit(*_):
            self.p.reconfigure([dict(target="routeleap.net", mode="direct")], [], True)
            self.p.reconfigure([], [], True)
            return answer(q, V6)
        self.local.side_effect = edit
        self.assertEqual(self.query(q).rcode(), dns.rcode.SERVFAIL)
        self.assertFalse(self.p.drain())

    def test_revision_history_is_bounded_and_reset_invalidates_everything(self):
        old = self.p._epoch
        with patch.object(proxy, "_MAX_CHANGES", 2):
            for index in range(3):
                self.p.reconfigure([dict(target=f"other{index}.org", mode="auto")], [], True)
        self.assertFalse(self.p._current(HOST, old))
        old = self.p._epoch
        self.p.reconfigure([], [], True, reset=True)
        self.assertFalse(self.p._current(HOST, old))
