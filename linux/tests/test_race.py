# SPDX-License-Identifier: AGPL-3.0-only
"""Deterministic network and clock fixtures. No real network requests."""
import errno
import ipaddress
import socket
import ssl
import threading
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

import dns.flags
import dns.message
import dns.rrset

from routeleap import dnsproxy, doctor, engine, race, resolver


NAME = "first.routeleap.net"
A, B, C, D = "1.1.1.1", "8.8.8.8", "9.9.9.9", "8.8.4.4"
V, W = "2606:4700:4700::1111", "2001:4860:4860::8888"


class RaceTests(unittest.TestCase):
    def setUp(self):
        self.now = 0
        self.run = []
        self.cancel = threading.Event()
        self.active = {}
        self.max_active = 0
        self.ready = {B}
        self.context = Mock()
        self.context.wrap_socket.side_effect = self.wrap
        self.enterContext(patch.object(race.socket, "socket", side_effect=self.sock))
        selector = self.enterContext(patch.object(race.selectors, "DefaultSelector"))
        selected = selector.return_value.__enter__.return_value
        selected.select.side_effect = self.select
        selected.register.side_effect = self.register
        selected.unregister.side_effect = lambda s: self.active.pop(s)

    def sock(self, family, kind):
        s = Mock(family=family)
        s.getsockopt.return_value = 0
        s.connect_ex.return_value = errno.EINPROGRESS
        self.run.append((s, self.now))
        return s

    def wrap(self, s, *, server_hostname, do_handshake_on_connect):
        self.assertEqual(server_hostname, NAME)
        self.assertFalse(do_handshake_on_connect)
        return s

    def select(self, delay):
        self.assertGreaterEqual(delay, 0)
        for ip in self.active.values():
            if ip in self.ready:
                return [(SimpleNamespace(data=ip), 2)]
        self.now += delay
        return []

    def register(self, s, _, ip):
        self.active[s] = ip
        self.max_active = max(self.max_active, len(self.active))

    def request(self, peers=(A, B), end=1):
        winner = race.first(NAME, peers, self.context, engine.DIRECT_MARK,
                            end, self.cancel, lambda: self.now)
        for sock, _ in self.run:
            sock.close.assert_called_once()
            sock.setsockopt.assert_called_once_with(socket.SOL_SOCKET, socket.SO_MARK,
                                                    engine.DIRECT_MARK)
        self.assertLessEqual(self.max_active, 2)
        return winner

    def test_preferred_success_never_opens_second_connection(self):
        self.ready.add(A)
        self.assertEqual(self.request(), A)
        self.assertEqual(len(self.run), 1)

    def test_unanswered_connect_starts_second_after_short_stagger(self):
        self.assertEqual(self.request(), B)
        self.assertAlmostEqual(self.run[1][1], race.CONNECT_DELAY)
        self.assertEqual(self.max_active, 2)

    def test_both_silent_leave_room_for_next_wave(self):
        self.ready = {D}
        self.assertEqual(self.request((A, B, C, D)), D)
        self.assertLess(self.now, 1)
        self.assertEqual(len(self.run), 4)

    def test_v6_preserves_resolver_order_but_alternates_families(self):
        self.ready = {V}
        self.assertEqual(self.request((A, A, B, V, W)), V)
        self.assertEqual([s.family for s, _ in self.run], [socket.AF_INET, socket.AF_INET6])

    def test_authoritative_shared_clock_and_cancel(self):
        self.ready.clear()
        self.assertIsNone(self.request(end=.3))
        self.assertAlmostEqual(self.now, .3)
        self.run.clear()
        self.cancel.set()
        self.assertIsNone(self.request())
        self.assertFalse(self.run)

    def test_rejected_certificate_cannot_win(self):
        self.ready.add(A)
        def wrap(s, **kwargs):
            if s.connect_ex.call_args.args[0][0] == A:
                s.do_handshake.side_effect = ssl.SSLCertVerificationError()
            return s
        self.context.wrap_socket.side_effect = wrap
        self.assertEqual(self.request(), B)
        self.assertEqual(self.now, 0)

    def test_waiting_for_certificate_is_longer_than_connect_stagger(self):
        self.ready.add(A)
        def wait():
            self.ready.discard(A)
            raise ssl.SSLWantReadError()
        def wrap(s, **kwargs):
            if s.connect_ex.call_args.args[0][0] == A:
                s.do_handshake.side_effect = wait
            return s
        self.context.wrap_socket.side_effect = wrap
        self.assertEqual(self.request(), B)
        self.assertAlmostEqual(self.now, race.STAGGER)

    def test_local_mark_failure_is_not_direct_path_failure(self):
        s = Mock()
        s.setsockopt.side_effect = PermissionError()
        with patch.object(race.socket, "socket", return_value=s):
            with self.assertRaises(PermissionError):
                self.request()
        s.close.assert_called_once()
        s.connect_ex.assert_not_called()


class ObservationTests(unittest.TestCase):
    def setUp(self):
        self.profile = SimpleNamespace(address="10.0.0.1", address6="fd00::1",
                                       allowed=(ipaddress.ip_network("0.0.0.0/0"),))
        self.net = SimpleNamespace(endpoints=frozenset((D,)), profile=self.profile)
        self.clock = self.enterContext(patch.object(engine, "lease_time", return_value=100))
        self.lookup = self.enterContext(patch.object(engine, "addresses", return_value=[A, B]))
        self.enterContext(patch.object(engine, "verdicts", return_value=[]))
        self.race = self.enterContext(patch.object(race, "first", return_value=B))
        self.tls = self.enterContext(patch.object(engine, "tls_ok"))

    def observe(self, expected=()):
        return engine.observe(dict(target=NAME, mode="auto"), self.profile, self.net.endpoints,
                              threading.Event(), expected=expected)

    def test_direct_winner_vetoes_tunnel_without_claiming_other_results(self):
        self.assertEqual(self.observe(), {A:"untested", B:"direct"})
        self.tls.assert_not_called()

    def test_unverified_tunnel_peer_never_inherits_good_neighbour(self):
        self.race.return_value = None
        self.tls.side_effect = [True, False]
        self.assertEqual(self.observe(), {A:"verified", B:"failed"})
        self.assertTrue(all(c.args[2] == engine.TUNNEL_MARK for c in self.tls.call_args_list))

    def test_unsafe_rrsets_and_policy_or_dns_rotation(self):
        for address in (D, "192.168.1.1", "fd00::1", "2001:db8::1", resolver.BLOCK_PAGE):
            self.lookup.return_value = [A, address]
            self.assertEqual(self.observe(), {})
        self.lookup.return_value = [A, B]
        self.assertEqual(self.observe({A, C}), {})
        self.race.assert_not_called()
        self.tls.assert_not_called()

    def test_expected_family_matches_independently(self):
        self.lookup.return_value = [A, V, W]
        self.race.return_value = W
        self.assertEqual(self.observe({V, W}), {V:"untested", W:"direct"})
        self.assertEqual(self.race.call_args.args[1], [V, W])

    def test_doctor_reserves_remaining_time_and_never_repairs_direct_alternative(self):
        def probe(host, addr, mark, until):
            self.assertLessEqual(until, 112)
            if mark == doctor.DIRECT_MARK and addr == A:
                self.clock.return_value = until
                return "timeout"
            return "ok"
        with patch.object(doctor, "probe", side_effect=probe) as test:
            report = doctor.check(NAME, self.net)
        self.assertEqual(report, dict(direct="ok", tunnel="ok", proof=False))
        self.assertEqual([c.args[1] for c in test.call_args_list], [A,B,A,B])

    def test_doctor_rejects_mixed_tunnel_evidence(self):
        with patch.object(doctor, "probe", side_effect=["timeout", "timeout", "ok", "denied"]):
            self.assertEqual(doctor.check(NAME, self.net),
                             dict(direct="timeout", tunnel="mixed", proof=False))


class AnswerTests(unittest.TestCase):
    def setUp(self):
        self.clock = self.enterContext(patch.object(resolver, "_now", return_value=100))
        resolver.configure(False, [], [])
        self.addCleanup(resolver.configure, False, [], [])
        self.proxy = dnsproxy.DNSProxy(1000)
        self.addCleanup(self.proxy.close)
        resolver.remember_winner(NAME, {A:"untested", B:"direct"}, 105)

    def ask(self, host=NAME, addresses=(A, B), secure=False):
        rrtype = "AAAA" if ":" in addresses[0] else "A"
        question = dns.message.make_query(host, rrtype, want_dnssec=secure)
        response = dns.message.make_response(question)
        response.answer.append(dns.rrset.from_text(host + ".", 50, "IN", rrtype, *addresses))
        raw = response.to_wire(want_shuffle=False)
        with patch.object(dnsproxy, "_upstream", return_value=raw):
            answer = self.proxy._resolve("127.0.0.53", question.to_wire(), False)
        if secure:
            self.assertEqual(answer, raw)
        result = dns.message.from_wire(answer)
        self.assertTrue(question.is_response(result))
        self.assertEqual(result.answer[0].ttl, 50)
        return tuple(r.address for r in result.answer[0])

    def test_host_isolation_and_signed_preservation(self):
        self.assertEqual(self.ask(), (B, A))
        self.assertEqual(self.ask(host="other.routeleap.net"), (A, B))
        self.assertEqual(self.ask(secure=True), (A, B))
        self.clock.return_value = 105
        self.assertEqual(self.ask(), (A, B))

    def test_rotation_and_forget_clear_proof(self):
        self.assertEqual(self.ask(addresses=(C, B)), (C, B))
        self.assertEqual(self.ask(), (A, B))
        resolver.remember_winner(NAME, {A:"untested", B:"direct"}, 105)
        resolver.forget(NAME)
        self.assertEqual(self.ask(), (A, B))

    def test_dual_stack_and_network_change(self):
        resolver.remember_winner(NAME, {A:"untested", V:"untested", W:"direct"}, 105)
        self.assertEqual(self.ask(addresses=(V,W)), (W,V))
        resolver.configure(False, [], [])
        self.assertEqual(self.ask(addresses=(V,W)), (V,W))
