# SPDX-License-Identifier: AGPL-3.0-only
"""Host identity, DNS epochs, app shutdown and policy across network changes."""
from concurrent.futures import Future
import unittest
from types import SimpleNamespace
from unittest.mock import Mock, patch
import dns.message
import dns.rrset
from routeleap import engine, gui, helper, resolver, dnsproxy, discovery, filters

HOST = "shop.routeleap.net"
V6 = "2606:4700::1111"


class Changes(unittest.TestCase):
    def setUp(self):
        self.net = Mock(profile=SimpleNamespace(address="10.1.0.2", address6="fd00::2"),
                        endpoint="9.9.9.9", routes=set())
        self.d = engine.Decisions(self.net)
        self.addCleanup(self.d.close)
        self.addCleanup(resolver.configure, False, [], [])

    def test_v6_literals(self):
        self.assertEqual(gui.target_name("2606:4700:0:0::1111", "tunnel"), V6)
        for value in ("::1", "fc00::1", "2606:4700::1%lo", "2001:db8::1", "::ffff:1.1.1.1"):
            with self.assertRaises(ValueError):
                gui.target_name(value, "tunnel")
        with self.assertRaises(ValueError):
            gui.target_name(V6, "auto")
        with patch.object(engine, "verdicts", return_value=["tunnel"]):
            self.d.begin([dict(target=V6, mode="tunnel")])
            self.assertTrue(self.d.finish())
        self.net.apply.assert_called_once_with({V6}, set())

    def test_network_change_withdraws_stale_names_before_new_probe(self):
        late = Future()
        late.set_running_or_notify_cancel()
        with patch.object(engine, 'verdicts'), patch.object(self.d.pool, 'submit', return_value=late):
            self.d.begin([dict(target=HOST, mode="auto"), dict(target=V6, mode="tunnel")])
        self.net.routes = {"1.1.1.1", V6}
        self.d.exceptions = {"2.2.2.2"}
        self.d.dynamic = {HOST: {"1.1.1.1"}}
        token = self.d.cancel
        self.d.invalidate_network()
        self.assertTrue(token.is_set())
        late.set_result({"1.1.1.1": "verified"})
        self.assertFalse(self.d.finish())
        self.assertFalse(self.d.dynamic)
        self.net.apply.assert_called_once_with({V6}, {"2.2.2.2"})

    def test_shared_destination_preserves_only_verified_alternatives(self):
        self.d.rows = [(dict(target="safe.org", mode="direct"), {"1.1.1.1":"manual"})]
        self.d.extra = [(dict(target=HOST, mode="auto", expires=engine.lease_time()+30),
                         {"1.1.1.1":"verified", "2.2.2.2":"verified"})]
        with patch.object(engine, 'verdicts', return_value=["direct", "tunnel"]) as policy:
            self.d.publish()
        self.assertEqual(policy.call_args.args[0][1][1], {"2.2.2.2":"verified"})
        self.assertTrue(self.d.items[-1]["partial"])
        self.assertEqual(self.d.dynamic[HOST], {"2.2.2.2"})
        self.net.apply.assert_called_once_with({"2.2.2.2"}, {"1.1.1.1"})
        self.d.extra[0][1]["2.2.2.2"] = "failed"
        rows, partial = engine.separate_conflicts(self.d.rows + self.d.extra)
        self.assertEqual(len(rows[1][1]), 2)
        self.assertFalse(partial)

    def test_resolver_policy_keeps_network_suffixes_out_of_doh(self):
        with patch("routeleap.monitor.resolver_scope", return_value=((), ("office.org",))):
            names = ["office.org", "wpad.routeleap.net", "mail.office.org"]
            resolver.configure(True, [dict(target=n, mode="auto") for n in names], [], recover=True)
        with patch.object(resolver, "_resolve") as remote:
            for name in names:
                self.assertIsNone(resolver.lookup(name))
                self.assertIsNone(resolver.recovery(name, []))
            remote.assert_not_called()
        self.assertFalse(resolver.local_name("not-office.org"))

    def test_old_worker_cannot_seed_the_new_network(self):
        proxy = dnsproxy.DNSProxy(1000)
        self.addCleanup(proxy.close)
        q = dns.message.make_query(HOST, "A")
        r = dns.message.make_response(q)
        r.answer.append(dns.rrset.from_text(HOST+".", 33, "IN", "A", "1.1.1.1"))
        def delayed(*_):
            proxy.invalidate()
            return r.to_wire()
        with patch.object(dnsproxy, "_upstream", side_effect=delayed):
            data = proxy._resolve("127.0.0.53", q.to_wire(), False)
        self.assertEqual(dns.message.from_wire(data).rcode(), dns.rcode.SERVFAIL)
        self.assertFalse(proxy.drain())

    def test_two_families_same_batch_and_across_ticks(self):
        proxy = dnsproxy.DNSProxy(1000)
        self.addCleanup(proxy.close)
        proxy.dual_stack = True
        for kind, value, ttl in (("AAAA",V6,20), ("A","1.1.1.1",55), ("A","2.2.2.2",40)):
            q = dns.message.make_query(HOST, kind)
            r = dns.message.make_response(q)
            r.answer.append(dns.rrset.from_text(HOST+".", ttl, "IN", kind, value))
            with patch.object(dnsproxy, "_upstream", return_value=r.to_wire()):
                proxy._resolve("127.0.0.53", q.to_wire(), False)
        events = proxy.drain()
        self.assertEqual(len(events), 1)
        self.assertEqual(set(events[0][1]), {V6, "2.2.2.2"})
        self.assertLessEqual(events[0][2], 20)
        discover = discovery.Discovery(self.d, filters.Filters())
        self.addCleanup(discover.close)
        discover.configure([], [], True)
        with patch.object(discover.pool, "submit", side_effect=lambda *a, **kw: Future()):
            discover.queue(HOST, (V6,), 20)
            old = discover.pending[HOST]
            discover.queue(HOST, ("1.1.1.1",), 40)
            new = discover.pending[HOST]
            self.assertTrue(old.cancel.is_set())
            self.assertEqual(new.dns_until, old.dns_until)
            self.assertEqual(new.expected, {V6,"1.1.1.1"})

    def test_quiet_or_busy_return_path_and_interruption(self):
        self.net.link_index.return_value = self.net.index
        for values, count in ((["0","0","0"], 2), (range(6), 5), (["0","1","1","1"], 3)):
            with patch("pathlib.Path.read_text", side_effect=values), patch.object(helper.time, "sleep") as wait:
                helper.settle_returns(self.net, lambda: False)
                self.assertEqual(wait.call_count, count)
                self.assertLessEqual(sum(c.args[0] for c in wait.call_args_list), .25)
        with patch("pathlib.Path.read_text", return_value="0"), patch.object(helper.time, "sleep") as wait:
            helper.settle_returns(self.net, lambda: True)
            wait.assert_not_called()
