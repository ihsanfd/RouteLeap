# SPDX-License-Identifier: AGPL-3.0-only
"""Policy, renewal and DNS release under synthetic time. No system routes or external DNS."""
import concurrent.futures
import threading
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

import dns.message
import dns.rrset

from routeleap import discovery, dnsproxy, engine, features, filters, resolver

HOST = "selected.routeleap.net"
A = "1.1.1.1"
B = "2.2.2.2"


class SavedTargets(unittest.TestCase):
    def setUp(self):
        self.clock = self.enterContext(patch.object(engine, "lease_time", return_value=100))
        self.enterContext(patch.object(resolver, "_now", self.clock))
        self.enterContext(patch.object(engine, "verdicts", side_effect=lambda rows: [
            "tunnel" if values and set(values.values()) == {"verified"} else "direct"
            for _, values in rows]))
        self.net = Mock(routes=set(), endpoint="9.9.9.9", profile=SimpleNamespace(address="10.0.0.1", address6=None))
        self.net.apply.side_effect = lambda routes, exceptions: setattr(self.net, "routes", set(routes))
        self.engine = engine.Decisions(self.net)
        self.addCleanup(self.engine.close)
        self.d = discovery.Discovery(self.engine, filters.Filters())
        self.addCleanup(self.d.close)
        self.jobs = []
        for pool in (self.d.pool, self.d.saved_pool):
            def submit(*args, lane=pool, **kwargs):
                self.jobs.append(lane)
                return concurrent.futures.Future()
            self.enterContext(patch.object(pool, "submit", side_effect=submit))
        self.d.restore([HOST] + [f"late{i}.org" for i in range(127)])
        self.d.configure([], [], True)
        self.clock.return_value = 104

    def activate(self):
        self.d.tick([(HOST, (A,), 60)])
        self.d.pending[HOST].task.set_result({A: "verified"})
        self.clock.return_value += .3
        self.d.tick()
        self.assertEqual(self.net.routes, {A})

    def test_128th_saved_entry_survives_ordinary_backlog_and_duplicate_lookup(self):
        self.d.tick([(f"other{i}.org", (B,), 30) for i in range(16)])
        self.assertEqual(len(self.d.pending), 16)
        self.activate()
        self.assertIs(self.jobs[-1], self.d.saved_pool)
        self.d.tick([(HOST, (A,), 60)])
        self.assertEqual(len(self.jobs), 17)
        self.assertIn(HOST, self.d.saved_view()[1])
        self.assertEqual(self.net.routes, {A})

    def test_renewal_rechecks_exact_record_before_expiry_without_new_browser_dns(self):
        self.activate()
        for _ in range(18):
            self.clock.return_value += 49
            self.d.tick()
            self.assertEqual(self.d.pending[HOST].expected, {A})
            self.assertEqual(self.net.routes, {A})
            self.d.pending[HOST].task.set_result({A: "verified"})
            self.clock.return_value += .3
            self.d.tick()
        self.clock.return_value += 49
        self.d.tick()
        self.assertNotIn(HOST, self.d.pending)
        self.clock.return_value += 12
        self.d.tick()
        self.assertFalse(self.net.routes)

    def test_mismatch_during_renewal_never_extends_an_expired_address(self):
        self.activate()
        self.clock.return_value += 49
        self.d.tick()
        self.d.pending[HOST].task.set_result({B: "verified"})
        self.clock.return_value += 1
        self.d.tick()
        self.clock.return_value += 11
        self.d.tick()
        self.assertFalse(self.net.routes)
        self.assertIn(HOST, self.d.known)

    def test_address_rotation_supersedes_renewal_and_exclusion_cancels_it(self):
        self.activate()
        self.clock.return_value += 49
        self.d.tick()
        renew = self.d.pending[HOST]
        renew.task.set_running_or_notify_cancel()
        self.d.tick([(HOST, (B,), 90)])
        self.assertTrue(renew.cancel.is_set())
        self.assertFalse(self.net.routes)
        current = self.d.pending[HOST]
        renew.task.set_result({A: "verified"})
        self.d.configure([dict(mode="direct", target=HOST)], [], True)
        self.d.tick([(HOST, (A,), 300)])
        self.assertTrue(current.cancel.is_set())
        self.assertNotIn(HOST, self.d.known)
        self.assertNotIn(HOST, self.d.pending)
        self.assertFalse(self.net.routes)

    def test_reset_only_rechecks_a_single_eligible_name(self):
        self.activate()
        self.assertFalse(self.d.recheck_reset("unknown.org"))
        self.assertTrue(self.d.recheck_reset(HOST))
        self.assertFalse(self.d.recheck_reset(HOST))
        job = self.d.pending[HOST]
        self.assertEqual(job.expected, {A})
        self.assertEqual(self.net.routes, {A})
        job.task.set_result({A: "direct"})
        self.clock.return_value += .3
        self.d.tick()
        self.assertFalse(self.net.routes)
        self.assertFalse(self.d.recheck_reset(HOST))
        self.d.forget(HOST)
        self.assertFalse(self.d.recheck_reset(HOST))

    def test_deferred_load_retries_without_replaying_a_forgotten_name(self):
        names = list(self.d.known)[:10]
        self.d.tick([(h, (A,), 60) for h in names])
        self.assertEqual(list(self.d.deferred), names[8:])
        self.d.forget(names[8])
        self.clock.return_value += 1.1
        self.d.tick()
        self.assertFalse(self.d.deferred)
        self.assertNotIn(names[8], self.d.pending)
        self.assertIn(names[9], self.d.pending)

    def test_network_change_cancels_old_probe_before_it_can_publish(self):
        self.d.tick([(HOST, (A,), 60)])
        old = self.d.pending[HOST]
        old.task.set_running_or_notify_cancel()
        f = features.Features(self.engine, {}, Mock())
        f.discovery.close()
        f.discovery = self.d
        f.monitor = Mock()
        f.monitor.poll.side_effect = [False, True]
        f.dns = Mock()
        self.addCleanup(f.close)
        self.assertFalse(f.poll_network())
        self.assertTrue(f.poll_network())
        self.assertTrue(old.cancel.is_set())
        old.task.set_result({A: "verified"})
        self.assertTrue(self.engine.finish())
        self.assertNotIn(HOST, self.d.records)
        self.assertFalse(self.net.routes)
        f.dns.invalidate.assert_called()

    def test_doh_expiry_releases_only_after_matching_fresh_proof(self):
        self.activate()
        self.clock.return_value += 49
        self.d.tick()
        self.d.pending[HOST].task.set_result({A: "verified"})
        self.clock.return_value += 1
        with patch.object(resolver, "expires", return_value=155):
            self.d.tick()
        self.clock.return_value = 155
        self.d.tick()
        self.assertFalse(self.net.routes)
        self.assertEqual(self.d.pending[HOST].expected, {A})
        self.d.pending[HOST].task.set_result({A: "verified"})
        self.clock.return_value += 1
        with patch.object(resolver, "expires", return_value=188):
            self.d.tick()
        self.assertEqual(self.net.routes, {A})
        self.assertEqual(self.d.records[HOST].expires, 188)

    def test_selected_reset_refreshes_one_name_and_never_leaks_across_an_edit(self):
        selected = dict(mode="auto", target=HOST)
        direct = dict(mode="direct", target="direct.org")
        self.d.configure([selected, direct], [], False)
        self.engine.rows = [(selected, {A: "direct"}), (direct, {B: "manual"})]
        one, two = concurrent.futures.Future(), concurrent.futures.Future()
        with patch.object(self.engine.pool, "submit", side_effect=[one, two]) as submit:
            self.assertFalse(self.d.recheck_reset("direct.org"))
            self.assertTrue(self.d.recheck_reset(HOST))
            self.assertFalse(self.d.recheck_reset(HOST))
            self.assertEqual(submit.call_args.args[1], selected)
            self.assertFalse(self.engine.finish())
            one.set_result({A: "verified"})
            self.assertTrue(self.engine.finish())
            self.assertEqual(self.net.routes, {A})
            self.assertTrue(self.d.recheck_reset(HOST))
            two.set_running_or_notify_cancel()
            self.engine.begin([])
            two.set_result({B: "verified"})
            self.assertTrue(self.engine.finish())
            self.assertFalse(self.engine.finish())
            self.assertFalse(self.net.routes)

    def test_direct_result_keeps_only_known_saved_names_visible(self):
        self.d.tick([(HOST, (A,), 60), ("other.org", (B,), 60)])
        self.d.pending[HOST].task.set_result({A: "direct"})
        self.d.pending["other.org"].task.set_result({B: "direct"})
        self.clock.return_value += .3
        self.d.tick()
        self.assertEqual(self.engine.items, [dict(target=HOST, result="direct", source="learned")])
        self.assertFalse(self.net.routes)

    def test_expired_exclusion_fails_closed(self):
        self.engine.begin([dict(mode="direct", target=A)])
        with patch.object(resolver, "expires", return_value=101):
            with self.assertRaises(engine.DirectUnavailable):
                self.engine.finish()
        self.net.apply.assert_not_called()


class AwaitSaved(unittest.TestCase):
    def setUp(self):
        self.proxy = dnsproxy.DNSProxy(1000)
        self.addCleanup(self.proxy.close)
        self.proxy.watch_saved({HOST}, {})
        self.query = dns.message.make_query(HOST, "A")
        r = dns.message.make_response(self.query)
        r.answer.append(dns.rrset.from_text(HOST + ".", 60, "IN", "A", A))
        self.answer = r.to_wire()
        self.enterContext(patch.object(dnsproxy, "_upstream", return_value=self.answer))

    def test_unknown_ready_or_overloaded_resolver_never_waits(self):
        p = self.proxy
        with patch.object(p._applied, "wait_for") as wait:
            p._wait_for_saved("other.org", (A,), 60, 0)
            p.watch_saved({HOST}, {HOST: ({A}, resolver._now() + 60)})
            p._wait_for_saved(HOST, (A,), 60, 0)
            p._wait_for_saved(HOST, (B,), 1, 0)
            with patch.object(p._waiting, "acquire", return_value=False):
                p._wait_for_saved(HOST, (B,), 60, 0)
            wait.assert_not_called()
            p._wait_for_saved(HOST, (B,), 60, 0)
            self.assertEqual(wait.call_args.kwargs["timeout"], 2.5)

    def test_only_commit_or_network_change_wakes_a_waiting_answer(self):
        p = self.proxy
        original = p._wait_for_saved
        entered = threading.Event()
        def wait(*args):
            entered.set()
            return original(*args)
        with patch.object(p, "_wait_for_saved", side_effect=wait), concurrent.futures.ThreadPoolExecutor() as pool:
            for changed in (False, True):
                entered.clear()
                p.watch_saved({HOST}, {})
                reply = pool.submit(p._resolve, "127.0.0.53", self.query.to_wire(), False)
                self.assertTrue(entered.wait(1))
                self.assertEqual(p.drain()[0][0], HOST)
                self.assertFalse(reply.done())
                if changed:
                    p.invalidate()
                    self.assertEqual(dns.message.from_wire(reply.result(timeout=1)).rcode(), dns.rcode.SERVFAIL)
                else:
                    p.watch_saved({HOST}, {HOST: ({A}, resolver._now() + 60)})
                    self.assertEqual(reply.result(timeout=1), self.answer)
