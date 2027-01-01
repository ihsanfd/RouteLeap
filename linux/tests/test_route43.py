# SPDX-License-Identifier: AGPL-3.0-only
"""Concurrent edits and scoped site leases, with no live DNS or routes."""
from concurrent.futures import Future
import ipaddress
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

from routeleap import discovery, engine, filters

HOST = "saved.routeleap.net"
IP = "1.1.1.1"
OTHER = "9.9.9.9"


class RouteEdits(unittest.TestCase):
    def setUp(self):
        self.clock = self.enterContext(patch.object(engine, "lease_time", return_value=100))
        self.enterContext(patch.object(engine, "verdicts", side_effect=lambda rows: [
            "tunnel" if values and rule["mode"] != "direct"
            and set(values.values()) <= {"verified", "manual"} else "direct"
            for rule, values in rows]))
        self.net = Mock(routes=set(), endpoint="8.8.8.8", profile=SimpleNamespace(
            address="10.0.0.2", address6=None, allowed=(ipaddress.ip_network("0.0.0.0/0"),)))
        self.net.apply.side_effect = lambda routes, _exceptions: setattr(self.net, "routes", set(routes))
        self.engine = engine.Decisions(self.net)
        self.addCleanup(self.engine.close)
        self.d = discovery.Discovery(self.engine, filters.Filters())
        self.addCleanup(self.d.close)
        for pool in (self.engine.pool, self.d.pool, self.d.saved_pool):
            self.enterContext(patch.object(pool, "submit", side_effect=lambda *a, **kw: Future()))
        self.d.restore([HOST])
        self.d.configure([], [], True)
        self.clock.return_value = 105

    def start_probe(self):
        self.d.tick([(HOST, (IP,), 60)])
        old = self.d.pending[HOST]
        old.task.set_running_or_notify_cancel()
        return old

    def test_unrelated_edit_preserves_pending_without_publishing_before_commit(self):
        old = self.start_probe()
        edit = [dict(target="other.org", mode="auto")]
        self.engine.begin(edit)
        self.d.configure(edit, [], True)
        self.assertIs(self.d.pending.get(HOST), old)
        old.task.set_result({IP: "verified"})
        self.clock.return_value += 1
        self.d.tick()
        self.assertFalse(self.net.routes)
        self.engine.jobs[0].set_result({OTHER: "direct"})
        self.assertTrue(self.engine.finish())
        self.assertEqual(self.net.routes, {IP})
        self.assertEqual(self.d.saved_view()[1][HOST], ({IP}, old.dns_until))

    def test_repeated_edit_does_not_renew_ttl_or_reset_deferred_check(self):
        old = self.start_probe()
        deferred = "queued.routeleap.net"
        self.d.known[deferred] = None
        self.d.deferred[deferred] = ("auto", frozenset([IP]), 140)
        self.d.next_probe[HOST] = 110
        self.clock.return_value = 108
        self.d.configure([dict(target="other.org", mode="tunnel")], [], True)
        self.assertEqual(self.d.deferred[deferred][-1], 140)
        self.assertEqual(self.d.next_probe[HOST], 110)
        self.assertEqual(self.d.pending[HOST].deadline, old.deadline)
        self.d.configure([dict(target="routeleap.net", mode="direct")], [], True)
        self.assertFalse(self.d.deferred or self.d.next_probe or self.d.pending)
        self.assertTrue(old.cancel.is_set())

    def test_new_parent_scope_cancels_automatic_proof(self):
        old = self.start_probe()
        self.d.configure([dict(target="routeleap.net", mode="tunnel")], ["routeleap.net"], True)
        old.task.set_result({IP: "verified"})
        self.d.tick()
        self.assertTrue(old.cancel.is_set())
        self.assertFalse(self.net.routes)

    def test_explicit_direct_retracts_known_shared_ip_before_slow_refresh(self):
        selected = dict(target=HOST, mode="tunnel")
        self.engine.rows = [(selected, {IP: "manual", OTHER: "manual"})]
        self.engine.publish()
        self.assertEqual(self.net.routes, {IP, OTHER})
        self.engine.begin([selected, dict(target=IP, mode="direct")])
        self.assertFalse(self.engine.finish())
        self.assertEqual(self.net.routes, {OTHER})
        self.assertIn(IP, self.engine.exceptions)
        self.engine.jobs[0].set_result({IP: "manual", OTHER: "manual"})
        self.assertTrue(self.engine.finish())
        self.assertEqual(self.net.routes, {OTHER})
        self.assertTrue(self.engine.items[0]["partial"])

    def test_new_direct_observation_revokes_same_answer_during_manual_refresh(self):
        self.engine.extra = [(dict(target=HOST, mode="auto", expires=180), {IP: "verified"})]
        self.engine.publish()
        self.assertEqual(self.net.routes, {IP})
        self.engine.begin([dict(target="other.org", mode="auto")])
        self.engine.extra = [(dict(target=HOST, mode="auto", expires=180), {IP: "direct"})]
        self.engine.withdraw_expired()
        self.assertFalse(self.net.routes)
        self.assertFalse(self.engine.dynamic)

    def test_installed_saved_route_stays_ready_except_for_a_matching_direct_edit(self):
        probe = self.start_probe()
        probe.task.set_result({IP: "verified"})
        self.clock.return_value += .3
        self.d.tick()
        for addr in (OTHER, IP):
            edit = [dict(target=addr, mode="direct"), dict(target="slow.org", mode="auto")]
            self.engine.begin(edit)
            self.d.configure(edit, [], True)
            self.d.tick()
            self.assertTrue(self.engine.pending)
            self.assertEqual(HOST in self.d.saved_view()[1], addr != IP)

    def test_app_evidence_never_spans_an_uplink_change(self):
        from routeleap import autolearn
        panel = SimpleNamespace(status={"state": "ready", "network_generation": 1})
        learner = autolearn.Learner(panel)
        learner.generation = 1
        learner.recent.samples["app", IP] = (200, HOST, ())
        old = learner.job = Mock()
        learner.tick()
        old.kill.assert_not_called()
        panel.status["network_generation"] = 2
        with patch.object(autolearn, "_current", return_value={}):
            learner.tick()
        old.kill.assert_called_once()
        self.assertFalse(learner.recent.samples)
        self.assertIsNone(learner.job)

    def test_restoring_identical_names_does_not_admit_a_late_network_result(self):
        previous = self.start_probe()
        self.d.restore([HOST])
        self.d.configure([], [], True)
        self.assertTrue(previous.cancel.is_set())
        previous.task.set_result({IP: "verified"})
        self.d.tick()
        self.assertNotIn(HOST, self.d.records)
        self.assertFalse(self.net.routes)

    def test_new_parent_exception_revokes_known_child_and_preserves_unrelated_lease(self):
        self.engine.extra = [
            (dict(target=name, mode="auto", expires=180), {ip: "verified"})
            for name, ip in ((HOST, IP), ("unrelated.org", OTHER))
        ]
        self.engine.publish()
        self.engine.begin([dict(target="routeleap.net", mode="direct")])
        self.assertFalse(self.engine.finish())
        self.assertEqual(self.net.routes, {OTHER})
        self.assertEqual(self.engine.exceptions, {IP})
