# SPDX-License-Identifier: AGPL-3.0-only
"""Discovery races with simulated time, controlled probe completion and no network."""
from concurrent.futures import Future
import threading
import unittest
from unittest.mock import Mock, patch

from routeleap import engine
from routeleap.discovery import Discovery
from routeleap.filters import Filters


class DiscoveryTests(unittest.TestCase):
    def setUp(self):
        self.clock = self.enterContext(patch.object(engine, "lease_time", return_value=100))
        self.enterContext(patch.object(engine, "verdicts", side_effect=lambda rows: [
            "tunnel" if values and set(values.values()) <= {"verified", "manual"} else "direct"
            for _, values in rows]))
        self.net = Mock(routes=set())
        self.net.apply.side_effect = lambda routes, excluded: setattr(self.net, "routes", set(routes))
        self.engine = engine.Decisions(self.net)
        self.addCleanup(self.engine.close)
        self.d = Discovery(self.engine, Filters())
        self.addCleanup(self.d.close)
        self.submit = self.enterContext(patch.object(self.d.pool, "submit", side_effect=lambda *a, **kw: Future()))
        self.d.configure([], [], True)
        self.host = "probe.routeleap.net"
        self.event = self.host, ("1.1.1.1",), 120

    def advance(self, seconds):
        self.clock.return_value += seconds

    def activate(self):
        self.d.tick([self.event])
        self.d.pending[self.host].task.set_result({"1.1.1.1": "verified"})
        self.advance(.3)
        self.d.tick()
        self.assertEqual(self.net.routes, {"1.1.1.1"})

    def test_restore_recent_first_without_displacing_live_names(self):
        names = [f"saved{i}.org" for i in range(128)]
        self.d.restore(names)
        self.d.tick()
        self.d.tick()
        self.assertEqual(list(self.d.pending), [names[-1], names[-2]])
        self.d.tick([self.event])
        self.assertIn(self.host, self.d.pending)
        self.assertEqual(self.d.held, 0)
        self.advance(3)
        self.d.configure([], [], False)
        self.d.tick([("other.org", ("1.1.1.1",), 60), (names[0], ("1.1.1.1",), 60)])
        self.assertEqual(list(self.d.pending), [names[0]])

    def test_late_answer_after_dns_rotation(self):
        self.d.tick([self.event])
        first = self.d.pending[self.host]
        first.task.set_running_or_notify_cancel()
        self.d.tick([(self.host, ("2.2.2.2",), 60)])
        self.assertTrue(first.cancel.is_set())
        first.task.set_result({"1.1.1.1": "verified"})
        self.d.pending[self.host].task.set_result({"2.2.2.2": "verified"})
        self.advance(.3)
        self.d.tick()
        self.assertEqual(self.net.routes, {"2.2.2.2"})

    def test_pause_resume_and_reset(self):
        self.activate()
        self.d.configure([], [], False)
        new = "new.org", ("2.2.2.2",), 60
        self.d.tick([new])
        self.assertEqual(self.net.routes, {"1.1.1.1"})
        self.assertFalse(self.d.pending)
        self.d.configure([], [], True)
        self.d.tick([new])
        self.assertIn(new[0], self.d.pending)
        self.d.configure([], [], True, reset=True)
        self.d.tick()
        self.assertFalse(self.d.pending or self.d.known or self.net.routes)

    def test_forget_and_manual_rule_cancel_pending(self):
        self.activate()
        self.d.forget(self.host)
        self.d.tick()
        self.assertFalse(self.net.routes or self.d.known)
        self.d.tick([self.event])
        job = self.d.pending[self.host]
        self.d.configure([dict(target=self.host, mode="direct")], [], True)
        self.assertTrue(job.cancel.is_set())
        self.d.tick([self.event])
        self.assertFalse(self.d.pending)

    def test_renew_is_bounded_by_original_dns_ttl(self):
        self.activate()
        self.advance(54)
        self.d.tick()
        self.assertIn(self.host, self.d.pending)
        self.assertEqual(self.net.routes, {"1.1.1.1"})
        self.d.pending[self.host].task.set_result({"1.1.1.1": "verified"})
        self.advance(.5)
        self.d.tick()
        self.advance(6)
        self.d.tick()
        self.assertEqual(self.net.routes, {"1.1.1.1"})
        self.advance(60)
        self.d.tick()
        self.assertFalse(self.d.records or self.net.routes)

    def test_shorter_ttl_during_manual_refresh(self):
        self.activate()
        self.d.tick([(self.host, ("1.1.1.1",), 1)])
        self.engine.pending = True
        self.advance(2)
        self.d.tick()
        self.assertFalse(self.net.routes)
        self.engine.publish()
        self.assertFalse(self.net.routes)

    def test_different_resolution_skips_tls(self):
        with patch.object(engine, "addresses", return_value=["2.2.2.2"]), patch.object(engine, "tls_ok") as tls:
            result = engine.observe(dict(target=self.host, mode="auto"), self.net.profile,
                                    self.net.endpoint, threading.Event(), expected={"1.1.1.1"})
            self.assertFalse(result)
            tls.assert_not_called()

    def test_rate_and_expired_probe(self):
        self.d.tick([(f"site{i}.org", ("1.1.1.1",), 300) for i in range(20)])
        self.assertEqual(len(self.d.pending), 16)
        self.assertEqual(self.d.held, 4)
        self.d.forget("site0.org")
        self.d.tick([self.event])
        self.assertNotIn(self.host, self.d.pending)
        self.advance(13)
        self.d.tick([self.event])
        self.assertEqual(list(self.d.pending), [self.host])
