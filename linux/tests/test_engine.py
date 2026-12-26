# SPDX-License-Identifier: AGPL-3.0-only
import concurrent.futures
import ipaddress
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

from routeleap import engine, network


class EngineTests(unittest.TestCase):
    def setUp(self):
        self.net = Mock(profile=SimpleNamespace(
            address="10.9.0.1", allowed=(ipaddress.ip_network("0.0.0.0/0"),)
        ), endpoint="9.9.9.9", routes={"1.1.1.1"})
        self.engine = engine.Decisions(self.net)
        self.addCleanup(self.engine.close)
        self.decide = patch.object(engine, "verdicts", return_value=[])
        self.verdict = self.decide.start()
        self.addCleanup(self.decide.stop)

    def test_edit_preserves_previous_routes_until_new_decision(self):
        self.engine.items = [{"target": "1.1.1.1", "result": "tunnel"}]
        rules = [dict(target="1.1.1.1", mode="tunnel"), dict(target="2.2.2.2", mode="direct")]
        self.engine.begin(rules)
        self.net.apply.assert_not_called()
        self.verdict.return_value = ["tunnel", "direct"]
        self.assertTrue(self.engine.finish())
        self.net.apply.assert_called_once_with({"1.1.1.1"}, {"2.2.2.2"})

    def test_reset_does_not_delete_manual_addresses(self):
        self.net.routes = {"1.1.1.1", "2.2.2.2"}
        self.engine.auto_only = {"2.2.2.2"}
        self.engine.begin([dict(target="1.1.1.1", mode="tunnel")], reset=True)
        self.net.apply.assert_called_once_with({"1.1.1.1"}, set())

    def test_missing_direct_cannot_be_substituted_with_tunnel(self):
        with patch.object(engine, "addresses", return_value=[]):
            self.engine.begin([dict(target="protected.org", mode="direct")])
            self.engine.jobs[0].result(timeout=2)
            with self.assertRaisesRegex(network.NetworkError, "Direct exception"):
                self.engine.finish()
            self.net.apply.assert_not_called()

    def test_old_generation_cannot_commit_after_edit(self):
        slow = concurrent.futures.Future()
        slow.set_running_or_notify_cancel()
        with patch.object(self.engine.pool, "submit", return_value=slow):
            self.engine.begin([dict(target="older.org", mode="auto")])
            cancelled = self.engine.cancel
            self.assertFalse(self.engine.finish())
            self.engine.begin([dict(target="2.2.2.2", mode="direct")])
        self.assertTrue(cancelled.is_set())
        slow.set_result({"1.1.1.1": "verified"})
        self.verdict.return_value = ["direct"]
        self.assertTrue(self.engine.finish())
        self.net.apply.assert_called_once_with(set(), {"2.2.2.2"})

    def test_direct_literal_not_starved_by_slow_learning(self):
        slow = concurrent.futures.Future()
        with patch.object(self.engine.pool, "submit", return_value=slow):
            self.engine.begin([dict(target="slow.org", mode="auto"), dict(target="1.1.1.1", mode="direct")])
        self.engine.deadline = 0
        self.verdict.return_value = ["failed", "direct"]
        self.assertTrue(self.engine.finish())
        self.net.apply.assert_called_once_with(set(), {"1.1.1.1"})

    def test_non_public_answer_never_probed(self):
        with patch.object(engine, "addresses", return_value=["192.168.1.1"]), patch.object(engine, "tls_ok") as tls:
            self.engine.begin([dict(target="a.org", mode="auto")])
            self.assertEqual(self.engine.jobs[0].result(timeout=2), {})
            tls.assert_not_called()
