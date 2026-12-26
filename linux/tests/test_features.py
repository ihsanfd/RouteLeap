# SPDX-License-Identifier: AGPL-3.0-only
import concurrent.futures
import unittest
from unittest.mock import Mock, patch
from routeleap.features import Features


class CoordinationTest(unittest.TestCase):
    def start(self, **options):
        engine = Mock(rules=[], extra=[], items=[], pending=False)
        engine.net.app_started = False
        features = Features(engine, options, Mock())
        self.addCleanup(features.close)
        features.start(options)
        return features

    def test_importing_direct_executable_does_not_require_stub(self):
        with patch("routeleap.dnsproxy.DNSProxy") as stub:
            features = self.start(custom="direct game")
        stub.assert_not_called()
        self.assertIsNone(features.dns)

    def test_cancel_after_positive_head_cancels_independent_proof(self):
        features = self.start()
        task = concurrent.futures.Future()
        task.set_result(dict(direct="timeout", tunnel="ok", proof=True))
        features.job = "canary.org", False, task
        verification = concurrent.futures.Future()
        verification.set_running_or_notify_cancel()
        with patch.object(features.discovery.pool, "submit", return_value=verification):
            self.assertFalse(features._report())
        self.assertIn("canary.org", features.discovery.pending)
        features.cancel_check()
        verification.set_result({"1.1.1.1":"verified"})
        features.tick()
        self.assertIsNone(features.job)
        self.assertFalse(features.discovery.records)
        self.assertFalse(features.engine.extra)
        features.send.assert_not_called()
