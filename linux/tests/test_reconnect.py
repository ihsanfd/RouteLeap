# SPDX-License-Identifier: AGPL-3.0-only
"""No network: virtual time, link loss and late recovery."""
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch
from routeleap import reconnect as r


def stats(rx, tx, auth=False):
    return dict(rx=rx, tx=tx, handshake=auth)


class Recovery(unittest.TestCase):
    def setUp(self):
        self.link = self.enterContext(patch.object(r, "has_route", return_value=True))
        self.wake = self.enterContext(patch.object(r, "wake_peer"))
        self.h = r.Health()

    def test_day_offline_and_two_quick_changes(self):
        self.assertFalse(self.h.update(None, stats(12, 20, True), 0))
        self.link.return_value = False
        for i in range(3, 86401, 3):
            status = self.h.update(None, stats(12, 20), i)
            self.assertEqual(status["reason"], "network")
            self.assertTrue(0 <= status["retry_in"] <= 60)
        self.assertGreaterEqual(self.h.retry.due, 86400)
        for i in [86403, 86409, 86415]:
            self.link.return_value = True
            self.assertEqual(self.h.update(None, stats(i, i), i), {})
            self.link.return_value = False
            self.assertEqual(self.h.update(None, stats(i, i), i+3)["reason"], "network")

    def test_stale_handshake_does_not_break_idle(self):
        self.h.update(None, stats(100, 120, True), 0)
        self.assertEqual(self.h.update(None, stats(100, 120), 3600), {})
        self.assertEqual(self.h.update(None, stats(100, 150), 3601), {})
        self.assertEqual(self.h.update(None, stats(100, 150), 3621)["reason"], "tunnel")
        self.assertFalse(self.h.refresh_endpoint(3621))
        self.assertTrue(self.h.refresh_endpoint(3750))
        self.assertFalse(self.h.update(None, stats(130, 150), 3751))
        self.assertFalse(self.h.refresh_endpoint(3751))

    def test_startup_and_manual_retry(self):
        self.h.update(None, stats(0, 0), 0)
        self.assertFalse(self.h.update(None, stats(0, 20), 12))
        self.assertEqual(self.h.update(None, stats(0, 40), 19)["reason"], "tunnel")
        count = self.wake.call_count
        self.h.update(None, stats(0, 40), 19.1)
        self.assertEqual(self.wake.call_count, count)
        self.h.expedite()
        self.h.update(None, stats(0, 40), 19.2)
        self.assertEqual(self.wake.call_count, count + 1)
        self.assertEqual(self.h.update(None, stats(32, 52, True), 20), {})
        self.assertEqual(self.h.retry.step, 0)


class GuardedKeepalive(unittest.TestCase):
    def test_unchanged_peer_required_and_setting_restored(self):
        net = SimpleNamespace(profile=SimpleNamespace(_keepalive=0, _public=b'a'*32),
                              index=6, link_index=Mock(return_value=6))
        with patch.object(r, "run", return_value="different off") as run:
            with self.assertRaises(r.NetworkError):
                r.wake_peer(net)
            self.assertEqual(run.call_count, 1)
            run.return_value = r.base64.b64encode(net.profile._public).decode() + " off"
            r.wake_peer(net)
            self.assertEqual([c.args[-1] for c in run.call_args_list[-2:]], ["25","off"])
            net.profile._keepalive = 15
            run.reset_mock()
            r.wake_peer(net)
            run.assert_not_called()
