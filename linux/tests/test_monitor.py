# SPDX-License-Identifier: AGPL-3.0-only
import unittest
from unittest.mock import patch
from routeleap import monitor


class MonitorTests(unittest.TestCase):
    def setUp(self):
        self.clock = self.enterContext(patch.object(monitor.time, "monotonic", return_value=100))
        self.sleep = self.enterContext(patch.object(monitor, "_suspended", return_value=0))
        self.snapshot = self.enterContext(patch.object(monitor, "_snapshot", return_value=("A", False)))
        self.watch = monitor.Monitor()

    def step(self, state):
        self.snapshot.return_value = state
        self.clock.return_value += 3
        return self.watch.poll()

    def test_debounce_and_skip_idle(self):
        for _ in range(100):
            self.assertFalse(self.watch.poll())
        self.assertEqual(self.snapshot.call_count, 1)
        self.assertFalse(self.step(("B", True)))
        self.assertFalse(self.step(("A", False)))
        self.assertFalse(self.step(("B", True)))
        self.assertTrue(self.step(("B", True)))
        self.assertEqual(self.watch.reason, "uplink")
        self.assertTrue(self.watch.has_ipv6)
        self.assertFalse(self.step(("B", True)))

    def test_missing_link_waits_for_recovery(self):
        self.assertFalse(self.step(None))
        self.assertFalse(self.step(("A", False)))
        self.snapshot.side_effect = OSError()
        self.assertFalse(self.step(None))
        self.assertFalse(self.step(None))
        self.snapshot.side_effect = None
        self.assertFalse(self.step(("A", False)))
        self.assertTrue(self.step(("A", False)))

    def test_resume_immediately_emits_once(self):
        self.sleep.return_value = 90
        self.assertTrue(self.watch.poll())
        self.assertEqual(self.watch.reason, "resume")
        self.assertFalse(self.watch.poll())
        self.assertFalse(self.step(("A", False)))


class SnapshotTests(unittest.TestCase):
    def test_ipv4_address_gateway_metric_and_ipv6(self):
        tables = {"route": [
            "Iface Destination Gateway Flags RefCnt Use Metric Mask".split(),
            "rlwg0 00000000 00000000 0001 0 0 0 00000000".split(),
            "eth0 00000000 0101A8C0 0003 0 0 20 00000000".split(),
            "wifi0 00000000 0101A8C0 0003 0 0 50 00000000".split()],
            "ipv6_route": ["0 00 0 00 abcd 00000010 0 0 00000003 eth0".split()],
            "if_inet6": ["abcd 01 40 00 80 eth0".split(), "bbcc 01 40 00 01 eth0".split()]}
        with patch.object(monitor, "_rows", side_effect=tables.get), patch.object(
                monitor, "_address", return_value=b"abcd") as read:
            original = monitor._snapshot()
            read.assert_called_once_with("eth0")
            self.assertTrue(original[-1])
            tables["if_inet6"][1][0] = "aa00"
            self.assertEqual(monitor._snapshot(), original)
            read.return_value = b"abce"
            self.assertNotEqual(monitor._snapshot(), original)
            read.return_value = b"abcd"
            tables["route"][2][2] = "0201A8C0"
            self.assertNotEqual(monitor._snapshot(), original)
