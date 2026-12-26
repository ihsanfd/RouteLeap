# SPDX-License-Identifier: AGPL-3.0-only
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch

from routeleap import apps


class TestMeter(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        root = Path(folder.name)
        (root / "cgroup.controllers").touch()
        self.parent = root / apps._cgroup(1000)
        self.parent.mkdir(parents=True)
        (self.parent / "cgroup.procs").touch()
        direct = self.parent.parent / "routeleapdirect.slice"
        direct.mkdir()
        (direct / "cgroup.procs").touch()
        self.scope = self.parent / ("rlapp-" + "ad" * 16 + ".scope")
        self.scope.mkdir()
        (self.scope / "cgroup.procs").touch()
        for item in [patch.object(apps, "_CGROUP", root),
                     patch.object(apps, "_nft"),
                     patch.object(apps, "_run"),
                     patch.object(apps, "time"),
                     patch.object(apps, "_local_networks", return_value=set())]:
            item.start()
            self.addCleanup(item.stop)
        self.routes = apps.AppRoutes(1000, "1.1.1.1", "10.5.0.1", 52123)
        self.routes.start()
        apps._nft.reset_mock()
        apps.time.monotonic.return_value = 100
        self.counts = dict(tcp_tx=42, tcp_rx=21, udp_tx=11, udp_rx=3)
        self.rows = [{"counter": {"name": "rlobs_" + key, "packets": value}}
                     for key, value in self.counts.items()]
        apps._run.return_value = json.dumps({"nftables": self.rows})

    def test_launch_unique_scope(self):
        with patch.object(os, "getuid", return_value=1000), patch.object(
                os, "geteuid", return_value=1000), patch.object(subprocess, "Popen") as spawn:
            first = apps.launch("/bin/true").routeleap_scope
            self.assertRegex(first, r"^rlapp-[0-9a-f]{32}\.scope$")
            self.assertIn("--unit=" + first[:-6], spawn.call_args.args[0])
            self.assertNotEqual(first, apps.launch("/bin/true").routeleap_scope)

    def test_invalid_scope_and_symlink(self):
        link = self.parent / ("rlapp-" + "0" * 32 + ".scope")
        link.symlink_to(self.scope)
        for name in (None, "unknown.scope", self.scope.name.upper(), str(self.scope),
                     "../" + self.scope.name, link.name, self.scope.name + "\n",
                     "rlapp-" + "b" * 32 + ".scope"):
            with self.assertRaises(RuntimeError):
                self.routes.observe(name)
        apps._nft.assert_not_called()
        self.assertIsNone(self.routes.read_observation())

    def test_passive_rules_and_expiry(self):
        self.routes.observe(self.scope.name)
        rules = apps._nft.call_args.args[0]
        self.assertIn("timeout 60s", rules)
        self.assertIn("udp sport != 52123", rules)
        self.assertIn("udp dport != 52123", rules)
        self.assertIn("hook output", rules)
        self.assertIn("hook input", rules)
        self.assertEqual(rules.count("socket cgroupv2 level 5"), 4)
        self.assertEqual(rules.count(self.scope.name), 4)
        self.assertEqual(rules.count("meta l4proto tcp"), 2)
        self.assertEqual(rules.count("meta l4proto udp"), 2)
        for forbidden in ("meta mark", "masquerade", "drop", "accept", "return", "reject"):
            self.assertNotIn(forbidden, rules)
        self.assertEqual(self.routes.read_observation(), dict(self.counts, remaining=60, finished=False))
        apps.time.monotonic.return_value = 159.8
        self.assertEqual(self.routes.read_observation()["remaining"], 1)
        apps.time.monotonic.return_value = 160
        result = self.routes.read_observation()
        self.assertEqual(result, dict(self.counts, remaining=0, finished=True))
        deletion = apps._nft.call_args.args[0]
        self.assertNotIn("delete table", deletion)
        self.assertNotIn("select_app", deletion)
        self.assertEqual(deletion.count("delete counter"), 4)
        result.clear()
        apps._run.reset_mock()
        self.assertEqual(self.routes.read_observation()["tcp_tx"], 42)
        apps._run.assert_not_called()
        self.routes.stop_observation()
        self.assertIsNone(self.routes.read_observation())

    def test_require_real_local_wireguard_port(self):
        for invalid in (0, -1, 65536, True, "1234", None):
            with self.assertRaises(ValueError):
                apps.AppRoutes(1000, "1.1.1.1", "10.5.0.1", invalid)

    def test_scope_exit_stops_collection(self):
        self.routes.observe(self.scope.name)
        self.scope.rename(self.parent / "gone")
        result = self.routes.read_observation()
        self.assertTrue(result["finished"])
        self.assertEqual(result["remaining"], 0)
        self.assertEqual(result["udp_rx"], 3)
        self.assertTrue(self.routes._active)

    def test_read_errors_remove_only_observer(self):
        for raw in ("not json", json.dumps({"nftables": self.rows[:3]}),
                    json.dumps({"nftables": self.rows * 2})):
            self.routes.observe(self.scope.name)
            apps._run.return_value = raw
            with self.assertRaises(RuntimeError):
                self.routes.read_observation()
            self.assertNotIn("delete table", apps._nft.call_args.args[0])
            self.assertTrue(self.routes._active)
            self.assertIsNone(self.routes.read_observation())

    def test_attachment_failure_and_close(self):
        apps._nft.side_effect = RuntimeError("cannot observe")
        with self.assertRaises(RuntimeError):
            self.routes.observe(self.scope.name)
        self.assertTrue(self.routes._active)
        self.assertIsNone(self.routes.read_observation())
        apps._nft.side_effect = None
        self.routes.observe(self.scope.name)
        self.routes.close()
        self.assertIsNone(self.routes.read_observation())


if __name__ == "__main__":
    unittest.main()
