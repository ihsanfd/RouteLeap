# SPDX-License-Identifier: AGPL-3.0-only
import os
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import call, patch

from routeleap import apps


class TestApps(unittest.TestCase):
    def setUp(self):
        root = tempfile.TemporaryDirectory()
        self.addCleanup(root.cleanup)
        cgroup = Path(root.name)
        (cgroup / "cgroup.controllers").touch()
        self.group = cgroup / apps._cgroup(1000)
        self.group.mkdir(parents=True)
        (self.group / "cgroup.procs").touch()
        direct = self.group.parent / "routeleapdirect.slice"
        direct.mkdir()
        (direct / "cgroup.procs").touch()
        for item in (patch.object(apps, "_CGROUP", cgroup),
                     patch.object(apps, "_nft"),
                     patch.object(apps, "_local_networks", return_value={"8.8.8.0/24"})):
            item.start()
            self.addCleanup(item.stop)
        self.session = apps.AppRoutes(1000, "1.1.1.1", "10.99.0.1", 52123)

    def test_scoped_rules_and_cleanup(self):
        self.session.start()
        self.session.start()
        apps._nft.assert_called_once()
        script = apps._nft.call_args.args[0]
        for text in ("create table ip rla_1000", "meta skuid 1000",
                     'socket cgroupv2 level 4 "user.slice/user-1000.slice/user@1000.service/routeleap.slice"',
                     "1.1.1.1/32", "127.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "8.8.8.0/24",
                     "169.254.0.0/16", "192.168.0.0/16", "meta mark set 0x524c01",
                     'oifname "rlwg0"', "masquerade", "fib daddr type != unicast return"):
            self.assertIn(text, script)
        self.assertNotIn("flush ruleset", script)
        self.session.exclude({"9.9.9.9"})
        self.session.exclude({"9.9.9.9"})
        self.assertEqual(apps._nft.call_count, 2)
        update = apps._nft.call_args.args[0]
        self.assertTrue(update.startswith("flush set ip rla_1000 bypass\nadd element "))
        self.assertIn("1.1.1.1/32", update)
        self.assertIn("9.9.9.9/32", update)
        self.session.exclude(set())
        self.assertNotIn("9.9.9.9/32", apps._nft.call_args.args[0])
        self.session.close()
        self.session.close()
        self.assertEqual(apps._nft.call_count, 4)
        self.assertEqual(apps._nft.call_args, call("delete table ip rla_1000\n"))

    def test_no_untrusted_input_in_nft(self):
        for invalid in (0, True, 2**32, -1, "1; delete table ip other"):
            with self.assertRaises(ValueError):
                apps.AppRoutes(invalid, "1.1.1.1", "10.0.0.1", 52123)
        with self.assertRaises(ValueError):
            apps.AppRoutes(1000, "1.1.1.1; flush ruleset", "10.0.0.1", 52123)
        self.session.start()
        with self.assertRaises(ValueError):
            self.session.exclude({"9.9.9.9; flush ruleset"})
        apps._nft.assert_called_once()

    def test_failed_creation_never_deletes_existing_table(self):
        apps._nft.side_effect = RuntimeError("exists")
        with self.assertRaises(RuntimeError):
            self.session.start()
        self.session.close()
        apps._nft.assert_called_once()

    def test_missing_slice_blocks_activation(self):
        (self.group / "cgroup.procs").unlink()
        with self.assertRaises(RuntimeError):
            self.session.start()
        apps._nft.assert_not_called()

    def test_privileged_launch_forbidden(self):
        with patch.object(os, "getuid", return_value=0):
            with self.assertRaises(RuntimeError):
                apps.launch("/bin/true")
            with self.assertRaises(RuntimeError):
                apps.prepare_slice()

    @patch.object(os, "geteuid", return_value=1000)
    @patch.object(os, "getuid", return_value=1000)
    def test_user_launch(self, *_):
        with patch.object(subprocess, "run") as run:
            apps.prepare_slice()
            self.assertEqual(run.call_args.args[0],
                             ["/usr/bin/systemctl", "--user", "start", "routeleap.slice",
                              "routeleapdirect.slice"])
        with patch.object(subprocess, "Popen") as popen:
            with self.assertRaises(ValueError):
                apps.launch("relative")
            apps.launch("/bin/true")
            popen.assert_called_once()
            cmd = popen.call_args.args[0]
            self.assertEqual(cmd[0], "/usr/bin/systemd-run")
            for arg in ("--user", "--scope", "--slice=routeleap.slice"):
                self.assertIn(arg, cmd)
            self.assertEqual(cmd[-2:], ["--", "/bin/true"])
            self.assertFalse(popen.call_args.kwargs.get("shell"))


if __name__ == "__main__":
    unittest.main()
