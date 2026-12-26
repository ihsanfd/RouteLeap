# SPDX-License-Identifier: AGPL-3.0-only
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from routeleap import apps, appwatch

EXE = "/opt/demo/Game"
EXACT = dict(path=EXE, match="path", mode="tunnel")
NAME = dict(EXACT, match="name")
DIRECT = dict(EXACT, mode="direct")


class TestAppWatch(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name)
        self.proc = self.root / "proc"
        self.ns = self.proc / "self/ns/net"
        self.ns.parent.mkdir(parents=True)
        self.ns.touch()
        self.uid = os.getuid() or 1000
        if os.getuid() == 0:
            # Fake proc directories belong to the test account even as root.
            owner = patch.object(appwatch, "_belongs", return_value=True)
            owner.start()
            self.addCleanup(owner.stop)
        (self.root / "cgroup.controllers").touch()
        self.base = (self.root / apps._cgroup(self.uid)).parent
        for name in ("routeleap.slice", "routeleapdirect.slice"):
            folder = self.base / name
            folder.mkdir(parents=True)
            (folder / "cgroup.procs").touch()
        for mock in (patch.object(apps, "_CGROUP", self.root),
                     patch.object(appwatch, "_PROC", self.proc),
                     patch.object(apps, "_nft"),
                     patch.object(apps, "_local_networks", return_value=set())):
            mock.start()
            self.addCleanup(mock.stop)
        self.session = apps.AppRoutes(self.uid, "1.1.1.1", "10.99.0.1", 52123)
        self.session.start()
        apps._nft.reset_mock()

    def process(self, pid="113", exe=EXE, group="app.slice/app-gnome-demo-113.scope"):
        proc = self.proc / pid
        (proc / "ns").mkdir(parents=True)
        (proc / "ns/net").symlink_to(self.ns)
        (proc / "exe").symlink_to(exe)
        (proc / "status").write_text("Uid:\t" + "\t".join([str(self.uid)] * 4) + "\n")
        scope = self.base / group
        scope.mkdir(parents=True, exist_ok=True)
        (proc / "cgroup").write_text(f"0::/{scope.relative_to(self.root)}\n")
        with (scope / "cgroup.procs").open("a") as out:
            out.write(pid + "\n")
        return scope, proc

    def test_rule_validation(self):
        self.assertEqual(appwatch.validate_app_rules([EXACT, NAME]), [EXACT, NAME])
        for invalid in (None, {}, [{}], [dict(EXACT, foo="anything")], [EXACT, DIRECT],
                        [dict(EXACT, mode="allow")], [dict(NAME, match="*")],
                        [NAME, dict(NAME, path="/tmp/Game")],
                        [dict(EXACT, path=f"/opt/{n}") for n in range(33)]):
            with self.assertRaises(ValueError):
                appwatch.validate_app_rules(invalid)
        for bad in (None, "", "relative", "/", "//tmp/foo", "/tmp/../bin/app",
                    "/tmp/app\n", "/bin/sh", "/usr/bin/python3.12", "/usr/bin/konsole",
                    "/tmp/app (deleted)", "/bin/sudo", "/x/" + "x" * 4096):
            with self.assertRaises(ValueError):
                appwatch.validate_app_rules([dict(EXACT, path=bad)])

    def test_existing_new_and_stale_tokens(self):
        self.assertEqual(self.session.set_rules([EXACT])[0]["state"], "waiting")
        apps._nft.assert_not_called()
        folder, _ = self.process()
        row = self.session.refresh()[0]
        self.assertEqual(row["state"], "matched")
        self.assertEqual(row["count"], 1)
        self.assertRegex(row["scope"], "^matched-[0-9a-f]{32}$")
        self.assertIn('socket cgroupv2 level 5', apps._nft.call_args.args[0])
        self.assertNotIn(EXE, apps._nft.call_args.args[0])
        self.assertEqual(self.session.refresh()[0], row)
        apps._nft.assert_called_once()
        self.session.observe(row["scope"])
        self.assertIn("rlobs_tcp_tx", apps._nft.call_args.args[0])
        folder.rename(folder.with_name("gone.scope"))
        self.assertEqual(self.session.refresh()[0]["state"], "unavailable")
        self.assertIsNone(self.session.read_observation())
        with self.assertRaises(RuntimeError):
            self.session.observe(row["scope"])

    def test_exact_name_direct_precedence(self):
        self.process()
        self.process("114", "/home/app/Game", "app.slice/app-games.slice/app-shop.service")
        self.process("115", "/tmp/game", "app.slice/app-third.scope")
        self.assertEqual(self.session.set_rules([EXACT])[0]["count"], 1)
        a, b = self.session.set_rules([NAME, EXACT])
        self.assertEqual((a["count"], b["count"]), (2, 1))
        self.session.observe(a["scope"])
        self.assertEqual(apps._nft.call_args.args[0].count("socket cgroupv2"), 8)
        self.session.stop_observation()
        by_name, direct = self.session.set_rules([NAME, DIRECT])
        self.assertEqual(by_name["state"], "conflict")
        self.assertEqual((by_name["count"], direct["count"]), (1, 1))
        script = apps._nft.call_args.args[0]
        self.assertIn('oifname "rlwg0" meta mark set 0x524c02', script)
        self.assertEqual(script.count("meta mark set 0x524c01"), 1)
        self.session.set_rules([])
        self.assertTrue(apps._nft.call_args.args[0].startswith("flush chain ip rla_"))
        self.assertNotIn("add rule", apps._nft.call_args.args[0])

    def test_shared_shell_child_or_foreign_member_revokes_match(self):
        scope, _ = self.process()
        self.assertEqual(self.session.set_rules([EXACT])[0]["count"], 1)
        self.process("114", "/bin/bash")
        self.assertEqual(self.session.refresh()[0]["state"], "shared")
        self.assertEqual(self.session.app_status[0]["count"], 0)
        self.assertNotIn("add rule", apps._nft.call_args.args[0])
        (scope / "cgroup.procs").write_text("113\n")
        (scope / "child.scope").mkdir()
        self.assertEqual(self.session.refresh()[0]["count"], 0)

    def test_no_generic_session_or_untrusted_group(self):
        for i, name in enumerate(("init.scope", "session-2.scope",
                                 "app.slice/shell.scope", "app.slice/app-\";drop.scope",
                                 "app.slice/app-gnome\\x2dterminal.scope",
                                 "app.slice/app-other.scope/child.scope")):
            self.process(str(220 + i), group=name)
        self.assertEqual(self.session.set_rules([EXACT])[0]["state"], "shared")
        apps._nft.assert_not_called()

    def test_unstable_or_foreign_member(self):
        folder, proc = self.process()
        (proc / "status").write_text(f"Uid: {self.uid} 0 0 0\n")
        self.assertEqual(self.session.set_rules([EXACT])[0]["state"], "shared")
        (proc / "status").write_text("Uid: " + " ".join([str(self.uid)] * 4) + "\n")
        (proc / "ns/net").unlink()
        (proc / "ns/net").touch()
        self.assertEqual(self.session.refresh()[0]["count"], 0)
        with patch.object(appwatch, "_belongs", return_value=False):
            self.assertEqual(self.session.refresh()[0]["state"], "waiting")
        (folder / "cgroup.procs").write_text("99999\n")
        self.assertEqual(self.session.refresh()[0]["count"], 0)
        apps._nft.assert_not_called()

    def test_scanning_failure_removes_prior_policy(self):
        self.process()
        self.session.set_rules([EXACT])
        with patch.object(apps, "discover", side_effect=PermissionError()):
            with self.assertRaises(RuntimeError):
                self.session.refresh()
        self.assertEqual(self.session.app_status[0]["state"], "unavailable")
        self.assertNotIn("add rule", apps._nft.call_args.args[0])

    def test_scope_replaced_during_atomic_update(self):
        self.process()
        with patch.object(self.session, "_alive", side_effect=[True, False, True, True]):
            with self.assertRaises(RuntimeError):
                self.session.set_rules([EXACT])
        self.assertEqual(self.session.app_status[0]["state"], "unavailable")
        self.assertEqual(self.session._policy, {})
        self.assertEqual(apps._nft.call_count, 2)
        self.assertNotIn("add rule", apps._nft.call_args.args[0])

    def test_direct_panel_is_distinct(self):
        with patch.object(apps, "_user", return_value=self.uid), patch.object(
                apps.subprocess, "Popen") as spawn:
            scope = apps.launch("/bin/true", mode="direct").routeleap_scope
            self.assertIn("--slice=routeleapdirect.slice", spawn.call_args.args[0])
            self.assertRegex(scope, r"^rldirect-[0-9a-f]{32}\.scope$")
        self.process(group="routeleapdirect.slice/" + scope)
        self.assertEqual(self.session.set_rules([EXACT])[0]["state"], "conflict")
        self.session.observe(scope)
        self.assertIn("routeleapdirect.slice/" + scope, apps._nft.call_args.args[0])


if __name__ == "__main__":
    unittest.main()
