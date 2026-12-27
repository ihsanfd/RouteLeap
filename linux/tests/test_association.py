# SPDX-License-Identifier: AGPL-3.0-only
"""Synthetic procfs fixtures only. No real process or network enumeration."""
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from routeleap import association as assoc


class AssociationTests(unittest.TestCase):
    def setUp(self):
        work = Path(self.enterContext(tempfile.TemporaryDirectory(dir=Path.cwd()))).resolve()
        self.root = work / "proc"
        self.app = work / "SamplePlayer"
        self.app.write_bytes(b"\x7fELF\x02\x01" + bytes(10) + b"\x03\x00\x3e\x00")
        self.app.chmod(0o700)
        self.uid = os.getuid()
        self.enterContext(patch.object(assoc, "_PROC", self.root))
        self.enterContext(patch.object(assoc, "_APP_ROOTS", (str(work) + "/",)))
        self.enterContext(patch.object(assoc, "_user", return_value=self.uid))
        # The CI checkout can belong to a shared group. Verify the fixture
        # itself without depending on ownership of its unrelated ancestors.
        verify = assoc._trusted_parent
        self.enterContext(patch.object(assoc, "_trusted_parent", side_effect=lambda p, u:
                                      p != work or verify(p, u)))
        self.enterContext(patch.object(assoc, "_socket", side_effect=lambda f: int(Path(f).read_text())))
        self.ns = self.root / "self/ns/net"
        self.ns.parent.mkdir(parents=True)
        self.ns.touch()
        self.table = self.root / "net/tcp"
        self.table.parent.mkdir(parents=True)
        self.table.write_text("header\n" + self.row() + self.row("08080808", 101))
        self.proc = self.process(100, [100, 101])

    def row(self, target="04030201", inode=100, state="01", port="01BB", uid=None):
        return (f" 0: 0100007F:AAAA {target}:{port} {state} 0:0 0:0 0 "
                f"{self.uid if uid is None else uid} 0 {inode} 1 0\n")

    def process(self, pid, inodes):
        proc = self.root / str(pid)
        (proc / "ns").mkdir(parents=True)
        (proc / "ns/net").symlink_to(self.ns)
        (proc / "status").write_text("Uid:\t" + "\t".join([str(self.uid)] * 4) + "\n")
        (proc / "exe").symlink_to(self.app)
        (proc / "fd").mkdir()
        for fd, inode in enumerate(inodes):
            (proc / "fd" / str(fd)).write_text(str(inode))
        return proc

    def test_only_matching_established_tcp_443(self):
        exact = str(self.app)
        self.assertTrue(assoc.eligible(exact))
        self.assertEqual(assoc.snapshot({"1.2.3.4"}), [(exact, "1.2.3.4")])
        self.assertEqual(assoc.snapshot({"8.8.8.8", "1.2.3.4"}),
                         [(exact, "1.2.3.4"), (exact, "8.8.8.8")])
        for row in (self.row(state="02"), self.row(port="0050"), self.row(uid=self.uid + 1),
                    self.row(inode=0), self.row(inode=200), self.row("0100007F")):
            self.table.write_text("header\n" + row)
            self.assertEqual(assoc.snapshot({"1.2.3.4", "127.0.0.1"}), [])

    def test_dual_stack_ownership_and_bounded_scan(self):
        ip = "2606:4700:4700::1112"
        key = "00470626000000470000000012110000"
        table6 = self.table.with_name("tcp6")
        table6.write_text("header\n" + self.row(key, 101))
        self.table.write_text("header\n" + self.row())
        self.assertEqual(assoc.snapshot([ip, "1.2.3.4"]),
                         [(str(self.app), "1.2.3.4"), (str(self.app), ip)])
        self.assertEqual(assoc.snapshot([ip + "%test", "::ffff:1.2.3.4", "fc00::1"]), [])
        with patch.object(assoc, "_MAX_ROWS", 1):
            self.assertEqual(assoc.snapshot([ip, "1.2.3.4"]), [])
        table6.write_text("header\n" + self.row(key, 100))
        self.assertEqual(assoc.snapshot([ip, "1.2.3.4"]), [])

    def test_interpreters_browsers_tools_and_scripts(self):
        for name in ("bash", "curl", "Firefox", "chrome", "brave-browser", "python3.11",
                     "nodejs", "systemd", "ssh", "electron", "wine64", "ld-linux.so", "steamwebhelper"):
            other = self.app.with_name(name)
            self.app.rename(other)
            self.assertFalse(assoc.eligible(str(other)), name)
            other.rename(self.app)
        self.app.write_bytes(b"#!/usr/bin/env python3\nprint('sample')")
        self.assertFalse(assoc.eligible(str(self.app)))

    def test_unsafe_aliases_permissions_and_replaced_exe(self):
        self.app.parent.chmod(0o770)
        self.assertFalse(assoc.eligible(str(self.app)))
        self.app.parent.chmod(0o700)
        link = self.app.with_name("Alias")
        link.symlink_to(self.app)
        self.assertFalse(assoc.eligible(str(link)))
        link.unlink()
        os.link(self.app, link)
        self.assertFalse(assoc.eligible(str(self.app)))
        link.unlink()
        for mode in (0o600, 0o722, 0o4700, 0o2700):
            self.app.chmod(mode)
            self.assertFalse(assoc.eligible(str(self.app)))
        self.app.chmod(0o700)
        (self.proc / "exe").unlink()
        (self.proc / "exe").symlink_to(str(self.app) + " (deleted)")
        self.assertFalse(assoc.snapshot(["1.2.3.4"]))

    def test_inherited_socket_and_uid_or_namespace_mismatch(self):
        self.process(101, [100])
        self.assertFalse(assoc.snapshot(["1.2.3.4"]))
        (self.proc / "status").write_text("Uid:\t123\t456\t789\t123\n")
        self.assertFalse(assoc.snapshot(["8.8.8.8"]))
        (self.proc / "status").write_text("Uid:\t" + "\t".join([str(self.uid)] * 4) + "\n")
        (self.proc / "ns/net").unlink()
        (self.proc / "ns/net").touch()
        self.assertFalse(assoc.snapshot(["8.8.8.8"]))

    def test_stale_connection_and_owner_recheck(self):
        with patch.object(assoc, "_tcp", side_effect=[{100: "1.2.3.4"}, {}]):
            self.assertFalse(assoc.snapshot(["1.2.3.4"]))
        with patch.object(assoc, "_socket", side_effect=[100, 101, None]):
            self.assertFalse(assoc.snapshot(["1.2.3.4"]))
        with patch.object(assoc, "_owner", side_effect=[("path", 1), ("path", 2)]):
            self.assertFalse(assoc.snapshot(["1.2.3.4"]))

    def test_limits_and_failure(self):
        for value in ([], ["1.2.3.4"] * 2049, ["224.0.0.1"], ["foo.org"], ["::1"], [1], None):
            self.assertFalse(assoc.snapshot(value))
        with patch.object(assoc, "_MAX_FDS", 1):
            self.assertFalse(assoc.snapshot(["1.2.3.4"]))
        with patch.object(assoc, "_MAX_SECONDS", -1):
            self.assertFalse(assoc.snapshot(["1.2.3.4"]))
        with patch.object(assoc, "_MAX_ROWS", 1):
            self.assertFalse(assoc.snapshot(["1.2.3.4"]))
        self.table.unlink()
        self.assertFalse(assoc.snapshot(["1.2.3.4"]))


class PrivilegeTests(unittest.TestCase):
    def test_refuse_root_and_privilege_mismatch(self):
        for uid, effective in ((0, 0), (1000, 0), (1000, 1001)):
            with patch.object(assoc.os, "getuid", return_value=uid), \
                    patch.object(assoc.os, "geteuid", return_value=effective), \
                    patch.object(assoc, "_tcp") as read:
                self.assertFalse(assoc.snapshot(["1.2.3.4"]))
                self.assertFalse(assoc.eligible("/opt/Games/SamplePlayer"))
                read.assert_not_called()
