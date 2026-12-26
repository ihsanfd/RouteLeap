# SPDX-License-Identifier: AGPL-3.0-only
"""Temporary files and a fake keyring only."""
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import Mock, patch

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
from PyQt5 import QtWidgets as W
from cryptography.fernet import Fernet
from routeleap import erase, gui, preferences, vault


class TestErase(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.app = W.QApplication.instance() or W.QApplication([])

    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        home = Path(temp.name)
        self.external = home / "keep.conf"
        self.external.write_text("keep")
        self.key = Fernet.generate_key()
        self.slot = "a" * 32
        vault._existing.cache_clear()
        self.addCleanup(vault._existing.cache_clear)
        for stub in (patch.dict(os.environ, XDG_CONFIG_HOME=temp.name),
                     patch.object(vault, "_secret", return_value=self.key),
                     patch.object(vault, "create", return_value=self.slot),
                     patch.object(W.QMessageBox, "warning", return_value=W.QMessageBox.Yes)):
            stub.start()
            self.addCleanup(stub.stop)
        self.panel = p = Mock()
        p.t = lambda en, tr: en
        p.session.child = None
        p.readonly = p.closed = p.upgrading = False
        p.status = dict(state="offline")
        p.cache_timer.isActive.return_value = False
        p.path = gui.config_file()
        p.config = dict(preferences.defaults(), language="en", app_mode=False, game=False,
                        profile=str(self.external), apps=["/opt/App"], rules=[])
        gui.write_config(p.path, p.config)
        self.form = W.QWidget()
        erase.button(p, W.QVBoxLayout(self.form))
        erase.labels(p)
        erase.state(p)

    def tearDown(self):
        self.assertEqual(self.external.read_text(), "keep")

    def untouched(self):
        self.panel.quit.assert_not_called()
        self.assertFalse(any(c.args[0] == "clear" for c in vault._secret.call_args_list))

    def test_confirmed_erase_owned_data_only(self):
        p = self.panel
        preferences.startup(True, connect=True)
        backup = p.path.parent / "other"
        backup.write_text("preserve")
        p.erase_data.click()
        self.assertIn("1 application", W.QMessageBox.warning.call_args.args[2])
        self.assertEqual(W.QMessageBox.warning.call_args.args[-1], W.QMessageBox.Cancel)
        self.assertFalse(p.path.exists())
        self.assertFalse(preferences.desktop_entry().exists())
        vault._secret.assert_called_with("clear", self.slot)
        self.assertEqual(backup.read_text(), "preserve")
        p.quit.assert_called_once()

    def test_cancel_preserves_pending_cache(self):
        p = self.panel
        p.cache_timer.isActive.return_value = True
        p.config["cached"] = ["demo.org"]
        W.QMessageBox.warning.return_value = W.QMessageBox.Cancel
        p.erase_data.click()
        p.cache_timer.start.assert_called_once_with(2500)
        self.assertTrue(p.path.is_file())
        self.untouched()

    def test_live_or_pending_child_and_readonly_refused(self):
        p = self.panel
        p.status["state"] = "ready"
        erase.state(p)
        self.assertFalse(p.erase_data.isEnabled())
        erase._confirm(p)
        p.status["state"] = "offline"
        p.session.child = object()
        erase._confirm(p)
        p.session.child = None
        p.readonly = True
        erase._confirm(p)
        W.QMessageBox.warning.assert_not_called()
        self.untouched()

    def test_confirmation_race(self):
        p = self.panel
        def change(*_):
            gui.write_config(p.path, p.config)
            return W.QMessageBox.Yes
        W.QMessageBox.warning.side_effect = change
        p.erase_data.click()
        self.assertTrue(p.path.is_file())
        self.untouched()

    def test_wrong_slot_and_replaced_key_refused(self):
        p = self.panel
        p.config["_vault"] = "b" * 32
        p.erase_data.click()
        p.config["_vault"] = self.slot
        vault._secret.return_value = Fernet.generate_key()
        p.erase_data.click()
        W.QMessageBox.warning.assert_not_called()
        self.untouched()

    def test_tamper_and_symlink_refused(self):
        p = self.panel
        p.path.write_text("invalid")
        p.erase_data.click()
        self.assertEqual(p.path.read_text(), "invalid")
        p.path.unlink()
        p.path.symlink_to(self.external)
        p.erase_data.click()
        self.assertTrue(p.path.is_symlink())
        self.untouched()

    def test_unowned_login_entry_is_preserved(self):
        path = preferences.desktop_entry()
        path.parent.mkdir()
        path.write_text("custom")
        self.panel.erase_data.click()
        self.assertEqual(path.read_text(), "custom")
        self.panel.quit.assert_called_once()

    def test_keyring_failure_preserves_config(self):
        vault._secret.side_effect = lambda op, slot: self.key if op == "lookup" else self.fail_clear()
        self.panel.erase_data.click()
        self.assertTrue(self.panel.path.is_file())
        self.panel.quit.assert_not_called()

    @staticmethod
    def fail_clear():
        raise vault.Locked()


if __name__ == "__main__":
    unittest.main()
