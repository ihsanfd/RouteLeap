# SPDX-License-Identifier: AGPL-3.0-only
"""Offscreen desktop controls, private temporary settings and a mocked session."""
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import Mock, patch

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
from PyQt5 import QtWidgets as W
from cryptography.fernet import Fernet
from routeleap import gui, preferences


class TestControls(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.app = W.QApplication.instance() or W.QApplication([])

    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        root = Path(temp.name)
        gui.vault._existing.cache_clear()
        self.addCleanup(gui.vault._existing.cache_clear)
        for stub in (patch.dict(os.environ, XDG_CONFIG_HOME=temp.name, XDG_RUNTIME_DIR=temp.name),
                     patch.object(gui.vault, "_secret", return_value=Fernet.generate_key()),
                     patch.object(gui.vault, "create", return_value="8" * 32)):
            stub.start()
            self.addCleanup(stub.stop)
        self.session = Mock()
        self.session.poll.return_value = []
        self.window = gui.Panel(self.session, root / "preferences/panel.json", enable_tray=False)
        self.window.timer.stop()
        self.addCleanup(self.window.close)
        self.window.save(profile="/demo/app.conf", language="en")
        self.window.translate()

    def test_routes_join_search_and_filter_live_rules_without_positional_keys(self):
        w = self.window
        w.save(rules=[dict(target="demo.org", mode="direct")], apps=["/opt/Game"],
               custom="direct other", cached=["new.org"])
        w.status = dict(state="ready", apps=True,
                        applications=[dict(path="/opt/Game", mode="tunnel", match="path", state="matched", count=1)],
                        items=[dict(target="new.org", source="learned", result="tunnel")])
        w.render()
        w.route_filter.setCurrentIndex(1)
        self.assertEqual(set(w.showing), {"new.org", "/opt/Game"})
        w.route_filter.setCurrentIndex(2)
        self.assertEqual(set(w.showing), {"demo.org", "other"})
        w.learned_search.setText("Other")
        self.assertEqual(w.showing, ["other"])
        w.learned_view.selectRow(0)
        self.assertFalse(w.learned_remove.isEnabled())
        w.learned_search.clear()
        w.route_filter.setCurrentIndex(3)
        self.assertEqual(w.showing, ["new.org"])
        w.learned_view.selectRow(0)
        w.learned_direct.click()
        self.assertIn(dict(target="new.org", mode="direct"), w.config["rules"])
        self.assertEqual(w.config["cached"], [])

    def test_pair_display_does_not_merge_policies_or_edits(self):
        w = self.window
        base, child = "demo.org", "www.demo.org"
        rules = [dict(target=base, mode="direct"), dict(target=child, mode="tunnel")]
        w.save(rules=rules)
        w.status = dict(state="ready", items=[dict(target=child, result="tunnel")])
        w.render()
        self.assertEqual(w.showing, ["demo.org (+ www)"])
        self.assertEqual(w.route_rows[0]["mode"], "mixed")
        self.assertIn("1/1", w.dns_state.text())
        w.route_filter.setCurrentIndex(2)
        self.assertEqual(w.showing, [base])
        w.route_filter.setCurrentIndex(0)
        w.learned_view.selectRow(0)
        with patch.object(W.QInputDialog, "getItem", return_value=(child, False)):
            w.learned_remove.click()
        self.assertEqual(w.config["rules"], rules)
        with patch.object(W.QInputDialog, "getItem", return_value=(child, True)):
            w.learned_remove.click()
        self.assertEqual(w.config["rules"], rules[:1])

    def test_change_and_forget_exact_app_in_combined_list(self):
        w = self.window
        w.save(apps=["/one/Game", "/two/Game"])
        w.learned_search.setText("/two/")
        w.learned_view.selectRow(0)
        w.learned_direct.click()
        self.assertEqual(w.config["app_choices"], {"/two/Game":dict(mode="direct", match="path")})
        w.learned_view.selectRow(0)
        w.learned_remove.click()
        self.assertEqual(w.config["apps"], ["/one/Game"])
        self.assertEqual(w.config["app_choices"], {})

    def test_tray_stops_only_active_session(self):
        w = self.window
        w.tray_tools(W.QMenu(w))
        self.assertFalse(w.tray_stop.isEnabled())
        w.emergency_stop()
        self.session.disconnect.assert_not_called()
        with patch.object(w, "restore"):
            w.tray_toggle.trigger()
            self.session.connect.assert_called_once()
            self.assertTrue(w.tray_stop.isEnabled())
            self.assertFalse(w.pick_app.isEnabled())
            w.status = dict(state="ready")
            w.render()
            self.assertEqual(w.tray_toggle.text(), "Disconnect")
            w.tray_stop.trigger()
            self.assertEqual(w.tabs.currentIndex(), 2)
            self.assertEqual(w.status["state"], "disconnecting")
            self.assertFalse(w.tray_toggle.isEnabled())
            w.emergency_stop()
            self.session.disconnect.assert_called_once()
            self.session.close.assert_not_called()

    def test_login_requires_distinct_opt_in_and_saved_profile(self):
        w = self.window
        w.tray_tools(W.QMenu(w))
        self.assertFalse(w.connect_login.isEnabled())
        w.tray_start.trigger()
        self.assertTrue(preferences.startup_state())
        self.assertFalse(preferences.login_connect())
        w.connect_at_login()
        self.session.connect.assert_not_called()
        w.connect_login.click()
        self.assertTrue(preferences.login_connect())
        self.assertIn("Exec=/usr/bin/routeleap --login\n", preferences.desktop_entry().read_text())
        w.save(profile="")
        w.connect_at_login()
        self.session.connect.assert_not_called()
        w.save(profile="/demo/authorized.conf")
        w.connect_at_login()
        w.connect_at_login()
        self.session.connect.assert_called_once_with("/demo/authorized.conf", [], False, False)
        w.tray_start.trigger()
        self.assertFalse(w.connect_login.isChecked())
        self.assertFalse(preferences.desktop_entry().exists())

    def test_unowned_login_entry_is_untouched(self):
        path = preferences.desktop_entry()
        path.parent.mkdir()
        path.write_text("custom")
        self.window.startup.click()
        self.assertFalse(self.window.startup.isChecked())
        self.assertEqual(path.read_text(), "custom")
        path.unlink()
        path.symlink_to(path.with_name("unknown"))
        with self.assertRaises(ValueError):
            preferences.startup(True, connect=True)
        self.assertTrue(path.is_symlink())

    def test_confirmation_by_name_and_stale_selection(self):
        w = self.window
        w.save(apps=["/opt/a/Game", "/opt/b/Game"], app_mode=True)
        w.apps.selectRow(0)
        with patch.object(W.QMessageBox, "question", return_value=W.QMessageBox.Cancel) as ask:
            w.set_app_choice(3)
            self.assertIn("2 saved paths", ask.call_args.args[2])
            self.assertEqual(ask.call_args.args[-1], W.QMessageBox.Cancel)
            self.assertEqual(w.app_choice.currentIndex(), 0)
            self.assertEqual(w.config["app_choices"], {})

        def changed(*args):
            w.apps.selectRow(1)
            return W.QMessageBox.Yes

        with patch.object(W.QMessageBox, "question", side_effect=changed):
            w.set_app_choice(3)
            self.assertEqual(w.config["app_choices"], {})
        with patch.object(W.QMessageBox, "question", return_value=W.QMessageBox.Yes):
            w.set_app_choice(3)
            self.assertEqual(w.config["app_choices"], {"/opt/b/Game": dict(mode="direct", match="name")})

    def test_app_identity_and_imported_direct_override(self):
        w = self.window
        w.save(apps=["/opt/a/One", "/opt/b/Game"], app_mode=True)
        w.status = dict(state="ready", apps=True, applications=[
            dict(path="/opt/b/Game", state="conflict", mode="tunnel", match="path"),
            dict(path="/Game", state="matched", mode="direct", match="name"),
            dict(path="/opt/a/One", state="shared", mode="tunnel", match="path")])
        w.render()
        w.apps.selectRow(1)
        self.assertEqual(w.app_state.text(), "Conflict")
        self.assertEqual(w.launch.text(), "Launch direct")
        self.assertIn("matched", w.observe.toolTip())
        w.apps.selectRow(0)
        self.assertEqual(w.app_state.text(), "Shared scope")
        self.assertEqual(w.launch.text(), "Launch in tunnel")

    def test_forget_updates_live_items_and_enables_offline_reset(self):
        w = self.window
        w.save(cached=["demo.org"])
        self.assertTrue(w.reset.isEnabled())
        w.status = dict(state="ready", items=[dict(target="demo.org", source="learned", result="tunnel")])
        w.render()
        w.learned_view.selectRow(0)
        w.learned_remove.click()
        self.session.forget.assert_called_once_with("demo.org")
        self.assertEqual(w.showing, [])
        self.assertEqual(w.config["cached"], [])

    def test_single_instance_restores_primary_and_releases_lock(self):
        primary = preferences.PanelInstance()
        self.addCleanup(primary.close)
        self.assertTrue(primary.claim())
        listener = Mock()
        primary.bind(listener)
        duplicate = preferences.PanelInstance()
        self.addCleanup(duplicate.close)
        self.assertFalse(duplicate.claim())
        for _ in range(5):
            self.app.processEvents()
        listener.assert_called_once()
        primary.close()
        self.assertTrue(duplicate.claim())

    def test_single_instance_never_replaces_regular_file_or_foreign_link(self):
        instance = preferences.PanelInstance()
        self.addCleanup(instance.close)
        instance.runtime.mkdir(mode=0o700)
        occupied = instance.runtime / "routeleap-panel.lock"
        occupied.write_text("keep")
        with self.assertRaises(OSError):
            instance.claim()
        self.assertEqual(occupied.read_text(), "keep")
        occupied.unlink()
        occupied.symlink_to(instance.runtime / "other")
        with self.assertRaises(OSError):
            instance.claim()
        self.assertTrue(occupied.is_symlink())


if __name__ == "__main__":
    unittest.main()
