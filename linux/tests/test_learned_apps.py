# SPDX-License-Identifier: AGPL-3.0-only
"""Learned application preferences and panel actions; fake secret store, no networking."""
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import Mock, patch

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
from PyQt5 import QtWidgets as W
from cryptography.fernet import Fernet
from routeleap import gui, preferences as prefs


def settings(**changes):
    config = dict(prefs.defaults(), apps=[], rules=[], app_mode=True, game=False)
    config.update(changes)
    return config


class LearnedRules(unittest.TestCase):
    def test_defaults_and_validation(self):
        self.assertFalse(prefs.defaults()["learn_apps"])
        self.assertEqual(prefs.validate(dict(rules=[], apps=[]))["learned_apps"], [])
        for paths in (None, {}, "bad", [1], ["/opt/App"] * 2, ["/opt/../App"], ["App"],
                      ["/usr/bin/python3"], ["/tmp/foo.desktop"], [f"/opt/a{i}" for i in range(17)]):
            with self.subTest(paths=paths), self.assertRaises(ValueError):
                prefs.validate(settings(learned_apps=paths))
        with self.assertRaises(ValueError):
            prefs.validate(settings(learn_apps=1))
        with self.assertRaises(ValueError):
            prefs.validate(settings(apps=["/opt/App"], learned_apps=["/opt/App"]))

    def test_pausing_keeps_exact_paths_while_game_and_app_mode_gate_routing(self):
        cfg = settings(learned_apps=["/opt/App"])
        self.assertEqual(prefs.options(cfg)["app_rules"], [dict(path="/opt/App", mode="tunnel", match="path")])
        self.assertNotIn("learn_apps", prefs.options(cfg))
        self.assertNotIn("learned_apps", prefs.options(cfg))
        for change in (dict(app_mode=False), dict(game=True)):
            self.assertEqual(prefs.app_rules(dict(cfg, **change)), [])

    def test_direct_by_name_and_manual_wins_without_matching_other_exact_paths(self):
        c = settings(apps=["/x/App", "/x/Other"], custom="direct Game",
                     app_choices={"/x/App": dict(mode="direct", match="name"),
                                  "/x/Other": dict(mode="direct", match="path")},
                     learned_apps=["/x/Other", "/y/Other", "/y/App", "/y/Game"])
        self.assertEqual(prefs.app_rules(c), [
            dict(mode="direct", path="/x/App", match="name"),
            dict(mode="direct", path="/x/Other", match="path"),
            dict(mode="direct", path="/Game", match="name"),
            dict(mode="tunnel", path="/y/Other", match="path")])
        c["app_choices"]["/x/App"]["mode"] = "tunnel"
        self.assertNotIn("/y/App", [r["path"] for r in prefs.app_rules(c)])

    def test_manual_limit_has_priority(self):
        cfg = settings(apps=[f"/opt/A{i}" for i in range(30)], custom="direct Game",
                       learned_apps=["/opt/Game", "/opt/B", "/opt/C"])
        rows = prefs.app_rules(cfg)
        self.assertEqual(len(rows), 32)
        self.assertEqual([r["path"] for r in rows[-2:]], ["/Game", "/opt/B"])
        cfg["apps"].append("/opt/Manual")
        self.assertEqual(len(prefs.app_rules(cfg)), 32)
        self.assertNotIn("/opt/B", [r["path"] for r in prefs.app_rules(cfg)])


class LearnedAppPanel(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.app = W.QApplication.instance() or W.QApplication([])

    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        gui.vault._existing.cache_clear()
        self.addCleanup(gui.vault._existing.cache_clear)
        for stub in (patch.dict(os.environ, XDG_CONFIG_HOME=temp.name, XDG_RUNTIME_DIR=temp.name),
                     patch.object(gui.vault, "_secret", return_value=Fernet.generate_key()),
                     patch.object(gui.vault, "create", return_value="9" * 32)):
            stub.start()
            self.addCleanup(stub.stop)
        self.session = Mock()
        self.session.poll.return_value = []
        self.w = gui.Panel(self.session, Path(temp.name)/"rl"/"panel.json", enable_tray=False)
        self.w.timer.stop()
        self.addCleanup(self.w.close)
        self.w.save(language="en")
        self.w.translate()

    def test_consent_requires_both_settings_and_cancel_is_default(self):
        w = self.w
        self.assertFalse(w.learn_apps.isEnabled())
        w.app_mode.click()
        self.assertFalse(w.learn_apps.isEnabled())
        w.learn.click()
        self.assertTrue(w.learn_apps.isEnabled())
        with patch.object(W.QMessageBox, "question", return_value=W.QMessageBox.Cancel) as ask:
            w.learn_apps.click()
            self.assertEqual(ask.call_args.args[-1], W.QMessageBox.Cancel)
            self.assertIn("/proc", ask.call_args.args[2])
            self.assertFalse(w.learn_apps.isChecked())
            ask.return_value = W.QMessageBox.Yes
            w.learn_apps.click()
            self.assertTrue(gui.read_config(w.path)["learn_apps"])
            w.learn_apps.click()
            self.assertFalse(gui.read_config(w.path)["learn_apps"])
            self.assertEqual(ask.call_count, 2)

    def test_promote_as_exact_manual_and_forget_live(self):
        w = self.w
        w.save(app_mode=True, learned_apps=["/opt/A", "/opt/B", "/opt/C"])
        w.status = dict(state="ready", apps=True, applications=[
            dict(path="/opt/A", match="path", mode="tunnel", count=1, state="matched")])
        w.render()
        w.route_filter.setCurrentIndex(3)
        self.assertEqual(w.route_rows[0]["key"], ("learned_app", "/opt/A"))
        self.assertEqual(w.route_rows[0]["result"], "Matched")
        self.assertTrue(w.reset.isEnabled())
        w.learned_view.selectRow(0)
        w.learned_direct.click()
        self.assertEqual(w.showing, ["/opt/B", "/opt/C"])
        w.learned_view.selectRow(0)
        w.learned_keep.click()
        w.learned_view.selectRow(0)
        w.learned_remove.click()
        self.assertEqual(w.showing, [])
        self.assertEqual(w.config["learned_apps"], [])
        self.assertEqual(w.config["apps"], ["/opt/A", "/opt/B"])
        self.assertEqual(self.session.watch.call_count, 3)
        self.session.watch.assert_called_with([dict(path="/opt/A", mode="direct", match="path"),
                                               dict(path="/opt/B", mode="tunnel", match="path")])
        self.session.forget.assert_not_called()
        self.assertNotIn(b"/opt/A", w.path.read_bytes())

    def test_exclusions_and_path_dedup(self):
        w = self.w
        w.save(app_mode=True, custom="direct App", learned_apps=["/opt/App", "/opt/Other"])
        w.route_filter.setCurrentIndex(2)
        w.learned_search.setText("/opt/")
        self.assertEqual(w.showing, ["/opt/App"])
        w.learned_view.selectRow(0)
        self.assertFalse(w.learned_keep.isEnabled())
        self.assertTrue(w.learned_remove.isEnabled())
        self.assertTrue(w.save_apps(["/opt/Other"], {}))
        self.assertEqual(gui.read_config(w.path)["learned_apps"], ["/opt/App"])

    def test_failed_save_keeps_learned_path_and_live_state(self):
        w = self.w
        w.save(app_mode=True, learned_apps=["/opt/Game"])
        w.status = dict(state="ready", apps=True)
        w.render()
        w.learned_view.selectRow(0)
        with patch.object(w, "save", return_value=False):
            w.learned_keep.click()
        self.assertEqual(w.config["learned_apps"], ["/opt/Game"])
        self.assertEqual(w.config["apps"], [])
        self.session.watch.assert_not_called()

    def test_learned_only_reset_preserves_manual_paths_and_exclusions(self):
        w = self.w
        choice = {"/opt/Manual": dict(match="path", mode="direct")}
        w.save(apps=["/opt/Manual"], app_mode=True, app_choices=choice,
               learned_apps=["/opt/Found"], custom="direct Example")
        w.status = dict(state="ready", apps=True)
        w.render()
        self.assertTrue(w.reset.isEnabled())
        with patch.object(W.QMessageBox, "question", return_value=W.QMessageBox.Yes):
            w.reset.click()
        self.assertEqual(w.config["learned_apps"], [])
        self.assertEqual(w.config["apps"], ["/opt/Manual"])
        self.assertEqual(w.config["app_choices"], choice)
        self.assertEqual(w.config["custom"], "direct Example")
        self.session.watch.assert_called_once_with([
            dict(path="/opt/Manual", mode="direct", match="path"),
            dict(path="/Example", mode="direct", match="name")])


if __name__ == "__main__":
    unittest.main()
