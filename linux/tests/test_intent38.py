# SPDX-License-Identifier: AGPL-3.0-only
"""Qt and the real unprivileged protocol with fake Polkit pipes and keyring."""
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import Mock, patch

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
from cryptography.fernet import Fernet
from routeleap import client, gui, preferences, intent, vault
from test_client import PipeChild
from test_profile import BASE


class RequestTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.app = gui.W.QApplication.instance() or gui.W.QApplication([])

    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.conf = self.root / "wg.conf"
        self.conf.write_text(BASE)
        vault._existing.cache_clear()
        self.addCleanup(vault._existing.cache_clear)
        self.spawn = Mock(side_effect=self._spawn)
        for replacement in (patch.dict(os.environ, XDG_CONFIG_HOME=temp.name, XDG_RUNTIME_DIR=temp.name),
                            patch.object(vault, "_secret", return_value=Fernet.generate_key()),
                            patch.object(vault, "create", return_value="b"*32),
                            patch.object(client, "validate"),
                            patch.object(client.subprocess, "Popen", self.spawn)):
            replacement.start()
            self.addCleanup(replacement.stop)
        preferences.startup(True, connect=True)
        self.window = self.open_panel()
        self.assertTrue(self.window.save(profile=str(self.conf), language="en"))

    def open_panel(self):
        w = gui.Panel(client.Session(), enable_tray=False)
        w.timer.stop()
        self.addCleanup(w.close)
        return w

    def _spawn(self, *args, **kwargs):
        self.child = PipeChild()
        self.addCleanup(self.child.close)
        return self.child

    def send(self, window, event='status', **values):
        self.child.replies.write((json.dumps(dict(event=event, **values)) + '\n').encode())
        window.poll()

    def test_login_uses_exact_profile_and_stop_wins_across_launches(self):
        w = self.window
        w.connect_at_login()  # pre-0.3.8 explicit --login opt-in
        w.connect_at_login()
        self.assertEqual(self.spawn.call_count, 1)
        request = gui.read_config(w.path)['last_request']
        self.assertEqual(request, intent.fingerprint(-1, str(self.conf), BASE))
        self.assertNotIn(request, w.path.read_text())
        w.shutting_down = True
        w.close()
        second = self.open_panel()
        second.connect_at_login()
        self.assertEqual(self.spawn.call_count, 2)
        self.send(second, 'authorized')
        self.assertEqual(json.loads(self.child.requests.read(4096))["profile"], BASE)
        self.send(second, state='retrying', reason='peer_dns', retry_in=32)
        self.assertEqual(second.status['state'], 'retrying')
        second.emergency_stop()
        self.assertEqual(gui.read_config(w.path)['last_request'], '')
        self.send(second, state='ready', verified=True)
        self.assertEqual(second.status['state'], 'disconnecting')
        self.child.finish(0)
        second.poll()
        second.connect_at_login()
        second.close()
        third = self.open_panel()
        third.connect_at_login()
        self.assertEqual(self.spawn.call_count, 2)

    def test_manual_disconnect_and_explicit_quit_clear_request(self):
        w = self.window
        w.toggle()
        self.send(w, 'authorized')
        self.send(w, state='ready')
        w.toggle()
        self.assertEqual(gui.read_config(w.path)['last_request'], '')
        self.child.finish(0)
        w.poll()
        w.toggle()
        self.assertTrue(gui.read_config(w.path)['last_request'])
        with patch.object(gui.W.QApplication, 'quit'):
            w.quit()
        self.assertEqual(gui.read_config(w.path)['last_request'], '')

    def test_replaced_external_profile_requires_manual_confirmation(self):
        w = self.window
        w.toggle()
        w.shutting_down = True
        w.close()
        self.conf.write_text(BASE.replace('51820', '51821'))
        second = self.open_panel()
        second.connect_at_login()
        self.assertTrue(second.action_needed)
        self.assertIsNone(second.session.child)
        self.assertEqual(self.spawn.call_count, 1)
        second.toggle()
        self.assertEqual(self.spawn.call_count, 2)
        self.assertFalse(second.action_needed)

    def test_retry_updates_one_session_and_sends_no_secrets_in_summary(self):
        w = self.window
        w.toggle()
        self.send(w, 'authorized')
        self.child.requests.read(4096)
        w.hide()
        self.send(w, state='retrying', reason='network', retry_in=59)
        self.assertFalse(w.try_button.isHidden())
        self.assertIn('Next retry', w.report_line.text())
        self.assertIn('Route unavailable', w.report_line.text())
        w.try_button.click()
        w.poll()
        self.assertEqual(json.loads(self.child.requests.read(4096)), {"op": "try_now"})
        with patch.object(w, 'notify_change') as notice:
            w.recovery_since -= 65
            w.poll()
            w.poll()
            notice.assert_called_once()
        self.send(w, state='ready', verified=True)
        self.assertTrue(w.try_button.isHidden())
        self.assertFalse(w.notified)
        w.copy_summary()
        report = self.app.clipboard().text()
        for value in (str(self.conf), '198.51.100.1', 'PrivateKey', w.config["last_request"]):
            self.assertNotIn(value, report)
        self.assertIn('network', report)
        self.assertIn('verified', report)
        self.assertIn('Last success', report)
        self.assertIn('Tunnel verified', report)
        self.assertIn('Last error', report)
        w.switch_language()
        self.assertIn('Sonraki deneme', w.report_line.text())
        self.assertIn('Tünel doğrulandı', w.report_line.text())
        self.assertEqual(self.spawn.call_count, 1)
        for _ in range(200):
            w.record('network')
            w.record('ready')
        self.assertEqual(len(w.config['session_events']), 192)
        w.clear_log()
        self.assertEqual(gui.read_config(w.path)['session_events'], [])

    def test_denied_authorization_does_not_create_a_prompt_loop(self):
        w = self.window
        w.connect_at_login()
        self.child.finish(127)
        w.poll()
        for _ in range(10):
            w.connect_at_login()
            w.poll()
        self.assertEqual(self.spawn.call_count, 1)
        self.assertTrue(w.action_needed)
        self.assertEqual(w.state.text(), 'Action required')

    def test_managed_profile_change_invalidates_request(self):
        w = self.window
        slots = [dict(name="a", text=BASE), dict(name="b", text=BASE)] + [None]*6
        self.assertTrue(w.save(slots=slots, active=0, profile=''))
        w.toggle()
        self.assertEqual(w.config['last_request'], intent.fingerprint(0, '', BASE))
        self.child.finish(1)
        w.poll()
        self.assertTrue(w.save(active=1))
        self.assertEqual(gui.read_config(w.path)['last_request'], '')

    def test_stop_write_failure_downgrades_only_owned_autostart(self):
        w = self.window
        w.toggle()
        with patch.object(gui, 'write_config', side_effect=PermissionError):
            w.toggle()
        self.assertEqual(w.status['state'], 'disconnecting')
        self.assertTrue(preferences.startup_state())
        self.assertFalse(preferences.login_connect())

    def test_second_login_launcher_honors_existing_intent_once(self):
        w = self.window
        owner = preferences.PanelInstance()
        self.addCleanup(owner.close)
        self.assertTrue(owner.claim())
        restore = Mock()
        owner.bind(restore, w.connect_at_login)
        late = preferences.PanelInstance()
        self.addCleanup(late.close)
        self.assertFalse(late.claim(login=True))
        for _ in range(5):
            self.app.processEvents()
        self.assertEqual(self.spawn.call_count, 1)
        self.child.finish(126)
        w.poll()
        self.assertEqual(gui.read_config(w.path)['last_request'], '')
        self.assertFalse(late.claim(login=True))
        for _ in range(5):
            self.app.processEvents()
        self.assertEqual(self.spawn.call_count, 1)
        restore.assert_not_called()

    def test_invalid_records_fail_closed(self):
        d = self.window.config
        for change in (dict(last_request='bad'), dict(last_request=False),
                       dict(session_events=[[12, 'https://invalid.example.org']])):
            with self.assertRaises(ValueError):
                preferences.validate(dict(d, **change))


if __name__ == '__main__':
    unittest.main()
