# SPDX-License-Identifier: AGPL-3.0-only
"""Native widgets with a simulated Session. No tunnel or host preferences."""
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import Mock, patch

os.environ.setdefault('QT_QPA_PLATFORM', 'offscreen')
from PyQt5 import QtWidgets as W
from routeleap import gui


class PanelTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.app = W.QApplication.instance() or W.QApplication([])
        cls.app.setStyle('Fusion')

    def setUp(self):
        from cryptography.fernet import Fernet
        key = Fernet.generate_key()
        secrets = patch.object(gui.vault, "_secret", return_value=key)
        new = patch.object(gui.vault, "create", return_value="e"*32)
        gui.vault._existing.cache_clear()
        for fixture in (new, secrets):
            fixture.start()
            self.addCleanup(fixture.stop)
        self.addCleanup(gui.vault._existing.cache_clear)
        state = tempfile.TemporaryDirectory()
        self.addCleanup(state.cleanup)
        self.file = Path(state.name) / 'settings' / 'panel.json'
        self.session = Mock()
        self.session.poll.return_value = []
        self.window = gui.Panel(self.session, self.file, enable_tray=False)
        self.window.timer.stop()
        self.window.show()
        self.app.processEvents()
        self.addCleanup(self.window.close)

    def connected(self, **kwargs):
        self.window.save(profile='/demo/office.conf')
        self.window.connect_button.click()
        status = dict(event='status', state='ready', handshake=False, learned=0, apps=False)
        self.session.poll.return_value = [dict(status, **kwargs)]
        self.window.poll()

    def add(self, target, mode='tunnel'):
        self.window.entry.setText(target)
        self.window.mode.setCurrentIndex(gui.MODES.index(mode))
        self.window.add.click()

    def test_drop_only_accepts_one_local_file_while_idle(self):
        from routeleap import profiles_ui as ui
        mime = gui.C.QMimeData()
        valid = gui.C.QUrl.fromLocalFile('/home/user/test.CONF')
        for urls in ([], [valid, valid], [gui.C.QUrl('file://other/home/user/a.conf')],
                     [gui.C.QUrl('https://example.org/a.conf')], [gui.C.QUrl('file:///tmp/b.txt')]):
            mime.setUrls(urls)
            self.assertIsNone(ui.drop_path(self.window, mime))
        mime.setUrls([valid])
        self.assertEqual(ui.drop_path(self.window, mime), Path('/home/user/test.CONF'))
        self.window.status['state'] = 'retrying'
        self.assertIsNone(ui.drop_path(self.window, mime))

    def test_drop_cancel_store_duplicate_and_connect(self):
        from routeleap import profiles_ui as ui
        from test_profiles_ui import SAMPLE
        w = self.window
        path = self.file.parent.parent / 'Home.conf'
        path.write_text(SAMPLE)
        link = path.with_name('Link.conf')
        link.symlink_to(path)
        with patch.object(ui, 'drop_choice', return_value=None) as ask:
            self.assertFalse(ui.import_drop(w, link))
            ask.assert_not_called()
            self.assertFalse(ui.import_drop(w, path))
            self.assertIsNone(w.config['slots'][0])
            ask.return_value = 'save'
            self.assertTrue(ui.import_drop(w, path))
            self.assertEqual(w.config['slots'][0]['name'], path.name)
            self.assertNotIn(SAMPLE, self.file.read_text())
            ask.return_value = 'connect'
            self.assertFalse(ui.import_drop(w, path))
            self.session.connect.assert_not_called()
            self.assertTrue(w.save(active=-1, slots=[None] * 8))
            self.assertTrue(ui.import_drop(w, path))
            self.session.connect.assert_called_once()
        self.assertEqual(path.read_text(), SAMPLE)

    def test_drop_rejects_changed_state_during_confirmation(self):
        from routeleap import profiles_ui as ui
        from test_profiles_ui import SAMPLE
        path = self.file.parent.parent / 'Other.conf'
        path.write_text(SAMPLE)
        def race(*args):
            self.window.config['profile'] = '/tmp/different.conf'
            return 'connect'
        with patch.object(ui, 'drop_choice', side_effect=race):
            self.assertFalse(ui.import_drop(self.window, path))
        self.session.connect.assert_not_called()
        self.assertIsNone(self.window.config['slots'][0])

    def test_route_keyboard_search_and_both_results(self):
        from PyQt5.QtTest import QTest
        w = self.window
        self.add('example.com')
        self.add('www.example.com', 'direct')
        self.add('example.org')
        w.find_route.activated.emit()
        self.assertEqual(w.tabs.currentIndex(), 3)
        w.learned_search.setText('Example.com')
        QTest.keyClick(w.learned_search, gui.C.Qt.Key_Return)
        self.assertEqual(w.learned_view.rowCount(), 1)
        self.assertIn('www.example.com', w.route_detail.toolTip())
        self.assertIn('example.com', w.route_detail.text())
        w.clear_route.activated.emit()
        self.assertEqual(w.learned_view.rowCount(), 2)
        w.learned_search.setText('absent')
        self.assertTrue(w.route_detail.isHidden())

    def test_offline_doctor_and_safety_pause(self):
        w = self.window
        with patch.object(w.doctor, 'refresh') as refresh:
            w.diagnose.click()
            refresh.assert_called_once()
            self.session.diagnose.assert_not_called()
            self.connected()
            w.config['last_request'] = 'a' * 64
            self.assertTrue(w.cleanup.isEnabled())
            w.pause_recovery('dns')
            w.pause_recovery('network')
            self.session.disconnect.assert_called_once_with(False)
            self.assertFalse(w.resume_requested)
            self.assertEqual(w.status['state'], 'disconnecting')
            self.assertFalse(w.cleanup.isEnabled())
            self.assertEqual(w.tabs.currentIndex(), 2)
            self.session.poll.return_value = [dict(event='status', state='offline')]
            w.poll()
            self.assertEqual(w.status['state'], 'offline')
            self.assertTrue(w.cleanup.isEnabled())
            self.assertEqual(w.config['last_request'], '')

    def test_connect_and_cancel(self):
        w = self.window
        self.assertIn(gui.__version__.replace('-preview.', ' Preview '), w.windowTitle())
        self.assertTrue(w.connect_button.isEnabled())
        with patch.object(gui.profiles_ui, 'first_connection') as first:
            w.connect_button.click()
            first.assert_called_once_with(w)
            self.session.connect.assert_not_called()
        with patch.object(W.QFileDialog, 'getOpenFileName', return_value=('/demo/test.conf', '')):
            w.choose.click()
        w.connect_button.click()
        self.session.connect.assert_called_once_with('/demo/test.conf', [], False, False)
        self.assertFalse(w.choose.isEnabled())
        self.assertFalse(w.add.isEnabled())
        w.connect_button.click()
        self.session.disconnect.assert_called_once()
        self.session.poll.return_value = [dict(event='status', state='ready')]
        w.poll()
        self.assertEqual(w.status['state'], 'disconnecting')
        self.session.poll.return_value = [dict(event='status', state='offline')]
        w.poll()
        self.assertTrue(w.choose.isEnabled())

    def test_game_mode_excludes_whole_apps_and_persists(self):
        w = self.window
        w.app_mode.click()
        self.assertTrue(w.config['app_mode'])
        w.game.click()
        self.assertTrue(gui.read_config(self.file)['game'])
        self.assertFalse(w.app_mode.isChecked())
        self.assertFalse(w.app_mode.isEnabled())
        w.game.click()
        self.assertTrue(w.app_mode.isEnabled())
        w.game.click()
        self.connected()
        self.assertFalse(w.game.isEnabled())
        self.session.connect.assert_called_once_with('/demo/office.conf', [], False, True)

    def test_preferences_atomic_and_no_profile_contents(self):
        profile = self.file.parent.parent / 'home.conf'
        profile.write_text('PrivateKey=never_copy_to_settings')
        with patch.object(W.QFileDialog, 'getOpenFileName', return_value=(str(profile), '')):
            self.window.choose.click()
        self.add('EXAMPLE.ORG.')
        self.add('example.org', 'direct')
        self.assertEqual(self.file.stat().st_mode & 0o777, 0o600)
        blob = self.file.read_text()
        self.assertNotIn('never_copy', blob)
        self.assertNotIn('example.org', blob)
        self.assertEqual(gui.read_config(self.file)['rules'], [{'target': 'example.org', 'mode': 'direct'}])
        with patch.object(os, 'replace', side_effect=OSError()):
            self.add('demo.org')
        self.assertEqual(self.file.read_text(), blob)
        self.assertEqual(self.window.config, gui.read_config(self.file))

    def test_both_languages_render_and_persist(self):
        w = self.window
        self.add('8.8.8.8')
        for _ in range(2):
            w.lang.click()
            expected = 'Tünel' if w.config['language'] == 'tr' else 'Tunnel'
            self.assertEqual(w.rules.item(0, 1).text(), expected)
            self.assertEqual(w.config['language'], gui.read_config(self.file)['language'])
            for i in range(3):
                w.tabs.setCurrentIndex(i)
                self.app.processEvents()
                self.assertFalse(w.grab().isNull())

    def test_rule_validation(self):
        for invalid in ('file:///etc/hosts', 'https://test.org', 'local', 'user@demo.org',
                        '127.0.0.1', '10.0.0.1', 'fe80::1', 'a..com', 'example.org/subpath'):
            self.add(invalid)
        self.add('8.8.8.8', 'auto')
        self.assertEqual(self.window.config['rules'], [])
        self.add('büro.de', 'auto')
        self.assertEqual(self.window.config['rules'][0]['target'], 'xn--bro-hoa.de')

    def test_live_rule_removal_and_update(self):
        self.connected()
        self.add('demo.org', 'direct')
        self.session.update.assert_called_once_with([dict(target='demo.org', mode='direct')])
        self.window.remove.click()
        self.session.update.assert_called_with([])
        self.assertEqual(self.window.rules.rowCount(), 0)

    def test_reset_preserves_all_preferences(self):
        self.add('demo.org', 'auto')
        self.add('8.8.8.8', 'direct')
        self.connected(learned=1)
        snapshot = self.file.read_bytes()
        with patch.object(W.QMessageBox, 'question', return_value=W.QMessageBox.Cancel):
            self.window.reset.click()
        self.session.reset.assert_not_called()
        with patch.object(W.QMessageBox, 'question', return_value=W.QMessageBox.Yes):
            self.window.reset.click()
        self.session.reset.assert_called_once()
        self.assertEqual(snapshot, self.file.read_bytes())
        self.assertEqual(self.window.rules.rowCount(), 2)

    def test_updated_rule_does_not_inherit_prior_observation(self):
        self.add('demo.org')
        self.connected(items=[dict(target='demo.org', result='tunnel')])
        self.add('demo.org', 'direct')
        self.assertEqual(self.window.rules.item(0, 2).text(), self.window.name('pending'))

    def test_status_is_independent_from_manual_route(self):
        self.add('demo.org')
        self.connected(items=[dict(target='demo.org', result='conflict')], rx=2048)
        w = self.window
        self.assertEqual(w.rules.item(0, 1).text(), w.name('tunnel'))
        self.assertEqual(w.rules.item(0, 2).text(), w.name('conflict'))
        self.assertEqual(w.metrics[0][1].text(), w.t('Waiting', 'Bekleniyor'))
        self.assertEqual(w.metrics[2][1].text(), '2.0 KiB')
        w.diagnose.click()
        self.session.diagnose.assert_called_once()

    def test_apps_launch_requires_backend_support(self):
        w = self.window
        with patch.object(W.QFileDialog, 'getOpenFileName', return_value=('/usr/bin/true', '')):
            w.pick_app.click()
        self.assertFalse(w.launch.isEnabled())
        w.app_mode.click()
        self.connected(apps=False)
        self.assertFalse(w.launch.isEnabled())
        self.session.poll.return_value = [dict(event='status', state='ready', apps=True)]
        w.poll()
        w.launch.click()
        self.session.launch.assert_called_once_with('/usr/bin/true')
        w.forget.click()
        self.assertEqual(w.config['apps'], [])

    def test_observe_selection_never_launches_or_guesses(self):
        w = self.window
        w.save(apps=['/bin/a', '/bin/b'])
        w.apps.selectRow(1)
        self.assertFalse(w.observe.isEnabled())
        w.app_mode.click()
        self.connected(apps=False)
        self.assertFalse(w.observe.isEnabled())
        self.session.poll.return_value = [dict(event='status', state='ready', apps=True)]
        w.poll()
        self.session.observe.side_effect = ValueError('Launch here first')
        w.observe.click()
        self.session.observe.assert_called_once_with('/bin/b')
        self.session.launch.assert_not_called()
        self.assertTrue(w.app_counts.isHidden())
        self.assertIn('Launch here first', w.message.text())

    def test_observation_tcp_udp_attribution_stop_and_disconnect(self):
        w = self.window
        w.tabs.setCurrentIndex(1)
        w.save(apps=['/bin/game', '/bin/other'])
        w.apps.selectRow(0)
        w.app_mode.click()
        self.connected(apps=True)
        w.launch.click()
        w.observe.click()
        self.session.launch.assert_called_once_with('/bin/game')
        self.session.observe.assert_called_once_with('/bin/game')
        data = dict(executable='/bin/game', tcp_tx=41, tcp_rx=37, udp_tx=9, udp_rx=0,
                    remaining=42, finished=False)
        self.session.poll.return_value = [dict(event='status', state='ready', apps=True,
                                               observation=data)]
        w.poll()
        w.apps.selectRow(1)
        for _ in range(2):
            w.lang.click()
            content = w.app_counts.text()
            self.assertTrue(w.app_counts.isVisible())
            for value in ('/bin/game', 'IPv4', 'TCP  TX 41  RX 37', 'UDP  TX 9  RX 0',
                          w.t('42 s left', '42 sn kaldı')):
                self.assertIn(value, content)
            self.assertNotIn('/bin/other', content)
        self.assertNotIn('/bin/game', w.history.toPlainText())
        w.apps.clearSelection()
        w.observe.click()
        self.session.stop_observation.assert_called_once()
        self.session.observe.assert_called_once()
        self.session.poll.return_value = [dict(event='status', state='offline', apps=True,
                                               observation=data)]
        w.poll()
        self.assertEqual(w.app_counts.text(), '')
        self.assertEqual(w.app_counts.toolTip(), '')
        self.assertFalse(w.observe.isEnabled())

    def test_finished_observation_allows_new_sample_without_stopping(self):
        w = self.window
        w.save(apps=['/bin/app'])
        w.apps.selectRow(0)
        w.app_mode.click()
        self.connected(apps=True, observation=dict(executable='/bin/app', remaining=0,
                       finished=True, tcp_tx=0, tcp_rx=0, udp_tx=0, udp_rx=0))
        self.assertIn(w.t('Finished', 'Tamamlandı'), w.app_counts.text())
        w.observe.click()
        self.session.observe.assert_called_once_with('/bin/app')
        self.session.stop_observation.assert_not_called()
        w.connect_button.click()
        self.assertFalse(w.app_counts.isVisible())
        self.assertEqual(w.app_counts.text(), '')

    def test_errors_are_plain_and_redacted(self):
        w = self.window
        self.session.poll.return_value = [
            dict(event='error', message='<p>PrivateKey = VERY_PRIVATE_VALUE\nother key'),
            dict(event='info', message='A' * 43 + '=')]
        w.poll()
        msg = w.history.toPlainText()
        self.assertNotIn('VERY_PRIVATE', msg)
        self.assertNotIn('other key', msg)
        self.assertNotIn('A' * 32, msg)
        self.assertIn('<p>', msg)
        w.clear.click()
        self.assertEqual(w.history.toPlainText(), '')

    def test_temporary_without_keyring_and_no_silent_import(self):
        w = self.window
        with patch.object(gui.vault, "create", side_effect=gui.vault.Locked):
            self.assertFalse(w.save(slots=[None]*8))
            self.assertTrue(w.save(profile="/demo/temporary.conf"))
        self.assertTrue(w.readonly)
        self.assertFalse(self.file.exists())
        self.assertFalse(w.ensure_vault())

    def test_cached_sites_reset_offline_does_not_touch_scopes(self):
        w = self.window
        self.add('library.org')
        w.save(scopes=['library.org'], cached=['learned.org'])
        with patch.object(W.QMessageBox, 'question', return_value=W.QMessageBox.Yes):
            w.reset.click()
        self.session.reset.assert_not_called()
        config = gui.read_config(self.file)
        self.assertEqual(config['cached'], [])
        self.assertEqual(config['scopes'], ['library.org'])

    def test_coalesced_cache_and_doh(self):
        w = self.window
        self.assertFalse(w.doh.isChecked())
        w.doh.click()
        self.connected(items=[dict(target='learned.org', result='tunnel', source='learned')])
        self.assertTrue(self.session.options['doh'])
        self.assertFalse(w.doh.isEnabled())
        self.assertTrue(w.cache_timer.isActive())
        self.assertEqual(gui.read_config(self.file)['cached'], [])
        w.flush_cache()
        self.assertEqual(gui.read_config(self.file)['cached'], ['learned.org'])

    def test_malformed_file_is_preserved(self):
        self.file.parent.mkdir()
        self.file.write_text('{')
        self.file.chmod(0o600)
        w = gui.Panel(self.session, self.file, enable_tray=False)
        self.addCleanup(w.close)
        self.assertTrue(w.readonly)
        w.switch_language()
        self.assertEqual(self.file.read_text(), '{')

    def test_release_check_requires_click_and_confirmation(self):
        w = self.window
        with patch.object(gui.updates, 'start') as req, patch.object(
                gui.G.QDesktopServices, 'openUrl') as opened, patch.object(
                W.QMessageBox, 'question', return_value=W.QMessageBox.No) as ask:
            w.poll()
            w.lang.click()
            req.assert_not_called()
            w.check_updates.click()
            w.check_updates.click()
            req.assert_called_once()
            self.assertFalse(w.check_updates.isEnabled())
            req.call_args.args[1](True, 'linux-v1.2.3')
            ask.assert_called_once()
            opened.assert_not_called()
            self.assertTrue(w.check_updates.isEnabled())
            ask.return_value = W.QMessageBox.Open
            w.check_updates.click()
            req.call_args.args[1](True, 'linux-v1.2.3')
            opened.assert_called_once()
            self.assertEqual(opened.call_args.args[0].toString(),
                             'https://github.com/ihsanfd/RouteLeap/releases/tag/linux-v1.2.3')

    def test_opt_in_checks_never_open_or_install(self):
        w = self.window
        with patch.object(gui.updates, 'start') as req, patch.object(gui.update_ui, 'prompt') as prompt:
            w.scheduled_release()
            req.assert_not_called()
            w.auto_check.click()
            req.assert_called_once()
            req.call_args.args[1](True, 'linux-v1.2.3')
            self.assertIn('linux-v1.2.3', w.history.toPlainText())
            prompt.assert_not_called()
            w.scheduled_release()
            req.assert_called_once()
            w.save(last_check=w.config['last_check'] - gui.updates.INTERVAL)
            w.scheduled_release()
            self.assertEqual(req.call_count, 2)
            w.auto_check.click()
            req.return_value.abort.assert_called_once()
            req.call_args.args[1](False, None)
            self.assertFalse(w.release_timer.isActive())
            self.assertFalse(w.config['auto_check'])

    def test_upgrade_requires_disconnection_and_consent(self):
        w = self.window
        with patch.object(gui.update_ui, 'install') as install, patch.object(
                W.QMessageBox, 'question', return_value=W.QMessageBox.Cancel) as ask:
            w.release_result(True, 'linux-v1.2.3')
            install.assert_not_called()
            self.assertEqual(ask.call_args.args[-1], W.QMessageBox.Cancel)
            ask.return_value = W.QMessageBox.Yes
            w.release_result(True, 'linux-v1.2.3')
            install.assert_called_once_with(w, 'linux-v1.2.3')
            self.connected()
            w.release_result(True, 'linux-v1.2.3')
            self.assertFalse(ask.call_args.args[-2] & W.QMessageBox.Yes)
            install.assert_called_once()

    def test_updates_honor_stable_only_while_request_in_flight(self):
        w = self.window
        with patch.object(gui.updates, 'start') as req, patch.object(gui.update_ui, 'prompt') as prompt:
            w.check_updates.click()
            w.save(preview_updates=False)
            req.call_args.args[1](True, 'linux-v1.2.3-preview.1')
            prompt.assert_not_called()
            w.check_updates.click()
            self.assertIs(req.call_args.kwargs['previews'], False)
            req.call_args.args[1](True, 'linux-v1.2.3')
            prompt.assert_called_once_with(w, 'linux-v1.2.3')

    def test_upgrade_progress_cancel_error_and_result(self):
        w = self.window
        with patch.object(gui.C.QProcess, 'start') as start, patch.object(w, 'quit') as quit, patch.object(
                W.QMessageBox, 'information') as info, patch.object(W.QMessageBox, 'warning') as warn:
            for code in (gui.update_ui.upgrade.BLOCKED, gui.update_ui.upgrade.RESTORED,
                         gui.update_ui.upgrade.BROKEN, 0):
                gui.update_ui.install(w, 'linux-v1.2.3')
                start.assert_called_with('/usr/bin/pkexec', ['--disable-internal-agent',
                                         '/usr/lib/routeleap/upgrade', 'linux-v1.2.3'])
                self.assertTrue(w.upgrading)
                dialog = w.findChildren(gui.update_ui.Progress)[-1]
                dialog.reject()
                w.close()
                self.assertFalse(w.closed)
                self.assertTrue(dialog.isVisible())
                dialog.findChild(gui.C.QProcess).finished.emit(code, gui.C.QProcess.NormalExit)
                self.assertFalse(w.upgrading)
                self.assertFalse(dialog.isVisible())
            self.assertEqual(quit.call_count, 2)
            info.assert_called_once()
            warn.assert_called_once()

    def test_release_failure_recovers_and_close_aborts(self):
        w = self.window
        with patch.object(gui.updates, 'start') as req, patch.object(
                gui.G.QDesktopServices, 'openUrl') as opened:
            w.check_updates.click()
            req.call_args.args[1](False, None)
            self.assertTrue(w.check_updates.isEnabled())
            self.assertIn('GitHub', w.history.toPlainText())
            w.check_updates.click()
            req.call_args.args[1](True, None)
            opened.assert_not_called()
            w.check_updates.click()
            w.close()
            req.return_value.abort.assert_called_once()

    def test_close_without_tray_stops_session(self):
        self.connected()
        self.window.close()
        self.window.close()
        self.session.close.assert_called_once()


if __name__ == '__main__':
    unittest.main()
