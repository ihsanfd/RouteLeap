# SPDX-License-Identifier: AGPL-3.0-only
"""The registration transport is mocked for every test, including the worker."""
import base64
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import Mock, patch

os.environ.setdefault('QT_QPA_PLATFORM', 'offscreen')
from routeleap import profiles_ui as ui

W = ui.W
C = ui.C
PRIVATE = base64.b64encode(b'1' * 32).decode()
PUBLIC = base64.b64encode(b'2' * 32).decode()
SAMPLE = f"""[Interface]
Address = 10.0.0.2/24
PrivateKey = {PRIVATE}
[Peer]
PublicKey = {PUBLIC}
AllowedIPs = 0.0.0.0/0
Endpoint = 198.51.100.1:51820
"""


class ProfilesTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.app = W.QApplication.instance() or W.QApplication([])

    def setUp(self):
        guard = patch.object(ui.enroll, 'register', return_value=SAMPLE)
        self.register = guard.start()
        self.addCleanup(guard.stop)
        p = self.panel = W.QWidget()
        self.addCleanup(p.close)
        p.config = dict(active=-1, slots=[None] * 8, profile='/private/external.conf')
        p.status, p.readonly = dict(state='offline'), False
        p.t = lambda en, tr: en
        p.log = Mock()
        p.ensure_vault = Mock(return_value=True)
        p.save = Mock(side_effect=lambda **change: p.config.update(change) is None)
        self.dialog = ui.Profiles(p)
        self.dialog.show()
        self.addCleanup(self.dialog.close)

    def test_import_select_delete_preserves_original(self):
        d, p = self.dialog, self.panel
        with tempfile.TemporaryDirectory() as td:
            file = Path(td) / 'home.conf'
            file.write_text(SAMPLE)
            with patch.object(W.QFileDialog, 'getOpenFileName', return_value=(str(file), '')):
                d.entries.setCurrentRow(4)
                d.add.click()
                self.assertEqual(p.config['active'], 4)
                self.assertEqual(p.config['profile'], '')
                self.assertEqual(p.config['slots'][4], dict(name='home.conf', text=SAMPLE))
                self.assertNotIn(td, str(p.config))
                self.assertNotIn(PRIVATE, d.entries.item(4).text())
                d.add.click()
            self.assertEqual(p.config['active'], 0)
            d.entries.setCurrentRow(4)
            with patch.object(W.QMessageBox, 'question', return_value=W.QMessageBox.Cancel) as ask:
                d.remove.click()
                self.assertIsNotNone(p.config['slots'][4])
                ask.return_value = W.QMessageBox.Yes
                d.remove.click()
                self.assertIsNone(p.config['slots'][4])
                self.assertEqual(p.config['active'], 0)
                d.entries.setCurrentRow(0)
                d.remove.click()
                self.assertEqual(p.config['active'], -1)
            self.assertEqual(file.read_text(), SAMPLE)
            self.assertNotIn(td, str(p.log.call_args_list))
            self.assertNotIn(PRIVATE, str(p.log.call_args_list))

    def test_full_vault_choices_and_activation(self):
        d, p = self.dialog, self.panel
        p.config['slots'] = [dict(name=f'Profile {i}', text=SAMPLE) for i in range(8)]
        d.refresh(7)
        self.assertFalse(d.add.isEnabled())
        self.assertFalse(d.warp.isEnabled())
        d.register()
        self.register.assert_not_called()
        d.use.click()
        self.assertEqual(p.config['active'], 7)
        self.assertEqual(p.config['profile'], '')
        self.assertEqual(d.result(), W.QDialog.Accepted)

    def test_no_import_if_readonly_or_connected(self):
        d, p = self.dialog, self.panel
        with patch.object(W.QFileDialog, 'getOpenFileName') as pick, patch.object(ui.Consent, 'exec_') as ask:
            for p.readonly, p.status['state'] in [(True, 'offline'), (False, 'ready')]:
                d.refresh(0)
                d.import_file()
                d.register()
                self.assertFalse(d.add.isEnabled())
                self.assertFalse(d.warp.isEnabled())
            pick.assert_not_called()
            ask.assert_not_called()
            p.save.assert_not_called()
            self.register.assert_not_called()

    def test_save_failure_and_invalid_file_never_expose_values(self):
        d, p = self.dialog, self.panel
        p.save.side_effect = None
        p.save.return_value = False
        with patch.object(W.QFileDialog, 'getOpenFileName', return_value=('/private/a.conf', '')), patch.object(
                ui.client, 'read_profile', side_effect=[ValueError(PRIVATE), SAMPLE]):
            d.add.click()
            p.save.assert_not_called()
            d.add.click()
            p.save.assert_called_once()
            self.assertEqual(p.config['slots'], [None] * 8)
            self.assertEqual(p.config['profile'], '/private/external.conf')
            self.assertNotIn('/private/', str(p.log.call_args_list))
            self.assertNotIn(PRIVATE, str(p.log.call_args_list))

    def test_conditions_and_vault_before_network(self):
        d, p = self.dialog, self.panel
        for language in (0, 1):
            dialog = ui.Consent(d, lambda *texts: texts[language])
            self.assertIn(ui.enroll.TERMS, ' '.join(l.text() for l in dialog.findChildren(W.QLabel)))
            self.assertFalse(dialog.confirm.isEnabled())
            dialog.accept()
            self.assertNotEqual(dialog.result(), W.QDialog.Accepted)
            dialog.agree.click()
            dialog.confirm.click()
            self.assertEqual(dialog.result(), W.QDialog.Accepted)
        with patch.object(ui.Consent, 'exec_', return_value=W.QDialog.Rejected) as ask:
            d.warp.click()
            p.ensure_vault.assert_not_called()
            ask.return_value = W.QDialog.Accepted
            p.ensure_vault.return_value = False
            d.warp.click()
            p.ensure_vault.assert_called_once()
        p.save.assert_not_called()
        self.register.assert_not_called()

    def test_registration_on_worker_uses_local_copy_only(self):
        d, p = self.dialog, self.panel
        with patch.object(ui.Consent, 'exec_', return_value=W.QDialog.Accepted):
            d.entries.setCurrentRow(7)
            d.warp.click()
            self.assertFalse(d.warp.isEnabled())
            d.close()
            self.assertTrue(d.isVisible())
            self.assertTrue(d.worker.wait(3000))
            self.app.processEvents()
        self.register.assert_called_once_with(accepted=True)
        self.assertEqual(p.config['slots'][7], dict(name='Cloudflare WARP', text=SAMPLE))
        self.assertIsNone(d.worker)
        self.assertEqual(p.config['active'], 7)
        self.assertEqual(p.config['profile'], '')
        self.assertNotIn(PRIVATE, str(p.log.call_args_list))

    def test_registration_error_does_not_leak_provider_response(self):
        self.register.side_effect = ValueError(PRIVATE)
        d, p = self.dialog, self.panel
        with patch.object(ui.Consent, 'exec_', return_value=W.QDialog.Accepted):
            d.warp.click()
            self.assertTrue(d.worker.wait(3000))
            self.app.processEvents()
        p.save.assert_not_called()
        self.assertTrue(d.warp.isEnabled())
        self.assertNotIn(PRIVATE, str(p.log.call_args_list))
        self.assertNotIn(PRIVATE, d.note.text())
