# SPDX-License-Identifier: AGPL-3.0-only
"""Manage encrypted WireGuard profile copies in the user's desktop session."""
from pathlib import Path

from PyQt5 import QtCore as C, QtWidgets as W

from . import client, enroll
from .profile import parse_profile


def _button(text, callback, primary=False):
    button = W.QPushButton(text)
    button.setAutoDefault(False)
    if primary:
        button.setObjectName('primary')
    button.clicked.connect(lambda: callback())
    return button


def _text(text):
    label = W.QLabel(text)
    label.setTextFormat(C.Qt.PlainText)
    label.setWordWrap(True)
    return label


class Consent(W.QDialog):
    def __init__(self, parent, t):
        super().__init__(parent)
        self.setWindowTitle(t('Register for Cloudflare WARP', 'Cloudflare WARP kaydı'))
        self.resize(480, 280)
        layout = W.QVBoxLayout(self)
        layout.setSpacing(13)
        layout.addWidget(_text(t(
            'This unofficial integration requests a new device registration from Cloudflare. '
            'Cloudflare sees your IP address and receives a generated public key, “Linux PC”, '
            'the en_US locale, WireGuard settings and the time of your acceptance. '
            'The private key stays on this device.',
            'Bu resmî olmayan entegrasyon Cloudflare’a yeni cihaz kaydı isteği gönderir. '
            'Cloudflare IP adresinizi görür. Üretilen açık anahtar, “Linux PC”, en_US dil ayarı, '
            'WireGuard bilgileri ve onay zamanı iletilir. Özel anahtar bu cihazda kalır.')))
        layout.addWidget(_text(t(
            'When connected, Cloudflare carries your tunneled traffic. '
            'Removing the local profile does not unregister the device at Cloudflare.',
            'Bağlandığınızda tünel trafiğini Cloudflare taşır. Yerel profili silmek '
            'Cloudflare’daki cihaz kaydını kaldırmaz.')))
        terms = W.QLabel('<a href="' + enroll.TERMS + '">' + t(
            'Read the Cloudflare terms', 'Cloudflare koşullarını oku') + '</a>')
        terms.setOpenExternalLinks(True)
        terms.setTextInteractionFlags(C.Qt.TextBrowserInteraction)
        layout.addWidget(terms)
        self.agree = W.QCheckBox(t('I accept the Cloudflare terms.', 'Cloudflare koşullarını kabul ediyorum.'))
        layout.addWidget(self.agree)
        buttons = W.QHBoxLayout()
        buttons.addStretch()
        buttons.addWidget(_button(t('Cancel', 'İptal'), self.reject))
        self.confirm = _button(t('Register device', 'Cihazı kaydet'), self.accept, True)
        self.confirm.setEnabled(False)
        self.agree.toggled.connect(self.confirm.setEnabled)
        buttons.addWidget(self.confirm)
        layout.addLayout(buttons)

    def accept(self):
        if self.agree.isChecked():
            super().accept()


class Registration(C.QThread):
    profile = None

    def run(self):
        try:
            text = enroll.register(accepted=True)
            parse_profile(text)
            self.profile = text
        except Exception:
            # Neither response bodies nor provider errors belong in the UI.
            self.profile = None


class Profiles(W.QDialog):
    def __init__(self, panel):
        super().__init__(panel)
        self.panel, self.t = panel, panel.t
        self.worker = self.pending = None
        t = self.t
        self.setWindowTitle(t('WireGuard profiles', 'WireGuard profilleri'))
        self.resize(520, 490)
        layout = W.QVBoxLayout(self)
        layout.setSpacing(12)
        layout.setContentsMargins(18, 18, 18, 18)
        layout.addWidget(_text(t(
            'Save up to eight encrypted profiles on this device. Importing selects a local copy. '
            'The original file stays unchanged.',
            'Bu cihazda sekiz şifreli profil saklayabilirsiniz. İçe aktardığınız yerel kopya seçilir. '
            'Özgün dosyanız değişmez.')))
        self.entries = W.QListWidget()
        self.entries.setStyleSheet('QListWidget {background:white;border:1px solid #c9dbd6;border-radius:7px;}'
                                   'QListWidget::item {padding:7px;}'
                                   'QListWidget::item:selected {background:#dff4eb;color:#075947;}')
        self.entries.setTextElideMode(C.Qt.ElideMiddle)
        self.entries.currentRowChanged.connect(self.buttons)
        self.entries.itemDoubleClicked.connect(lambda _: self.activate())
        layout.addWidget(self.entries, 1)
        actions = W.QHBoxLayout()
        self.add = _button(t('Import .conf', '.conf içe aktar'), self.import_file)
        self.warp = _button(t('Register for WARP…', 'WARP’a kaydol…'), self.register)
        self.remove = _button(t('Delete copy', 'Kopyayı sil'), self.delete)
        actions.addWidget(self.add)
        actions.addWidget(self.warp)
        actions.addStretch()
        actions.addWidget(self.remove)
        layout.addLayout(actions)
        self.note = _text('')
        layout.addWidget(self.note)
        actions = W.QHBoxLayout()
        self.cancel = _button(t('Close', 'Kapat'), self.reject)
        self.use = _button(t('Select profile', 'Profili seç'), self.activate, True)
        actions.addStretch()
        actions.addWidget(self.cancel)
        actions.addWidget(self.use)
        layout.addLayout(actions)
        self.refresh(max(0, panel.config['active']))
        if panel.readonly:
            self.notice(t('Unlock the desktop keyring to manage profiles.',
                          'Profil yönetimi için masaüstü anahtar kasasını açın.'), True)
        elif not self.available():
            self.notice(t('Disconnect before managing profiles.', 'Profil yönetimi için bağlantıyı kesin.'), True)

    def available(self):
        return (self.worker is None and not self.panel.readonly and
                self.panel.status['state'] == 'offline')

    def refresh(self, index):
        self.entries.clear()
        for i, profile in enumerate(self.panel.config['slots']):
            name = profile['name'] if profile else self.t('Empty', 'Boş')
            prefix = self.t('Selected', 'Seçili') + '  ·  ' if i == self.panel.config['active'] else ''
            self.entries.addItem(f'{i + 1}    {prefix}{name}')
        self.entries.setCurrentRow(index)
        self.buttons()

    def buttons(self):
        slots = self.panel.config['slots']
        index = self.entries.currentRow()
        filled = index >= 0 and slots[index] is not None
        can_edit = self.available()
        self.entries.setEnabled(self.worker is None)
        self.cancel.setEnabled(self.worker is None)
        self.add.setEnabled(can_edit and None in slots)
        self.warp.setEnabled(can_edit and None in slots)
        self.remove.setEnabled(can_edit and filled)
        self.use.setEnabled(can_edit and filled and index != self.panel.config['active'])

    def notice(self, message, error=False):
        self.note.setStyleSheet('color:#a13b12' if error else 'color:#14644e')
        self.note.setText(message)
        self.panel.log(message, error)

    def free_slot(self):
        slots = self.panel.config['slots']
        if self.available() and None in slots:
            index = self.entries.currentRow()
            return index if index >= 0 and slots[index] is None else slots.index(None)

    def save(self, index, **change):
        if self.available() and self.panel.save(**change):
            self.refresh(index)
            return True
        self.notice(self.t('Could not save changes. Check your desktop keyring.',
                           'Değişiklikler kaydedilemedi. Masaüstü anahtar kasasını denetleyin.'), True)
        return False

    def activate(self):
        index = self.entries.currentRow()
        if self.available() and index >= 0 and self.panel.config['slots'][index]:
            if self.save(index, active=index, profile=''):
                self.accept()

    def delete(self):
        index = self.entries.currentRow()
        slots = self.panel.config['slots'].copy()
        if not self.available() or index < 0 or slots[index] is None:
            return
        answer = W.QMessageBox.question(
            self, self.remove.text(),
            self.t('Delete local copy %d? Provider registrations and original files will remain.',
                   '%d numaralı yerel kopya silinsin mi? Sağlayıcı kayıtları ve özgün dosyalar korunur.') % (index + 1),
            W.QMessageBox.Yes | W.QMessageBox.Cancel, W.QMessageBox.Cancel)
        if answer == W.QMessageBox.Yes:
            slots[index] = None
            change = dict(active=-1, profile='') if self.panel.config['active'] == index else {}
            if self.save(index, slots=slots, **change):
                self.notice(self.t('Local copy deleted.', 'Yerel kopya silindi.'))

    def store(self, index, name, text):
        slots = self.panel.config['slots'].copy()
        if slots[index] is not None:
            return False
        slots[index] = dict(name=name, text=text)
        if self.save(index, slots=slots, active=index, profile=''):
            self.notice(self.t('Profile saved and selected.', 'Profil kaydedildi ve seçildi.'))
            return True
        return False

    def import_file(self):
        index = self.free_slot()
        if index is None:
            return
        path, _ = W.QFileDialog.getOpenFileName(self, self.add.text(), '', 'WireGuard (*.conf)')
        if not path or not self.available():
            return
        try:
            text = client.read_profile(path)
        except (OSError, ValueError):
            self.notice(self.t('Could not read a supported WireGuard profile.',
                               'Desteklenen bir WireGuard profili okunamadı.'), True)
            return
        name = Path(path).name.strip()[:128]
        self.store(index, name if name and name.isprintable() else 'WireGuard', text)

    def register(self):
        index = self.free_slot()
        if index is None or Consent(self, self.t).exec_() != W.QDialog.Accepted or not self.available():
            return
        if not self.panel.ensure_vault():
            self.notice(self.t('Unlock your desktop keyring first.', 'Önce masaüstü anahtar kasasını açın.'), True)
            return
        self.pending = index
        self.worker = Registration(self)
        self.worker.finished.connect(self.registered)
        self.buttons()
        self.notice(self.t('Registering with Cloudflare…', 'Cloudflare kaydı yapılıyor…'))
        self.worker.start()

    def registered(self):
        worker, self.worker = self.worker, None
        text, worker.profile = worker.profile, None
        worker.deleteLater()
        self.buttons()
        if not text or not self.store(self.pending, 'Cloudflare WARP', text):
            self.notice(self.t('No local WARP profile saved. Cloudflare may have received the registration.',
                               'Yerel WARP profili kaydedilmedi. Kayıt isteği Cloudflare’a ulaşmış olabilir.'), True)
        self.pending = None

    def reject(self):
        if self.worker is None:
            super().reject()

    def closeEvent(self, event):
        if self.worker is not None:
            event.ignore()
        else:
            super().closeEvent(event)


def manage(panel):
    dialog = Profiles(panel)
    try:
        return dialog.exec_()
    finally:
        if dialog.worker is not None:
            dialog.worker.wait()
        dialog.deleteLater()
