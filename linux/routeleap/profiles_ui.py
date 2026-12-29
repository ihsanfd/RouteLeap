# SPDX-License-Identifier: AGPL-3.0-only
"""Manage encrypted WireGuard profile copies in the user's desktop session."""
from pathlib import Path

from PyQt5 import QtCore as C, QtWidgets as W
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey

from . import client, enroll
from .profile import parse_profile


def profile_identity(text):
    """Use the same client public key as wg pubkey, independent of file formatting."""
    profile = parse_profile(text)
    key = X25519PrivateKey.from_private_bytes(profile._private)
    return key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)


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
    def __init__(self, parent, t, connect=False):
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
        action = (t("Register and connect", "Kaydol ve bağlan") if connect
                  else t("Register device", "Cihazı kaydet"))
        self.confirm = _button(action, self.accept, True)
        self.confirm.setEnabled(False)
        self.agree.toggled.connect(self.confirm.setEnabled)
        buttons.addWidget(self.confirm)
        layout.addLayout(buttons)

    def accept(self):
        if self.agree.isChecked():
            super().accept()


class Registration(C.QThread):
    profile = None
    failure = ("profile", None)

    def __init__(self, parent, *, accepted=False):
        super().__init__(parent)
        self.accepted = accepted is True

    def run(self):
        accepted, self.accepted = self.accepted, False
        if not accepted:
            return
        try:
            text = enroll.register(accepted=accepted)
            parse_profile(text)
            self.profile = text
        except enroll.RegistrationError as error:
            self.failure = (error.kind, error.status)
        except Exception:
            # Neither response bodies nor provider errors belong in the UI.
            self.profile = None


class Profiles(W.QDialog):
    def __init__(self, panel, first=False):
        super().__init__(panel)
        self.panel, self.t = panel, panel.t
        self.first = self.connect_after = first
        self.worker = self.pending = None
        t = self.t
        self.setWindowTitle(t('WireGuard profiles', 'WireGuard profilleri'))
        if first:
            self.setWindowTitle(t("First connection", "İlk bağlantı"))
        empty_start = first and not any(panel.config['slots'])
        self.resize(550, 280 if empty_start else 520)
        layout = W.QVBoxLayout(self)
        layout.setSpacing(12)
        layout.setContentsMargins(18, 18, 18, 18)
        layout.addWidget(_text(t(
            'Save up to eight encrypted profiles on this device. Importing selects a local copy. '
            'The original file stays unchanged.',
            'Bu cihazda sekiz şifreli profil saklayabilirsiniz. İçe aktardığınız yerel kopya seçilir. '
            'Özgün dosyanız değişmez.')))
        self.entries = W.QListWidget()
        self.entries.setStyleSheet('QListWidget {background:white;color:#153d36;border:1px solid #c9dbd6;border-radius:7px;}'
                                   'QListWidget::item {padding:7px;}'
                                   'QListWidget::item:selected {background:#dff4eb;color:#075947;}')
        self.entries.setTextElideMode(C.Qt.ElideMiddle)
        self.entries.currentRowChanged.connect(self.buttons)
        self.entries.itemDoubleClicked.connect(lambda _: self.activate())
        layout.addWidget(self.entries, 1)
        actions = W.QHBoxLayout()
        self.add = _button(t('Import .conf', '.conf içe aktar'), self.import_file)
        self.warp = _button(t('Register for WARP…', 'WARP’a kaydol…'), self.register)
        self.replace = _button(t("Replace…", "Değiştir…"), lambda: self.import_file(replace=True))
        self.remove = _button(t('Delete copy', 'Kopyayı sil'), self.delete)
        if empty_start:
            self.entries.hide()
            self.warp.setObjectName('primary')
            layout.addWidget(self.warp)
            layout.addWidget(self.add)
        else:
            actions.addWidget(self.add)
            actions.addWidget(self.warp)
        actions.addStretch()
        actions.addWidget(self.replace)
        actions.addWidget(self.remove)
        layout.addLayout(actions)
        self.note = _text('')
        layout.addWidget(self.note)
        actions = W.QHBoxLayout()
        self.cancel = _button(t('Close', 'Kapat'), self.reject)
        self.use = _button(t('Select profile', 'Profili seç'), self.activate, True)
        if first:
            self.add.setText(t("Use my own profile (.conf) and connect", "Kendi profilimi içe aktar ve bağlan (.conf)"))
            self.warp.setText(t("Create a WARP profile…", "WARP profili oluştur…"))
            self.use.setHidden(empty_start)
            self.use.setText(t("Select and connect", "Seç ve bağlan"))
            self.replace.hide()
            self.remove.hide()
        self.save_only = _button(t("Save without connecting", "Bağlanmadan kaydet"), self.skip_connection)
        actions.addWidget(self.save_only)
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
        return (self.worker is None and not self.panel.readonly
                and self.panel.status["state"] == "offline"
                and not getattr(self.panel, "closed", False)
                and not getattr(self.panel, "upgrading", False))

    def snapshot(self):
        cfg = self.panel.config
        return cfg["active"], cfg["profile"], tuple((s["name"], s["text"]) if s else None
                                                    for s in cfg["slots"])

    def skip_connection(self):
        if self.worker is not None:
            self.connect_after = False
            self.buttons()
            self.notice(self.t("Registration will finish without connecting.",
                               "Kayıt bağlantı kurulmadan tamamlanacak."))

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
        empty = not any(slots)
        self.warp.setEnabled(can_edit and empty)
        self.warp.setToolTip("" if empty else self.t(
            "WARP registration is for first setup. Use an existing profile.",
            "WARP kaydı ilk kurulum içindir. Mevcut bir profil seçin."))
        self.save_only.setVisible(self.worker is not None and self.connect_after)
        self.replace.setEnabled(can_edit and filled)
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
        before = self.snapshot()
        answer = W.QMessageBox.question(
            self, self.remove.text(),
            self.t('Delete local copy %d? Provider registrations and original files will remain.',
                   '%d numaralı yerel kopya silinsin mi? Sağlayıcı kayıtları ve özgün dosyalar korunur.') % (index + 1),
            W.QMessageBox.Yes | W.QMessageBox.Cancel, W.QMessageBox.Cancel)
        if (answer == W.QMessageBox.Yes and self.snapshot() == before
                and self.entries.currentRow() == index and self.available()):
            slots[index] = None
            change = dict(active=-1, profile='') if self.panel.config['active'] == index else {}
            if self.save(index, slots=slots, **change):
                self.notice(self.t('Local copy deleted.', 'Yerel kopya silindi.'))

    def store(self, index, name, text, *, replace=False):
        slots = self.panel.config["slots"].copy()
        if not self.available() or (slots[index] is not None) != replace:
            return False
        try:
            identity = profile_identity(text)
            if any(row and other != index and profile_identity(row["text"]) == identity
                   for other, row in enumerate(slots)):
                self.notice(self.t("This device key is already stored. Select or replace that profile.",
                                   "Bu cihaz anahtarı kayıtlı. Mevcut profili seçin veya değiştirin."), True)
                return False
        except ValueError:
            self.notice(self.t("Could not verify the profile.", "Profil doğrulanamadı."), True)
            return False
        slots[index] = dict(name=name, text=text)
        if self.save(index, slots=slots, active=index, profile=""):
            self.notice(self.t("Profile saved and selected. Connectivity still needs verification.",
                               "Profil kaydedildi ve seçildi. Bağlantı henüz doğrulanmadı."))
            if self.connect_after:
                self.accept()
            return True
        return False

    def import_file(self, replace=False):
        if not self.available():
            return
        index = self.entries.currentRow() if replace else self.free_slot()
        if index is None or index < 0 or (replace and (self.first or not self.panel.config["slots"][index])):
            return
        before = self.snapshot()
        path, _ = W.QFileDialog.getOpenFileName(self, self.add.text(), "", "WireGuard (*.conf *.CONF)")
        if not path or not self.available() or before != self.snapshot():
            return
        try:
            if not Path(path).is_absolute() or Path(path).suffix.lower() != ".conf":
                raise ValueError()
            text = client.read_profile(path)
        except (OSError, ValueError):
            self.notice(self.t("Could not read a supported WireGuard profile.",
                               "Desteklenen bir WireGuard profili okunamadı."), True)
            return
        if replace:
            answer = W.QMessageBox.question(self, self.replace.text(),
                self.t("Replace local copy %d and select the imported profile?",
                       "%d numaralı yerel kopya değiştirilsin ve yeni profil seçilsin mi?") % (index + 1),
                W.QMessageBox.Yes | W.QMessageBox.Cancel, W.QMessageBox.Cancel)
            if (answer != W.QMessageBox.Yes or index != self.entries.currentRow()
                    or not self.available() or self.snapshot() != before):
                return
        name = Path(path).name.strip()[:128]
        self.store(index, name if name and name.isprintable() else "WireGuard", text, replace=replace)

    def register(self):
        index = self.free_slot()
        if index is None or any(self.panel.config["slots"]):
            return
        before = self.snapshot()
        accepted = Consent(self, self.t, self.connect_after).exec_() == W.QDialog.Accepted
        if not accepted or not self.available() or before != self.snapshot():
            return
        if not self.panel.ensure_vault():
            self.notice(self.t("Unlock your desktop keyring first.", "Önce masaüstü anahtar kasasını açın."), True)
            return
        if not self.available() or before != self.snapshot():
            return
        self.pending = index, before
        self.worker = Registration(self, accepted=accepted)
        self.worker.finished.connect(self.registered)
        self.buttons()
        self.notice(self.t("Registering with Cloudflare…", "Cloudflare kaydı yapılıyor…"))
        self.worker.start()

    def registered(self):
        worker, self.worker = self.worker, None
        text, worker.profile = worker.profile, None
        kind, code = worker.failure
        index, before = self.pending
        self.pending = None
        worker.deleteLater()
        self.buttons()
        if text and self.snapshot() == before and self.store(index, "Cloudflare WARP", text):
            if self.first and not self.connect_after:
                self.reject()
            return
        t = self.t
        if text:
            failure = t("Local profile not saved. A provider registration may exist.",
                        "Yerel profil kaydedilmedi. Sağlayıcıda cihaz kaydı oluşmuş olabilir.")
        elif kind == "http" and type(code) is int and 100 <= code <= 599:
            failure = t("Cloudflare declined the request", "Cloudflare isteği reddetti") + f" (HTTP {code})."
        elif kind == "local":
            failure = t("Check the local WireGuard tools.", "Yerel WireGuard araçlarını denetleyin.")
        elif kind == "network":
            failure = t("Registration could not be confirmed. Check your connection.",
                        "Kayıt doğrulanamadı. Bağlantınızı kontrol edin.")
        else:
            failure = t("No compatible WireGuard profile received.", "Uyumlu WireGuard profili alınamadı.")
        self.notice(failure + t(" You can import your own .conf file.",
                                " Kendi .conf dosyanızı içe aktarabilirsiniz."), True)

    def reject(self):
        if self.worker is None:
            super().reject()

    def closeEvent(self, event):
        if self.worker is not None:
            event.ignore()
        else:
            super().closeEvent(event)


def manage(panel, first=False):
    dialog = Profiles(panel, first=first)
    try:
        return dialog.exec_()
    finally:
        if dialog.worker is not None:
            dialog.worker.wait()
        dialog.deleteLater()


def first_connection(panel):
    """Run only from a deliberate first Connect action. Never accept terms implicitly."""
    if panel.status["state"] != "offline" or panel.config["active"] >= 0 or panel.config["profile"]:
        return
    if panel.readonly:
        panel.select_profile()
        selected = bool(panel.config["profile"])
    else:
        selected = manage(panel, first=True) == W.QDialog.Accepted and panel.config["active"] >= 0
    if selected and panel.status["state"] == "offline" and not panel.closed and not panel.upgrading:
        panel.toggle()


def drop_path(panel, mime):
    if (panel.status['state'] != 'offline' or panel.closed or panel.upgrading or panel.readonly
            or panel.cleanup_task or not mime.hasUrls()):
        return None
    urls = mime.urls()
    if len(urls) != 1:
        return None
    url = urls[0]
    if not url.isLocalFile() or url.authority() or url.hasFragment() or url.hasQuery():
        return None
    name = url.toLocalFile()
    if not name.isprintable():
        return None
    path = Path(name)
    if path.is_absolute() and path.suffix.lower() == '.conf':
        return path


def drop_choice(panel, name):
    t = panel.t
    box = W.QMessageBox(panel)
    box.setWindowTitle(t('Use my own profile', 'Kendi profilimi kullan'))
    box.setTextFormat(C.Qt.PlainText)
    box.setText(name)
    box.setInformativeText(t('Save an encrypted copy and select it? The original file stays unchanged.',
                             'Şifreli bir kopya kaydedilip seçilsin mi? Özgün dosyanız değişmez.'))
    save = box.addButton(t('Save', 'Kaydet'), W.QMessageBox.AcceptRole)
    connect = box.addButton(t('Save and connect', 'Kaydet ve bağlan'), W.QMessageBox.ActionRole)
    cancel = box.addButton(t('Cancel', 'İptal'), W.QMessageBox.RejectRole)
    box.setDefaultButton(cancel)
    box.setEscapeButton(cancel)
    box.exec_()
    if box.clickedButton() is connect:
        return 'connect'
    if box.clickedButton() is save:
        return 'save'


def import_drop(panel, path):
    dialog = Profiles(panel)
    try:
        slot = dialog.free_slot()
        if slot is None:
            panel.log(panel.t('Check your profile slots and keyring.', 'Profil yuvalarını ve anahtarlığı kontrol edin.'), True)
            return False
        before = dialog.snapshot()
        try:
            text = client.read_profile(str(path), nofollow=True)
        except (ValueError, OSError):
            panel.log(panel.t('Choose a regular WireGuard .conf file.', 'Normal bir WireGuard .conf dosyası seçin.'), True)
            return False
        choice = drop_choice(panel, path.name)
        if (choice not in ('save', 'connect') or not dialog.available() or panel.cleanup_task
                or panel.shutting_down or dialog.snapshot() != before):
            return False
        if not dialog.store(slot, path.name[:128], text):
            return False
        if choice == 'connect':
            panel.begin_connection()
        return True
    finally:
        dialog.deleteLater()
