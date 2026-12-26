# SPDX-License-Identifier: AGPL-3.0-only
"""User-confirmed removal of this desktop's own verified preferences."""
from copy import deepcopy
import json
import os
import re
import stat

from PyQt5 import QtWidgets as W

from . import preferences, vault


def button(panel, settings):
    panel.erase_data = W.QPushButton()
    panel.erase_data.clicked.connect(lambda: _confirm(panel))
    settings.addWidget(panel.erase_data)


def labels(panel):
    panel.erase_data.setText(panel.t("Erase local data and quit…", "Yerel verileri sil ve çık…"))
    panel.erase_data.setToolTip(panel.t(
        "Disconnect first. External profile files and the installed package will stay.",
        "Önce bağlantıyı kesin. Harici profil dosyaları ve kurulu paket korunur."))


def _offline(panel):
    return (not panel.readonly and not panel.closed and not panel.upgrading
            and panel.status["state"] == "offline" and panel.session.child is None
            and re.fullmatch("[a-f0-9]{32}", panel.config.get("_vault") or "") is not None)


def state(panel):
    panel.erase_data.setEnabled(_offline(panel))


def _identity(path):
    folder = path.parent.lstat()
    info = path.lstat()
    if (not stat.S_ISDIR(folder.st_mode) or folder.st_uid != os.getuid() or folder.st_mode & 0o022
            or not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid()
            or info.st_mode & 0o022 or info.st_nlink != 1):
        raise PermissionError()
    return (folder.st_dev, folder.st_ino, info.st_dev, info.st_ino,
            info.st_mtime_ns, info.st_ctime_ns, info.st_size)


def _login_entry():
    path = preferences.desktop_entry()
    try:
        stamp = _identity(path)
        if preferences.startup_state() and stamp == _identity(path):
            return path, stamp
    except OSError:
        pass
    return None


def _verify(panel, expected, pending):
    from .gui import config_file, read_config
    path = panel.path
    if (not _offline(panel) or path != config_file() or panel.config != expected
            or not path.is_absolute() or path.resolve() != path):
        raise ValueError()
    stamp = _identity(path)
    # Re-read the current desktop secret instead of trusting an earlier unlock.
    vault._existing.cache_clear()
    disk = read_config(path)
    if (disk["_vault"] != expected["_vault"] or
            (disk != expected and not (pending and dict(disk, cached=expected["cached"]) == expected))):
        raise ValueError()
    # The normal reader supports migrations. Erasure requires the exact envelope.
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as stream:
        obj = json.loads(stream.read(vault.LIMIT + 1))
    if set(obj) != {"format", "vault", "sealed"} or _identity(path) != stamp:
        raise ValueError()
    return stamp, _login_entry()


def _message(panel, config, login):
    profiles = sum(slot is not None for slot in config["slots"])
    rules, apps, cached = [len(config[key]) for key in ("rules", "apps", "cached")]
    return panel.t(
        f"Erase {profiles} saved profiles, {rules} site rules, {apps} application entries, "
        f"{cached} learned sites, all settings and the matching keyring key?\n"
        f"Login entries to remove: {int(bool(login))}. External .conf files stay.\n"
        "This cannot be undone. RouteLeap will quit.",
        f"{profiles} kayıtlı profil, {rules} site kuralı, {apps} uygulama kaydı, "
        f"{cached} öğrenilen site, ayarlar ve anahtarlıktaki ilgili anahtar silinsin mi?\n"
        f"Silinecek başlangıç kaydı sayısı {int(bool(login))}. Harici .conf dosyaları korunur.\n"
        "Bu işlem geri alınamaz. RouteLeap kapanacak.")


def _confirm(panel):
    if not _offline(panel):
        return
    expected = deepcopy(panel.config)
    pending = panel.cache_timer.isActive()
    panel.cache_timer.stop()
    cleared = False
    try:
        stamp, login = _verify(panel, expected, pending)
        answer = W.QMessageBox.warning(panel, panel.erase_data.text(), _message(panel, expected, login),
                                       W.QMessageBox.Yes | W.QMessageBox.Cancel, W.QMessageBox.Cancel)
        if answer != W.QMessageBox.Yes:
            if pending and _offline(panel) and _identity(panel.path) == stamp:
                panel.cache_timer.start(2500)
            return
        if panel.cache_timer.isActive() or _verify(panel, expected, pending) != (stamp, login):
            raise ValueError()
        # Never remove a profile path, a folder or a key selected by filename.
        vault._secret("clear", expected["_vault"])
        cleared = True
        panel.readonly = True
        vault._existing.cache_clear()
        if _identity(panel.path) != stamp:
            raise ValueError()
        panel.path.unlink()
        if login is not None:
            if _login_entry() != login:
                raise ValueError()
            preferences.startup(False)
    except (OSError, ValueError, KeyError, TypeError, RecursionError):
        if cleared:
            panel.log(panel.t("Key removed. Local cleanup incomplete. Close RouteLeap.",
                              "Anahtar silindi. Yerel temizlik tamamlanamadı. RouteLeap’i kapatın."), True)
            state(panel)
        else:
            panel.log(panel.t("Cannot verify unchanged local data and keyring. Erasure stopped.",
                              "Yerel veriler ve anahtarlık doğrulanamadı. Silme durduruldu."), True)
        return
    panel.quit()
