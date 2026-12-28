# SPDX-License-Identifier: AGPL-3.0-only
"""The Polkit helper alone retrieves and verifies packages, never the UI."""
from PyQt5 import QtCore as C, QtGui as G, QtWidgets as W

from . import updates, upgrade


class Progress(W.QDialog):
    """Do not terminate the package manager when Escape or Close is pressed."""

    def reject(self):
        pass

    def closeEvent(self, event):
        event.ignore()


def prompt(panel, tag):
    if updates.version(tag) <= updates.version(updates.CURRENT):
        return
    t = panel.t
    title = t('Linux update available', 'Linux güncellemesi var')
    url = updates.page(tag)
    choices = W.QMessageBox.Open | W.QMessageBox.Cancel
    if panel.status['state'] == 'offline':
        text = t('Install this update? RouteLeap will verify both packages using GitHub CLI, '
                 'request administrator approval and close after success. Choose Open to read the release notes.',
                 'Güncelleme kurulsun mu? RouteLeap yönetici onayı ister, GitHub CLI ile her iki paketi '
                 'doğrular ve başarılı olursa kapanır. Sürüm notları için Aç seçeneğini kullanın.')
        choices |= W.QMessageBox.Yes
    else:
        text = t('Disconnect before upgrading. Choose Open for release notes.',
                 'Güncellemek için önce bağlantıyı kesin. Sürüm notları için Aç seçeneğini kullanın.')
    answer = W.QMessageBox.question(panel, title, tag + '\n\n' + text + '\n\n' + url,
                                   choices, W.QMessageBox.Cancel)
    if answer == W.QMessageBox.Open:
        if not G.QDesktopServices.openUrl(C.QUrl(url)):
            panel.log(t('Could not open the browser.', 'Tarayıcı açılamadı.'), True)
    elif (answer == W.QMessageBox.Yes and choices & W.QMessageBox.Yes
          and panel.status['state'] == 'offline' and not panel.closed):
        install(panel, tag)


def install(panel, tag):
    if (panel.upgrading or panel.status['state'] != 'offline' or panel.closed or
            updates.version(tag) <= updates.version(updates.CURRENT)):
        return
    t = panel.t
    panel.upgrading = True
    dialog = Progress(panel)
    dialog.setWindowTitle('RouteLeap · ' + tag)
    dialog.setWindowModality(C.Qt.ApplicationModal)
    dialog.setWindowFlag(C.Qt.WindowCloseButtonHint, False)
    layout = W.QVBoxLayout(dialog)
    layout.addWidget(W.QLabel(t('Waiting for approval, package verification and startup checks…',
                                'Yönetici onayı, paket doğrulaması ve açılış kontrolü bekleniyor…')))
    bar = W.QProgressBar()
    bar.setRange(0, 0)
    layout.addWidget(bar)
    task = C.QProcess(dialog)
    task.setStandardOutputFile(C.QProcess.nullDevice())
    task.setStandardErrorFile(C.QProcess.nullDevice())

    def finish(code, status=C.QProcess.NormalExit):
        if not panel.upgrading:
            return
        dialog.done(0)
        dialog.deleteLater()
        if status != C.QProcess.NormalExit:
            code = upgrade.BROKEN
        messages = {
            0: t('Installed and tested. Reopen RouteLeap to use the new version.',
                 'Kurulum ve açılış kontrolü tamamlandı. RouteLeap’i yeniden açın.'),
            upgrade.RESTORED: t('Update failed. The previous package was restored and tested.',
                                'Güncelleme başarısız oldu. Önceki sürüm geri yüklendi ve denetlendi.'),
            upgrade.BROKEN: t('Installation status uncertain. Verify the package with your system package manager.',
                              'Kurulum durumu belirsiz. Sistem paket yöneticinizle paketi denetleyin.'),
            upgrade.BUSY: t('Disconnect other RouteLeap sessions first.', 'Önce diğer RouteLeap bağlantılarını kesin.'),
            upgrade.APT_BUSY: t('Another package operation is running. Try again later.',
                                'Başka bir paket işlemi sürüyor. Daha sonra tekrar deneyin.'),
            upgrade.NO_GH: t('A current, system-installed GitHub CLI is required.',
                             'Sisteme kurulu, güncel GitHub CLI gerekiyor.'),
        }
        message = messages.get(code, t('Update cancelled or verification failed. Check permissions, GitHub CLI and network.',
                                       'İşlem iptal edildi veya doğrulanamadı. İzinleri, GitHub CLI ve ağı kontrol edin.'))
        panel.log(message, code != 0)
        if code in (0, upgrade.BROKEN):
            notify = W.QMessageBox.warning if code else W.QMessageBox.information
            notify(panel, 'RouteLeap', message)
        panel.upgrading = False
        if code in (0, upgrade.BROKEN):
            panel.quit(preserve_request=True)

    task.finished.connect(finish)
    task.errorOccurred.connect(lambda error: finish(upgrade.BLOCKED) if error == C.QProcess.FailedToStart else None)
    dialog.show()
    task.start('/usr/bin/pkexec', ['--disable-internal-agent', '/usr/lib/routeleap/upgrade', tag])
