# SPDX-License-Identifier: AGPL-3.0-only
"""Manual, unprivileged service probes. No login and no repair requests."""
from PyQt5 import QtCore as C, QtWidgets as W
from . import service_probe

_RESULTS = {
    "ok": ("Expected HTTPS content received", "Beklenen HTTPS içeriği alındı"),
    "dns": ("No usable public IPv4 answer", "Kullanılabilir genel IPv4 yanıtı yok"),
    "network": ("Connection failed", "Bağlantı kurulamadı"),
    "timeout": ("Connection timed out", "Bağlantı zaman aşımına uğradı"),
    "tls": ("Secure connection failed", "Güvenli bağlantı kurulamadı"),
    "denied": ("Request denied or rate-limited", "İstek reddedildi veya sınırlandı"),
    "http": ("Unexpected HTTP status", "Beklenmeyen HTTP durumu"),
    "redirect": ("Redirect received and skipped", "Yönlendirme izlenmedi"),
    "content": ("Could not verify the response", "Yanıt içeriği doğrulanamadı"),
    "error": ("Service check unavailable", "Hizmet kontrolü yapılamadı"),
}


def build(panel):
    check = panel.service_check = W.QPushButton()
    panel.service_task = None
    menu = W.QMenu(check)
    menu.addAction("Discord · Gateway", lambda: _start(panel, "discord"))
    menu.addAction("Roblox · www.roblox.com", lambda: _start(panel, "roblox"))
    check.setMenu(menu)
    return check


def labels(panel):
    panel.service_check.setToolTip(panel.t(
        "Check a public HTTPS response over your current IPv4 route. No sign-in or game test.",
        "Mevcut IPv4 yoluyla herkese açık HTTPS yanıtını denetler. Oturum açılmaz, oyun sınanmaz."))
    state(panel)


def state(panel):
    busy = panel.service_task is not None
    panel.service_check.setText(panel.t("Checking…", "Kontrol ediliyor…") if busy
                                else panel.t("Test service…", "Hizmeti dene…"))
    panel.service_check.setEnabled(not busy and _available(panel))


def _available(panel):
    return (panel.status["state"] in ("offline", "ready") and not panel.closed
            and not panel.upgrading and not panel.cleanup_task)


def _start(panel, key):
    if panel.service_task is not None or key not in service_probe.TARGETS or not _available(panel):
        return
    t = panel.t
    host, path, _, _ = service_probe.TARGETS[key]
    mode = panel.status["state"]
    name = "Discord Gateway" if key == "discord" else "Roblox"
    question = t(
        "Send one public HTTPS GET over this computer’s current IPv4 route? The service sees "
        "your exit IP. No cookies, credentials or profile are sent. Enabled DNS learning may "
        "observe the lookup. This does not test sign-in, voice, or gameplay.",
        "Bu bilgisayarın mevcut IPv4 yoluyla herkese açık bir HTTPS GET isteği gönderilsin mi? "
        "Hizmet çıkış IP adresinizi görür. Çerez, kimlik bilgisi veya profil gönderilmez. "
        "Açıksa DNS öğrenmesi sorguyu görebilir. Giriş, ses veya oyun oturumu sınanmaz.")
    answer = W.QMessageBox.question(panel, name, "https://" + host + path + "\n\n" + question,
                                    W.QMessageBox.Yes | W.QMessageBox.Cancel, W.QMessageBox.Cancel)
    if (answer != W.QMessageBox.Yes or mode != panel.status["state"]
            or panel.service_task is not None or not _available(panel)):
        return
    task = C.QProcess(panel)
    panel.service_task = task
    state(panel)
    env = C.QProcessEnvironment()
    env.insert("PATH", "/usr/bin:/bin")
    env.insert("LANG", "C.UTF-8")
    task.setProcessEnvironment(env)
    task.setStandardInputFile(C.QProcess.nullDevice())
    task.setStandardErrorFile(C.QProcess.nullDevice())

    def done(code, status=C.QProcess.NormalExit):
        if panel.service_task is not task:
            return
        panel.service_task = None
        token = bytes(task.readAllStandardOutput()).decode("ascii", "ignore").strip()
        task.deleteLater()
        if panel.closed:
            return
        if status != C.QProcess.NormalExit or code not in (0, 1):
            token = "timeout" if code == 14 else "error"
        if token not in _RESULTS or (token == "ok") != (code == 0):
            token = "error"
        result = panel.t(*_RESULTS[token])
        panel.log(f"{name} · {result}", token != "ok")
        state(panel)

    task.finished.connect(done)
    task.errorOccurred.connect(lambda err: done(-1) if err == C.QProcess.FailedToStart else None)
    W.QApplication.instance().aboutToQuit.connect(task.kill)
    task.start("/usr/bin/python3", ["-I", "-B", service_probe.__file__, "--public-get", key])
