# SPDX-License-Identifier: AGPL-3.0-only
"""Desktop-only options. No root processes or network I/O here."""
import html
import os
from PyQt5 import QtCore as C, QtWidgets as W
from . import preferences, routes_ui, erase, service_ui, discord_login
from .filters import Filters, protected
from .discovery import safe_scope


class Controls:
    def build_tools(self, sites, apps, diagnostics, row, button, label, table):
        self.learn = W.QCheckBox()
        self.learn.setChecked(self.config['learning'])
        self.learn.clicked.connect(self.learning_changed)
        self.scope = W.QCheckBox()
        self.scope.clicked.connect(self.change_scope)
        self.app_choice = W.QComboBox()
        self.app_choice.addItems([''] * 4)
        self.app_choice.activated.connect(self.set_app_choice)
        self.app_choice.setMinimumWidth(175)
        self.app_state = label()
        row(apps, self.app_choice, (self.app_state, 1))
        self.learn_apps = W.QCheckBox()
        self.learn_apps.clicked.connect(self.app_learning_changed)
        row(apps, self.learn_apps, None)
        self.test_host = W.QLineEdit()
        self.test_host.setMaxLength(253)
        self.repair = button(self.repair_site, 'primary')
        self.test_host.returnPressed.connect(self.repair_site)
        self.cancel_check = button(lambda: self.call(self.session.cancel_check))
        self.prove = button(lambda: self.call(self.session.check_tunnel))
        self.copy_report = button(self.copy_summary)
        self.cleanup_task = None
        self.cleanup = button(self.recover_session)
        row(diagnostics, (self.test_host, 1), self.repair, self.cancel_check)
        row(diagnostics, self.prove, self.cleanup, service_ui.build(self), None, self.copy_report)
        row(sites, self.learn, self.scope, None)
        saved = self.page()
        self.learned_search = W.QLineEdit()
        self.learned_search.textChanged.connect(self.refresh_learned)
        self.showing = []
        self.route_rows = []
        self.learned_view = table(4)
        self.route_filter = W.QComboBox()
        self.route_filter.addItems(['']*4)
        self.route_filter.currentIndexChanged.connect(self.refresh_learned)
        self.learned_direct = button(lambda: self.retain('direct'))
        self.learned_remove = button(self.forget_learned)
        self.learned_keep = button(lambda: self.retain('tunnel'), 'primary')
        self.route_detail = label()
        self.route_detail.setSizePolicy(W.QSizePolicy.Ignored, W.QSizePolicy.Preferred)
        self.route_detail.setTextInteractionFlags(C.Qt.TextSelectableByMouse)
        routes_ui.shortcuts(self)
        self.learned_view.itemSelectionChanged.connect(self.enable_learned)
        self.dns_state = label()
        self.dns_state.setWordWrap(True)
        row(saved, self.route_filter, (self.learned_search, 1), self.dns_state)
        saved.addWidget(self.learned_view, 1)
        saved.addWidget(self.route_detail)
        row(saved, self.learned_remove, None, self.learned_direct, self.learned_keep)
        settings = self.page()
        self.ads, self.trackers, self.check_tunnel, self.startup, self.night, self.beta = [W.QCheckBox() for _ in range(6)]
        self.doh = W.QCheckBox()
        self.recover_dns, self.prefer_ipv4 = W.QCheckBox(), W.QCheckBox()
        for checkbox, key in ((self.doh,'doh'), (self.recover_dns,'recover'), (self.prefer_ipv4,'prefer_ipv4'),
                              (self.ads,'ads'), (self.trackers,'trackers'), (self.check_tunnel,'check_tunnel'),
                              (self.night,'dark'), (self.beta,'preview_updates')):
            checkbox.setChecked(self.config[key])
            checkbox.clicked.connect(lambda v, w=checkbox, k=key: self.preference(w, k, v))
        self.startup.setChecked(preferences.startup_state())
        self.startup.clicked.connect(self.toggle_startup)
        self.connect_login = W.QCheckBox()
        self.connect_login.setChecked(preferences.login_connect())
        self.connect_login.setEnabled(self.startup.isChecked())
        self.connect_login.clicked.connect(self.toggle_login_connection)
        self.import_list = button(self.load_filter)
        self.drop_list = button(lambda: self.save(custom=''))
        self.list_label = label()
        self.list_label.setWordWrap(True)
        self.notes = label()
        self.notes.setWordWrap(True)
        row(settings, self.startup, self.connect_login, None)
        row(settings, discord_login.build(self), None)
        row(settings, self.night, self.beta, None)
        row(settings, self.check_tunnel, None)
        row(settings, self.ads, self.trackers, None)
        row(settings, self.doh, None)
        row(settings, self.recover_dns, self.prefer_ipv4, None)
        row(settings, self.import_list, self.drop_list, (self.list_label, 1))
        settings.addWidget(self.notes)
        settings.addStretch()
        erase.button(self, settings)
        self.apply_theme()

    def apply_theme(self):
        from .gui import CSS
        dark = """
        QWidget {color:#daeae4; background:#152521;}
        QWidget#window,QTabBar::tab { background:#152521; color:#c9ddd4; }
        QTabBar::tab:selected, QTabBar::tab:hover {color:#80f1c4; background:#223831;}
        QFrame#hero,QFrame#hero QLabel { background:#0c4139; }
        QLineEdit,QPlainTextEdit,QComboBox,QTableWidget,QHeaderView::section,
        QComboBox QAbstractItemView,QPushButton { background:#203830;color:#e8f4ee;border-color:#46645b; }
        QPushButton:hover {background:#2d5346;}
        QPushButton:disabled,QLineEdit:disabled,QComboBox:disabled {background:#1e322c;color:#96aba3;}
        QTableWidget::item {border-color:#3d524b;}
        QCheckBox::indicator:unchecked {border:1px solid #94b5ac;border-radius:3px;background:#19332c;}
        QLabel#small {color:#c1d9d0;}
        QLabel#tag {color:#95f2d1; background:#184e3b;}
        """
        self.setStyleSheet(CSS + (dark if self.config['dark'] else ''))

    def labels(self):
        t = self.t
        erase.labels(self)
        service_ui.labels(self)
        discord_login.labels(self)
        self.doctor.sync()
        self.tabs.setTabText(3, t("Routes", "Yollar"))
        for i, pair in enumerate((("All routes", "Tüm yollar"), ("Active", "Etkin"),
                                  ("Exclusions", "İstisnalar"), ("Learned", "Öğrenilen"))):
            self.route_filter.setItemText(i, t(*pair))
        self.tabs.setTabText(4, t("Settings", "Ayarlar"))
        for control, en, tr in (
            (self.manage_profiles, "Profiles · WARP", "Profiller · WARP"),
            (self.learn, "Discover sites automatically", "Siteleri otomatik keşfet"),
            (self.learn_apps, "Learn apps from two verified sites", "İki doğrulanmış siteden uygulama öğren"),
            (self.scope, "Include subdomains", "Alt alanları da kapsa"),
            (self.repair, "Diagnose and repair", "Tanıla ve onar"),
            (self.cancel_check, "Cancel", "İptal"),
            (self.prove, "Check TLS via Cloudflare", "Cloudflare ile TLS dene"),
            (self.copy_report, "Copy summary", "Özeti kopyala"),
            (self.cleanup, "Restore my internet", "İnternetimi geri getir"),
            (self.learned_keep, "Keep in tunnel", "Tünelde tut"),
            (self.learned_direct, "Always direct", "Her zaman doğrudan"),
            (self.learned_remove, "Forget", "Unut"),
            (self.startup, "Open at login", "Oturum açınca başlat"),
            (self.connect_login, "Resume last connection request", "Son bağlantı isteğini sürdür"),
            (self.night, "Dark theme", "Koyu tema"),
            (self.beta, "Include previews", "Ön sürümleri dahil et"),
            (self.doh, "Cloudflare HTTPS DNS for selected Smart and Tunnel sites · system DNS fallback",
             "Akıllı ve Tünel siteleri için Cloudflare HTTPS DNS · hata olursa sistem DNS’i"),
            (self.recover_dns, "Retry failed DNS via Cloudflare", "Hatalı DNS yanıtında Cloudflare’ı dene"),
            (self.prefer_ipv4, "Prefer IPv4 for selected sites", "Seçili sitelerde IPv4’ü tercih et"),
            (self.ads, "Block ad domains", "Reklam alanlarını engelle"),
            (self.trackers, "Block trackers", "İzleyicileri engelle"),
            (self.check_tunnel, "Check www.cloudflare.com through WireGuard on connect",
             "Bağlanınca www.cloudflare.com adresini tünelden kontrol et"),
            (self.import_list, "Import .txt rules", ".txt kuralları al"),
            (self.drop_list, "Remove custom list", "Özel listeyi kaldır")):
            control.setText(t(en, tr))
        for idx, (en, tr) in enumerate((("Tunnel · path","Tünel · dosya yolu"),("Direct · path","Doğrudan · dosya yolu"),
                                        ("Tunnel · same name","Tünel · aynı ad"),("Direct · same name","Doğrudan · aynı ad"))):
            self.app_choice.setItemText(idx, t(en,tr))
        self.connect_login.setToolTip(t(
            "Reconnect the same profile at sign-in unless you disconnected or quit. Desktop authorization may be required.",
            "Elle kesmediyseniz veya çıkmadıysanız aynı profille bağlanır. Masaüstü yetkilendirmesi gerekebilir."))
        self.learn.setToolTip(t("Observe your local DNS responses and compare TLS paths in the background. Encrypted DNS can bypass discovery.",
                                "Yerel DNS yanıtlarını izler ve TLS yollarını arka planda karşılaştırır. Şifreli DNS keşfi atlayabilir."))
        self.learn_apps.setToolTip(t(
            "Requires app routing and automatic site discovery. Pausing keeps saved routes. Manage them in Routes → Learned.",
            "Uygulama yönlendirmesi ve otomatik site keşfi gerekir. Duraklatınca kayıtlı yollar korunur. Yollar → Öğrenilen bölümünden düzenleyin."))
        self.recover_dns.setToolTip(t(
            "Retry missing names and known block pages only for selected or saved sites. Full HTTPS DNS takes priority.",
            "Yalnızca seçili veya kayıtlı sitelerde bulunamayan adları ve bilinen engel sayfasını yeniden sorgular. HTTPS DNS önceliklidir."))
        self.prefer_ipv4.setToolTip(t(
            "After a public IPv4 answer, hide unsigned AAAA answers and optional IPv6 hints. IPv6 stays enabled.",
            "Genel IPv4 yanıtından sonra imzasız AAAA kayıtlarını ve isteğe bağlı IPv6 ipuçlarını gizler. IPv6 açık kalır."))
        self.scope.setToolTip(t("Select an eligible tunnel domain to include its subdomains.",
                                "Alt alanları kapsamak için uygun bir tünel alan adı seçin."))
        self.test_host.setPlaceholderText(t("Site to check with HTTPS HEAD", "HTTPS HEAD ile sınanacak site"))
        self.learned_search.setPlaceholderText(t("Search sites and apps · Ctrl+F", "Site ve uygulamalarda ara · Ctrl+F"))
        self.learned_search.setAccessibleName(self.learned_search.placeholderText())
        self.learned_view.setHorizontalHeaderLabels([t("Destination","Hedef"), t("Source","Kaynak"), t("Rule","Kural"), t("Result","Sonuç")])
        self.notes.setText(t("DNS controls use the local systemd-resolved IPv4 stub. Encrypted DNS can bypass them. Changes to filters apply on the next connection. Examples for .txt files include block ads.example.org, allow safe.example.org, *.ads.example.org and direct game.",
                             "DNS denetimleri yerel systemd-resolved IPv4 çözücüsünü kullanır. Şifreli DNS filtreleri atlayabilir. Filtreleri bağlantıdan önce düzenleyin. .txt dosyası örnekleri arasında block ads.example.org, allow safe.example.org, *.ads.example.org ve direct oyun bulunur."))

    def preference(self, checkbox, key, value):
        if key == 'recover' and value:
            choice = W.QMessageBox.question(self, self.recover_dns.text(), self.t(
                "When local DNS cannot find a selected or saved site or returns a known block page, "
                "send that exact name to Cloudflare over HTTPS? This can include previously learned sites.",
                "Yerel DNS seçili veya kayıtlı bir siteyi bulamazsa ya da bilinen bir engel sayfası döndürürse "
                "o alan adı HTTPS üzerinden Cloudflare’a gönderilsin mi? Önceden öğrenilen siteler de buna dahildir."),
                W.QMessageBox.Yes | W.QMessageBox.Cancel, W.QMessageBox.Cancel)
            if choice != W.QMessageBox.Yes:
                checkbox.setChecked(False)
                return
        if not self.save(**{key:value}):
            checkbox.setChecked(not value)
        if key == 'dark':
            self.apply_theme()
            self.hint()

    def tray_tools(self, menu):
        self.tray_toggle = menu.addAction("", self.tray_connection)
        self.tray_stop = menu.addAction("", self.emergency_stop)
        self.tray_cleanup = menu.addAction("", self.recover_session)
        self.tray_report = menu.addAction("", self.show_report)
        self.tray_start = menu.addAction("")
        self.tray_start.setCheckable(True)
        self.tray_start.triggered.connect(self.startup.click)
        menu.addSeparator()
        self.tray_state()

    def tray_state(self):
        if not hasattr(self, "tray_toggle"):
            return
        t = self.t
        state = self.status["state"]
        action = {"connecting": t("Cancel", "İptal"),
                  "ready": t("Disconnect", "Bağlantıyı kes"),
                  "retrying": t("Disconnect", "Bağlantıyı kes"),
                  "disconnecting": t("Disconnecting…", "Bağlantı kesiliyor…")}
        first = not self.config["profile"] and self.config["active"] < 0
        fallback = t("Choose profile…", "Profil seç…") if first else t("Connect", "Bağlan")
        self.tray_toggle.setText(action.get(state, fallback))
        self.tray_toggle.setEnabled(state != "disconnecting" and not self.upgrading)
        self.tray_stop.setText(t("Emergency stop", "Acil durdur"))
        self.tray_stop.setEnabled(state in ("ready", "connecting", "retrying")
                                  or state == "offline" and bool(self.config["last_request"]))
        self.tray_cleanup.setText(self.cleanup.text())
        self.tray_cleanup.setEnabled(state == "offline" and not self.cleanup_task and not self.upgrading)
        self.tray_report.setText(t("Session report", "Oturum raporu"))
        self.tray_start.setText(self.startup.text())
        self.tray_start.setChecked(self.startup.isChecked())

    def tray_connection(self):
        if self.upgrading or self.status["state"] == "disconnecting":
            return
        if self.status["state"] == "offline":
            self.restore()
        self.toggle()

    def emergency_stop(self):
        # Existing disconnect closes the helper's pipe, triggering its own
        # session-scoped cleanup. Never kill it or flush other network rules.
        if self.status["state"] == "offline":
            self.cancel_request("emergency")
            self.render()
        elif self.status["state"] in ("ready", "connecting", "retrying"):
            self.toggle(emergency=True)
            self.show_report()

    def pause_recovery(self, kind):
        # The authorized helper owns cleanup. Never loop through pkexec after
        # loss of a known-good baseline. Wait for a deliberate new connection.
        if self.closed or self.upgrading or self.status["state"] != "ready":
            return
        self.emergency_stop()
        message = (self.t("Local DNS failed twice.", "Yerel DNS iki kez yanıt vermedi.") if kind == "dns"
                   else self.t("Both test sites failed twice.", "İki deneme sitesi de iki kez yanıt vermedi."))
        self.notify_change(message + " " + self.t(
            "Routing paused. Check your connection, then choose Connect.",
            "Yönlendirme duraklatıldı. Ağınızı kontrol edip Bağlan’ı seçin."))

    def recover_session(self):
        if not self.upgrading and self.status["state"] in ("ready", "connecting", "retrying"):
            self.emergency_stop()
            return
        if self.cleanup_task or self.status['state'] != 'offline' or self.upgrading:
            return
        t = self.t
        self.show_report()
        answer = W.QMessageBox.question(self, self.cleanup.text(), t(
            'Check for an interrupted session and remove its verified RouteLeap network rules? Administrator approval is required.',
            'Yarım kalan oturuma ait doğrulanmış RouteLeap ağ kuralları temizlensin mi? Yönetici onayı gerekir.'),
            W.QMessageBox.Yes | W.QMessageBox.Cancel, W.QMessageBox.Cancel)
        if answer != W.QMessageBox.Yes or self.status['state'] != 'offline' or self.upgrading:
            return
        self.cancel_request('emergency')
        task = C.QProcess(self)
        self.cleanup_task = task
        self.tools_state()
        def done(code, status=C.QProcess.NormalExit):
            if self.cleanup_task is not task:
                return
            self.cleanup_task = None
            task.deleteLater()
            if status != C.QProcess.NormalExit:
                code = -1
            results = {
                0: t("Removed the interrupted session.", "Yarım kalan oturum temizlendi."),
                10: t("No previous session to clean up.", "Temizlenecek oturum bulunamadı."),
                11: t("Another session is active.", "Başka bir oturum etkin."),
                12: t("Could not verify ownership. No changes made.", "Sahiplik doğrulanamadı. Ayarlar değiştirilmedi."),
                13: t("Cleanup incomplete. Review the network settings.", "Temizleme tamamlanamadı. Ağ ayarlarını kontrol edin.")}
            self.log(results.get(code, t("Recovery unavailable or cancelled.", "Kurtarma başlatılamadı veya iptal edildi.")),
                     code not in (0,10))
            self.tools_state()
            self.doctor.refresh()
        task.finished.connect(done)
        task.errorOccurred.connect(lambda err: done(-1) if err == C.QProcess.FailedToStart else None)
        task.start("/usr/bin/pkexec", ["--disable-internal-agent", "/usr/lib/routeleap/recover"])

    def show_report(self):
        self.restore()
        self.tabs.setCurrentIndex(2)

    def connect_at_login(self):
        if self.readonly and preferences.login_connect():
            self.action_needed = True
            self.log(self.t("Unlock the keyring and reopen RouteLeap.",
                            "Anahtarlığın kilidini açıp RouteLeap’i tekrar başlatın."), True)
            self.render()
            return
        if (preferences.login_connect() and not self.login_handled and not self.closed
                and self.config["last_request"] != ""
                and not self.upgrading and self.status["state"] == "offline"
                and (self.config["profile"] or self.config["active"] >= 0)):
            self.begin_connection(resume=True)

    def toggle_login_connection(self, value):
        try:
            if not self.startup.isChecked():
                raise ValueError()
            preferences.startup(True, connect=value)
            discord_login.sync(self)
        except (OSError, ValueError):
            self.connect_login.setChecked(not value)
            self.log(self.t("Could not update login connection.", "Otomatik bağlantı değiştirilemedi."), True)

    def toggle_startup(self, value):
        try:
            preferences.startup(value)
            self.connect_login.setChecked(False)
            self.connect_login.setEnabled(value)
            discord_login.sync(self)
        except (OSError,ValueError):
            self.startup.setChecked(not value)
            self.log(self.t("Could not update the login entry.", "Başlangıç kaydı değiştirilemedi."), True)

        self.tray_state()

    def load_filter(self):
        path, _ = W.QFileDialog.getOpenFileName(self, self.import_list.text(), '', 'Text (*.txt)')
        if path:
            try:
                if not os.path.isfile(path):
                    raise ValueError()
                with open(path, 'rb') as stream:
                    text = stream.read(4194305).decode('utf-8')
                if not text:
                    raise ValueError()
                f = Filters(custom=text)
                if len(f.direct_apps) > 32:
                    raise ValueError()
                self.save(custom=text)
            except (OSError, ValueError):
                self.log(self.t("Invalid UTF-8 filter list or limit exceeded.", "Liste biçimi hatalı veya sınırı aşıyor."), True)

    def sync_sites(self):
        self.session.options = dict(self.session.options if isinstance(self.session.options, dict) else {},
                                    learning=self.config['learning'], scopes=self.config['scopes'])
        if self.status['state'] == 'ready':
            self.call(self.session.update, self.config['rules'])

    def learning_changed(self, value):
        if self.save(learning=value):
            self.sync_sites()
        else:
            self.learn.setChecked(not value)

    def can_learn_apps(self):
        return (self.config["learning"] and self.config["app_mode"] and not self.config["game"]
                and (self.status["state"] == "offline" or
                     self.status["state"] == "ready" and self.status.get("apps", False)))

    def app_learning_changed(self, value):
        if value:
            prompt = self.t(
                "RouteLeap will use /proc to match your processes to established TCP connections on port 443 "
                "in this network namespace. It checks for two verified tunnel sites on separate IP addresses within 20 seconds. "
                "Shared servers can cause false matches. No message contents are read.\n\n"
                "It saves up to 16 executable paths locally in encrypted settings, without IP history. "
                "New TCP and UDP connections for these applications will use the tunnel, including traffic to other sites. "
                "Manual rules and exclusions take priority. Pausing keeps learned routes. Enable app learning?",
                "RouteLeap bu ağ ad alanında /proc üzerinden size ait işlemleri 443 numaralı bağlantı noktasındaki "
                "kurulu TCP bağlantılarıyla eşleştirir. 20 saniye içinde farklı IP adreslerindeki iki doğrulanmış tünel sitesine bağlantı arar. "
                "Paylaşılan sunucular hatalı eşleşmeye yol açabilir. Mesaj içerikleri okunmaz.\n\n"
                "En fazla 16 uygulamanın dosya yolu yerel şifreli ayarlara kaydedilir. IP geçmişi tutulmaz. "
                "Bu uygulamaların başka siteler dahil yeni TCP ve UDP bağlantıları tüneli kullanır. "
                "Elle eklenen kurallar ve istisnalar önceliklidir. Duraklatınca öğrenilen yollar korunur. Öğrenme açılsın mı?")
            if (not self.can_learn_apps() or
                    W.QMessageBox.question(self, self.learn_apps.text(), prompt, W.QMessageBox.Yes | W.QMessageBox.Cancel,
                                           W.QMessageBox.Cancel) != W.QMessageBox.Yes or not self.can_learn_apps()):
                self.tools_state()
                return
        if not self.save(learn_apps=value):
            self.tools_state()

    def change_scope(self, active):
        index = self.rules.currentRow()
        if index < 0:
            return
        host = self.config['rules'][index]['target']
        scopes = set(self.config['scopes'])
        if active:
            if not safe_scope(host):
                self.scope.setChecked(False)
                return
            scopes.add(host)
        else:
            scopes.discard(host)
        if self.save(scopes=sorted(scopes)):
            self.sync_sites()
        else:
            self.scope.setChecked(not active)

    def set_app_choice(self, index):
        pos = self.apps.currentRow()
        if not 0 <= pos < len(self.config["apps"]) or not self.app_choice.isEnabled():
            return
        path = self.config["apps"][pos]
        choices = self.config["app_choices"].copy()
        choice = dict(mode=("direct" if index % 2 else "tunnel"), match=("name" if index >= 2 else "path"))
        if choices.get(path) == choice:
            return
        if choice["match"] == "name":
            basename = os.path.basename(path)
            count = sum(os.path.basename(p) == basename for p in self.config["apps"])
            name = html.escape(basename)
            text = self.t(
                f"Apply this route to every application named <b>{name}</b>?<br>"
                f"This includes {count} saved paths and future installations. Direct rules take priority.",
                f"<b>{name}</b> adlı tüm uygulamalara bu yol uygulansın mı?<br>"
                f"Kayıtlı {count} yol ve gelecekteki kurulumlar kapsanır. Doğrudan kurallar önceliklidir.")
            answer = W.QMessageBox.question(self, self.app_choice.itemText(index), text,
                                           W.QMessageBox.Yes | W.QMessageBox.Cancel,
                                           W.QMessageBox.Cancel)
            if (answer != W.QMessageBox.Yes or not self.app_choice.isEnabled()
                    or self.apps.currentRow() != pos or pos >= len(self.config["apps"])
                    or self.config["apps"][pos] != path or self.config["app_choices"] != choices):
                self.tools_state()
                return
        choices[path] = choice
        if not self.save_apps(self.config["apps"], choices):
            self.tools_state()

    def sync_apps(self, rules=None):
        if self.status["state"] == "ready" and self.status.get("apps"):
            self.call(self.session.watch, preferences.app_rules(self.config) if rules is None else rules)

    def save_apps(self, apps, choices, learned_apps=None):
        prior = self.config["learned_apps"] if learned_apps is None else learned_apps
        learned = [path for path in prior if path not in apps]
        data = dict(self.config, apps=apps, app_choices=choices, learned_apps=learned)
        try:
            if len(apps) > 32:
                raise ValueError(self.t("At most 32 applications.", "En fazla 32 uygulama."))
            preferences.validate_learned_apps(learned, apps)
            rules = preferences.app_rules(data)
        except ValueError as exc:
            self.log(str(exc), True)
            self.tools_state()
            return False
        if not self.save(apps=apps, app_choices=choices, learned_apps=learned):
            return False
        self.sync_apps(rules)
        return True

    def tools_state(self):
        t = self.t
        erase.state(self)
        service_ui.state(self)
        self.cleanup.setEnabled(self.status["state"] != "disconnecting" and self.cleanup_task is None and not self.upgrading)
        self.connect_button.setEnabled(self.status["state"] != "disconnecting" and self.cleanup_task is None)
        offline = self.status['state'] == 'offline'
        ready = self.status['state'] == 'ready'
        self.tray_state()
        self.pick_app.setEnabled(ready or offline)
        self.forget.setEnabled((ready or offline) and bool(self.apps.selectedItems()))
        sample = self.status.get("observation") or {}
        if not sample or sample.get("finished"):
            self.observe.setToolTip(t(
                "Select a matched application or launch one here. The counters cover IPv4 and supported IPv6 traffic.",
                "Eşleşen bir uygulama seçin veya buradan başlatın. IPv4 ve desteklenen IPv6 trafiği sayılır."))
        for checkbox in (self.doh, self.recover_dns, self.prefer_ipv4, self.ads, self.trackers,
                         self.check_tunnel, self.import_list, self.manage_profiles):
            checkbox.setEnabled(offline)
        self.drop_list.setEnabled(offline and bool(self.config['custom']))
        selected = self.apps.currentRow()
        has_app = bool(self.apps.selectedItems()) and 0 <= selected < len(self.config['apps'])
        self.app_choice.setEnabled(has_app and (ready or offline))
        self.launch.setText(t('Launch in tunnel', 'Tünelde başlat'))
        self.app_state.clear()
        if has_app:
            path = self.config['apps'][selected]
            choice = self.config['app_choices'].get(path,{})
            direct = choice.get("mode") == "direct"
            self.app_choice.setCurrentIndex(2 * (choice.get('match') == 'name') + int(direct))
            rows = self.status.get("applications", [])
            own = next((r for r in rows if r.get("path") == path), None)
            override = next((r for r in rows if r.get("match") == "name" and r.get("mode") == "direct"
                             and os.path.basename(r.get("path", "")) == os.path.basename(path)), None)
            if direct or override:
                self.launch.setText(t("Launch direct", "Doğrudan başlat"))
            match = own or override
            if match:
                state = match["state"]
                self.app_state.setText({'matched':t('Matched','Eşleşti'), 'shared':t('Shared scope','Paylaşılan grup'),
                                        'conflict':t('Conflict','Çakışma'), 'waiting':t('Waiting','Bekliyor'),
                                        'unavailable':t('Unavailable','Kullanılamıyor')}.get(state, '—'))
                if state in ("waiting", "matched"):
                    how = (t("Executable", "Uygulama dosyası") if match.get("socket_match")
                           else t("Dedicated group", "Ayrı grup"))
                    self.app_state.setText(self.app_state.text() + " · " + how)
        self.learn.setEnabled(ready or offline)
        self.learn_apps.setChecked(self.config["learn_apps"])
        self.learn_apps.setEnabled(self.can_learn_apps() or
                                   ((ready or offline) and self.config["learn_apps"]))
        sel = self.rules.currentRow()
        rule = self.config['rules'][sel] if self.rules.selectedItems() and 0 <= sel < len(self.config['rules']) else {}
        host = rule.get('target', '')
        self.scope.setEnabled((ready or offline) and rule.get('mode') == 'tunnel' and safe_scope(host))
        self.scope.setChecked(host in self.config['scopes'])
        busy = self.status.get('checking', False)
        self.cancel_check.setEnabled(ready and busy)
        for widget in (self.repair, self.prove):
            widget.setEnabled(ready and not busy)
        self.list_label.setText(t("Custom list loaded", "Özel liste yüklendi") if self.config['custom'] else
                                t("No custom list", "Özel liste yok"))
        self.reset.setEnabled((ready or offline) and bool(self.status.get("learned") or self.config["cached"]
                                                         or self.config["learned_apps"]))

    def repair_site(self):
        from .gui import target_name
        if not self.repair.isEnabled():
            return
        try:
            host = target_name(self.test_host.text(), 'auto')
            if protected(host):
                raise ValueError()
            self.call(self.session.repair, host)
        except ValueError:
            self.log(self.t("Choose an eligible public domain.", "Uygun bir genel alan adı seçin."), True)

    def report(self, event):
        t = self.t
        text = t('Direct','Doğrudan') + ' ' + event['direct'] + '   ·   ' + t('Tunnel','Tünel') + ' ' + event['tunnel']
        if event['repaired']:
            text += t("   ·   Route verified and added", "   ·   Yol doğrulandı ve eklendi")
        elif event['proof']:
            text += t("   ·   Check shared IPs or exclusions", "   ·   Ortak IP ve istisnaları kontrol edin")
        self.log(text)
        self.last_report = text

    def copy_summary(self):
        status = self.status
        from . import __version__
        def flag(value):
            return "yes" if value is True else "no" if value is False else "unknown"
        dns = status.get("dns", {})
        text = "\n".join((
            f"RouteLeap Linux {__version__} · {status['state']}",
            f"IP routes {status.get('routes', 0)} · IPv6 global {flag(status.get('ipv6'))}",
            f"DNS observer {flag(dns.get('active', False))} · blocked {dns.get('blocked', 0)}",
            f"WireGuard handshake {flag(status.get('handshake'))} · TLS {flag(status.get('verified'))}",
            f"Apps {flag(status.get('apps'))} · learned {status.get('learned', 0)}",
            getattr(self, "last_report", ""), self.doctor.summary(), self.recovery_summary(), self.recent_events())).strip()
        W.QApplication.clipboard().setText(text)
        self.log(self.t("Summary copied without destinations or keys.", "Özet adres ve anahtar içermeden kopyalandı."))

    def refresh_learned(self):
        routes_ui.refresh(self)

    def enable_learned(self):
        selected = routes_ui.selected(self)
        routes_ui.detail(self, selected)
        enabled = bool(selected and not selected["readonly"]) and self.status['state'] in ('offline','ready')
        for widget in (self.learned_keep, self.learned_remove, self.learned_direct):
            widget.setEnabled(enabled)
        if selected and selected["key"][0] == "learned_app" and selected["mode"] == "direct":
            self.learned_keep.setEnabled(False)

    def retain(self, mode):
        selected = routes_ui.action_target(self)
        if not selected or selected["readonly"]:
            return
        kind, name = selected["key"]
        if kind == "learned_app":
            if (name not in self.config["learned_apps"] or name in self.config["apps"] or
                    (mode == "tunnel" and selected["mode"] == "direct")):
                return
            choices = {**self.config["app_choices"], name: dict(mode=mode, match="path")}
            self.save_apps(self.config["apps"] + [name], choices)
        elif kind == "app":
            self.apps.selectRow(self.config['apps'].index(name))
            by_name = self.config['app_choices'].get(name, {}).get("match") == "name"
            self.set_app_choice(int(mode == "direct") + 2 * by_name)
        else:
            self.entry.setText(name)
            self.mode.setCurrentIndex({'direct':1,'tunnel':0}[mode])
            self.add_rule()

    def forget_learned(self):
        selected = routes_ui.action_target(self)
        if not selected or selected["readonly"]:
            return
        kind, host = selected["key"]
        if kind == "learned_app":
            self.save_apps(self.config["apps"], self.config["app_choices"],
                           [p for p in self.config["learned_apps"] if p != host])
            return
        if kind == "app":
            self.apps.selectRow(self.config["apps"].index(host))
            self.delete("apps")
            return
        if not selected["learned"]:
            self.apply_rules([r for r in self.config["rules"] if r["target"] != host])
            return
        if self.save(cached=[h for h in self.config['cached'] if h != host]):
            if self.status['state'] == 'ready':
                if self.call(self.session.forget, host):
                    self.status = dict(self.status, items=[item for item in self.status.get("items", [])
                                                           if item.get("target") != host])
                    self.refresh_learned()
