# SPDX-License-Identifier: AGPL-3.0-only
"""Desktop-only options. No root processes or network I/O here."""
import os
from PyQt5 import QtCore as C, QtWidgets as W
from . import preferences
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
        self.test_host = W.QLineEdit()
        self.test_host.setMaxLength(253)
        self.repair = button(self.repair_site, 'primary')
        self.test_host.returnPressed.connect(self.repair_site)
        self.cancel_check = button(lambda: self.call(self.session.cancel_check))
        self.prove = button(lambda: self.call(self.session.check_tunnel))
        self.copy_report = button(self.copy_summary)
        row(diagnostics, (self.test_host, 1), self.repair, self.cancel_check)
        row(diagnostics, self.prove, None, self.copy_report)
        row(sites, self.learn, self.scope, None)
        saved = self.page()
        self.learned_search = W.QLineEdit()
        self.learned_search.textChanged.connect(self.refresh_learned)
        self.showing = []
        self.learned_view = table(3)
        self.learned_direct = button(lambda: self.retain('direct'))
        self.learned_remove = button(self.forget_learned)
        self.learned_keep = button(lambda: self.retain('tunnel'), 'primary')
        self.learned_view.itemSelectionChanged.connect(self.enable_learned)
        self.dns_state = label()
        self.dns_state.setWordWrap(True)
        row(saved, (self.learned_search, 1), self.dns_state)
        saved.addWidget(self.learned_view, 1)
        row(saved, self.learned_remove, None, self.learned_direct, self.learned_keep)
        settings = self.page()
        self.ads, self.trackers, self.check_tunnel, self.startup, self.night, self.beta = [W.QCheckBox() for _ in range(6)]
        for checkbox, key in ((self.ads,'ads'), (self.trackers,'trackers'), (self.check_tunnel,'check_tunnel'),
                              (self.night,'dark'), (self.beta,'preview_updates')):
            checkbox.setChecked(self.config[key])
            checkbox.clicked.connect(lambda v, w=checkbox, k=key: self.preference(w, k, v))
        self.startup.setChecked(preferences.startup_state())
        self.startup.clicked.connect(self.toggle_startup)
        self.import_list = button(self.load_filter)
        self.drop_list = button(lambda: self.save(custom=''))
        self.list_label = label()
        self.list_label.setWordWrap(True)
        self.notes = label()
        self.notes.setWordWrap(True)
        row(settings, self.startup, self.night, self.beta, None)
        row(settings, self.check_tunnel, None)
        row(settings, self.ads, self.trackers, None)
        row(settings, self.import_list, self.drop_list, (self.list_label, 1))
        settings.addWidget(self.notes)
        settings.addStretch()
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
        QLabel#small {color:#c1d9d0;}
        QLabel#tag {color:#95f2d1; background:#184e3b;}
        """
        self.setStyleSheet(CSS + (dark if self.config['dark'] else ''))

    def labels(self):
        t = self.t
        self.tabs.setTabText(3, t("Learned", "Öğrenilenler"))
        self.tabs.setTabText(4, t("Settings", "Ayarlar"))
        for control, en, tr in (
            (self.manage_profiles, "Profiles · WARP", "Profiller · WARP"),
            (self.learn, "Discover sites automatically", "Siteleri otomatik keşfet"),
            (self.scope, "Include subdomains", "Alt alanları da kapsa"),
            (self.repair, "Diagnose and repair", "Tanıla ve onar"),
            (self.cancel_check, "Cancel", "İptal"),
            (self.prove, "Check TLS via Cloudflare", "Cloudflare ile TLS dene"),
            (self.copy_report, "Copy summary", "Özeti kopyala"),
            (self.learned_keep, "Keep in tunnel", "Tünelde tut"),
            (self.learned_direct, "Always direct", "Her zaman doğrudan"),
            (self.learned_remove, "Forget", "Unut"),
            (self.startup, "Open at login", "Oturum açınca başlat"),
            (self.night, "Dark theme", "Koyu tema"),
            (self.beta, "Include previews", "Ön sürümleri dahil et"),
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
        self.learn.setToolTip(t("Observe your local DNS responses and compare TLS paths in the background. Encrypted DNS can bypass discovery.",
                                "Yerel DNS yanıtlarını izler ve TLS yollarını arka planda karşılaştırır. Şifreli DNS keşfi atlayabilir."))
        self.scope.setToolTip(t("Select an eligible tunnel domain to include its subdomains.",
                                "Alt alanları kapsamak için uygun bir tünel alan adı seçin."))
        self.test_host.setPlaceholderText(t("Site to check with HTTPS HEAD", "HTTPS HEAD ile sınanacak site"))
        self.learned_search.setPlaceholderText(t("Search learned routes", "Öğrenilenlerde ara"))
        self.learned_view.setHorizontalHeaderLabels([t("Site", "Site"),t("Source","Kaynak"),t("Route","Yol")])
        self.notes.setText(t("DNS controls use the local systemd-resolved IPv4 stub. Encrypted DNS can bypass them. Changes to filters apply on the next connection. Examples for .txt files include block ads.example.org, allow safe.example.org, *.ads.example.org and direct game.",
                             "DNS denetimleri yerel systemd-resolved IPv4 çözücüsünü kullanır. Şifreli DNS filtreleri atlayabilir. Filtreleri bağlantıdan önce düzenleyin. .txt dosyası örnekleri arasında block ads.example.org, allow safe.example.org, *.ads.example.org ve direct oyun bulunur."))

    def preference(self, checkbox, key, value):
        if not self.save(**{key:value}):
            checkbox.setChecked(not value)
        if key == 'dark':
            self.apply_theme()
            self.hint()

    def toggle_startup(self, value):
        try:
            preferences.startup(value)
        except (OSError,ValueError):
            self.startup.setChecked(not value)
            self.log(self.t("Could not update the login entry.", "Başlangıç kaydı değiştirilemedi."), True)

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
        if pos < 0:
            return
        path = self.config['apps'][pos]
        choices = self.config['app_choices'].copy()
        choices[path] = dict(mode=('direct' if index % 2 else 'tunnel'), match=('name' if index >= 2 else 'path'))
        self.save_apps(self.config['apps'], choices)

    def save_apps(self, apps, choices):
        data = dict(self.config, apps=apps, app_choices=choices)
        try:
            rules = preferences.app_rules(data)
        except ValueError as exc:
            self.log(str(exc), True)
            self.tools_state()
            return False
        if not self.save(apps=apps, app_choices=choices):
            return False
        if self.status.get('apps'):
            self.call(self.session.watch, rules)
        return True

    def tools_state(self):
        t = self.t
        offline = self.status['state'] == 'offline'
        ready = self.status['state'] == 'ready'
        for checkbox in (self.ads, self.trackers, self.check_tunnel, self.import_list, self.manage_profiles):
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
            if direct:
                self.launch.setText(t('Launch direct','Doğrudan başlat'))
            rows = self.status.get('applications',[])
            if selected < len(rows):
                state = rows[selected]['state']
                self.app_state.setText({'matched':t('Matched','Eşleşti'), 'shared':t('Shared scope','Paylaşılan grup'),
                                        'conflict':t('Conflict','Çakışma'), 'waiting':t('Waiting','Bekliyor'),
                                        'unavailable':t('Unavailable','Kullanılamıyor')}.get(state, '—'))
        self.learn.setEnabled(ready or offline)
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
        self.reset.setEnabled(ready and bool(self.status.get('learned') or self.config["cached"]))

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
        text = "RouteLeap Linux · " + status["state"] + " · " + str(status.get("routes",0)) + " IPv4 · " + getattr(self, "last_report", "")
        W.QApplication.clipboard().setText(text)
        self.log(self.t("Summary copied without destinations or keys.", "Özet adres ve anahtar içermeden kopyalandı."))

    def refresh_learned(self):
        t = self.t
        selected = self.learned_view.currentRow()
        previous = self.showing[selected] if 0 <= selected < len(self.showing) else None
        rows = {i['target']:i for i in self.status.get('items',[]) if i.get('source')}
        q = self.learned_search.text().strip().lower()
        hosts = sorted(h for h in set(rows) | set(self.config['cached']) if q in h)
        self.showing = hosts
        self.learned_view.setRowCount(len(hosts))
        self.learned_view.empty.setText(t('Verified automatic routes appear here.', 'Doğrulanan otomatik yollar burada görünür.'))
        self.learned_view.empty.setVisible(not hosts)
        for idx,host in enumerate(hosts):
            record = rows.get(host,{})
            self.put(self.learned_view,idx,0,host)
            self.put(self.learned_view,idx,1,t('Subdomain','Alt alan') if record.get('source')=='scope' else t('Smart','Akıllı'))
            self.put(self.learned_view,idx,2,self.name(record.get('result','pending')))
        if previous in hosts:
            self.learned_view.selectRow(hosts.index(previous))
        else:
            self.learned_view.clearSelection()
        dns = self.status.get('dns',{})
        self.dns_state.setText(t("Blocked","Engellenen") + f"  {dns.get('blocked',0)} / {dns.get('seen',0)}" if dns else
                               t("DNS observer off","DNS izleme kapalı"))
        self.enable_learned()

    def enable_learned(self):
        enabled = bool(self.learned_view.selectedItems()) and self.status['state'] in ('offline','ready')
        for w in (self.learned_keep,self.learned_remove,self.learned_direct):
            w.setEnabled(enabled)

    def retain(self, mode):
        self.entry.setText(self.showing[self.learned_view.currentRow()])
        self.mode.setCurrentIndex({'direct':1,'tunnel':0}[mode])
        self.add_rule()

    def forget_learned(self):
        host = self.showing[self.learned_view.currentRow()]
        if self.save(cached=[h for h in self.config['cached'] if h != host]):
            if self.status['state'] == 'ready':
                self.call(self.session.forget, host)
