# SPDX-License-Identifier: AGPL-3.0-only
"""User-session controls for the Linux client. Only Session handles WireGuard."""
import ipaddress
import json
import os
import re
import stat
import sys
import tempfile
from pathlib import Path

from PyQt5 import QtCore as C, QtGui as G, QtWidgets as W

from . import vault, preferences, profiles_ui, __version__

from .controls import Controls
from . import discord_login
from .diagnostics import Doctor
from .intent import Reconnect
from . import updates, update_ui, autolearn

_VERSION_LABEL = 'Linux ' + __version__.replace('-preview.', ' Preview ')
MODES = ('tunnel', 'direct', 'auto')
MAX_RULES = 64
NAMES = {
    'offline': ('Disconnected', 'Bağlantı yok'),
    'connecting': ('Connecting…', 'Bağlanıyor…'),
    'waiting': ('Waiting for network', 'Ağ bekleniyor'),
    'retrying': ('Reconnecting', 'Yeniden bağlanıyor'),
    'attention': ('Action required', 'İşlem gerekiyor'),
    'ready': ('Interface ready', 'Arayüz hazır'),
    'disconnecting': ('Disconnecting…', 'Bağlantı kesiliyor…'),
    'tunnel': ('Tunnel', 'Tünel'),
    'direct': ('Direct', 'Doğrudan'),
    'auto': ('Smart', 'Akıllı'),
    'partial': ('Partial', 'Kısmi'),
    'mixed': ('Mixed', 'Farklı'),
    'pending': ('Pending', 'Bekliyor'),
    'conflict': ('Conflict', 'Çakışma'),
    'failed': ('Failed', 'Başarısız'),
}


def target_name(raw, mode):
    name = raw.strip().removesuffix('.').lower()
    if not name or not name.isprintable() or len(name) > 253 or mode not in MODES:
        raise ValueError()
    if ":" in name:
        from .ipv6 import public
        if mode == "auto" or "%" in name or not public(name):
            raise ValueError()
        return str(ipaddress.IPv6Address(name))
    if re.fullmatch(r'[0-9.]+', name):
        ip = ipaddress.IPv4Address(name)
        if mode == 'auto' or not ip.is_global or ip.is_multicast or ip.is_reserved:
            raise ValueError()
        return str(ip)
    name = name.encode('idna').decode('ascii')
    labels = name.split('.')
    if (len(labels) < 2 or len(name) > 253 or
            not re.fullmatch(r'(?:[a-z]{2,63}|xn--[a-z0-9-]+)', labels[-1]) or
            labels[-1] in ('localhost', 'local', 'localdomain', 'lan', 'internal', 'home',
                           'corp', 'arpa', 'alt', 'example', 'onion', 'test', 'invalid') or
            not all(re.fullmatch(r'[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?', part)
                    for part in labels)):
        raise ValueError()
    return name


def config_file():
    folder = Path(os.environ.get('XDG_CONFIG_HOME', ''))
    if not folder.is_absolute():
        folder = Path.home() / '.config'
    return folder / 'routeleap' / 'panel.json'


def _private_folder(directory, create=False):
    if create:
        directory.mkdir(mode=0o700, parents=True, exist_ok=True)
    meta = directory.lstat()
    if not stat.S_ISDIR(meta.st_mode) or meta.st_uid != os.getuid() or meta.st_mode & 0o022:
        raise PermissionError()


def read_config(path):
    _private_folder(path.parent)
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, 'r', encoding='utf-8') as stream:
        info = os.fstat(stream.fileno())
        if (info.st_uid != os.getuid() or info.st_mode & 0o077 or
                not stat.S_ISREG(info.st_mode) or info.st_size > vault.LIMIT):
            raise PermissionError()
        d = json.load(stream)
    slot = None
    if isinstance(d, dict) and 'format' in d:
        d, slot = vault.open_data(d)
    elif not isinstance(d, dict) or set(d) - {'language','profile','apps','app_mode','rules','game'}:
        raise ValueError("Invalid legacy preferences")
    if (not isinstance(d, dict) or d.get('language') not in ('tr', 'en') or
            not isinstance(d.get('app_mode'), bool) or
            not isinstance(d.get('game', False), bool) or
            (d.get('game') and d['app_mode']) or
            not isinstance(d.get('apps'), list) or len(d['apps']) > 32 or
            not isinstance(d.get('rules'), list) or len(d['rules']) > MAX_RULES):
        raise ValueError()
    if not all(d['apps']) or any(str(p).endswith('.desktop') for p in d['apps']):
        raise ValueError()
    for p in [d['profile']] + d['apps']:
        if not isinstance(p, str) or (p and (not p.startswith('/') or not p.isprintable())):
            raise ValueError()
    seen = set()
    for row in d['rules']:
        if (not isinstance(row, dict) or set(row) != {'target', 'mode'} or
                not isinstance(row['target'], str) or
                target_name(row['target'], row['mode']) != row['target'] or
                row['target'] in seen):
            raise ValueError()
        seen.add(row['target'])
    d.setdefault('game', False)
    return dict({k: d[k] for k in ('language', 'profile', 'apps', 'app_mode', 'rules', 'game')},
                **preferences.validate(d), _vault=slot)


def write_config(path, data):
    _private_folder(path.parent, True)
    fd, temporary = tempfile.mkstemp(dir=path.parent, prefix='.panel-')
    try:
        with os.fdopen(fd, 'w', encoding='utf-8') as stream:
            slot = data.get('_vault') or vault.create()
            stream.write(vault.seal({k: v for k, v in data.items() if k != '_vault'}, slot))
            data['_vault'] = slot
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, path)
    finally:
        Path(temporary).unlink(missing_ok=True)


def clean_message(text):
    # Restrict messages to plain text. Never echo profile lines or key material.
    msg = str(text).splitlines()
    msg = msg[0][:512] if msg else ''
    msg = re.sub(r'(?i)(privatekey|presharedkey|password|token|secret)\s*[:=]?.*', '[…]', msg)
    msg = re.sub(r'[A-Za-z0-9_+/=-]{40,}', '[…]', msg)
    msg = msg.replace(str(Path.home()) + '/', '~/')
    return ''.join(c for c in msg[:240] if c.isprintable())


def size_text(n):
    for prefix in ('B', 'KiB', 'MiB', 'GiB', 'TiB'):
        if n < 1024 or prefix == 'TiB':
            return ('%d B' % n) if prefix == 'B' else ('%.1f %s' % (n, prefix))
        n /= 1024.0


def icon():
    out = G.QIcon()
    for side in (24, 48, 96):
        pix = G.QPixmap(side, side)
        pix.fill(C.Qt.transparent)
        painter = G.QPainter(pix)
        painter.setRenderHint(G.QPainter.Antialiasing)
        painter.scale(side / 48, side / 48)
        painter.setPen(C.Qt.NoPen)
        painter.setBrush(G.QColor('#075947'))
        painter.drawRoundedRect(0, 0, 48, 48, 13, 13)
        path = G.QPainterPath(C.QPointF(11, 32))
        path.lineTo(19, 32)
        path.cubicTo(29, 32, 19, 16, 32, 16)
        path.lineTo(36, 16)
        painter.setPen(G.QPen(G.QColor('#6ef4bb'), 4, C.Qt.SolidLine, C.Qt.RoundCap))
        painter.drawPath(path)
        painter.setPen(C.Qt.NoPen)
        painter.setBrush(G.QColor('white'))
        for x, y in ((11, 32), (36, 16)):
            painter.drawEllipse(C.QPointF(x, y), 4, 4)
        painter.end()
        out.addPixmap(pix)
    return out


CSS = """
QWidget { color:#153d36; font-size:14px; }
QWidget#window { background:#f6faf8; }
QLabel#title { font-size:23px; font-weight:700; }
QLabel#small { color:#4c6861; font-size:13px; }
QLabel#tag { color:#11644f; background:#dff4eb; border-radius:5px; padding:4px 8px; font-size:12px; font-weight:600; }
QFrame#hero { background:#0c4139; border-radius:15px; }
QLabel#state { color:white; font-size:22px; font-weight:600; }
QLabel#pale { color:#c0dfd6; font-size:13px; }
QLabel#metric { color:white; font-weight:600; font-size:15px; }
QPushButton,QComboBox,QLineEdit { background:white; border:1px solid #c9dbd6; padding:8px 12px; border-radius:7px; min-height:20px; }
QPushButton { font-weight:600; }
QPushButton:hover { background:#e5f1ec; }
QPushButton:disabled,QLineEdit:disabled,QComboBox:disabled { color:#7b8e87; background:#edf3ef; }
QPushButton#primary { color:white; background:#09694e; border:1px solid #09694e; }
QPushButton#primary:hover { background:#09513f; }
QPushButton#primary:disabled { background:#edf3ef; color:#7b8e87; border:1px solid #c9dbd6; }
QPushButton#connect { background:#75f2bb; color:#0c3b30; border:0; padding:12px 20px; font-size:15px; }
QPushButton#connect:hover { background:#a9fcd7; }
QPushButton#connect:disabled { background:#91b6ac; }
QPushButton#choose { background:#23584e; color:white; border:1px solid #578178; padding:5px 10px; }
QPushButton#choose:hover { background:#357164; }
QPushButton#choose:disabled { color:#a7c7be; }
QPushButton:focus,QComboBox:focus,QLineEdit:focus { border:2px solid #38ad88; }
QComboBox::drop-down { border:0; width:26px; }
QComboBox QAbstractItemView { background:white; color:#173d35; selection-background-color:#d8f6eb; selection-color:#074230; }
QTabWidget::pane { border:0; border-top:1px solid #d9e6e1; }
QTabBar::tab { padding:12px 18px; color:#4a625c; font-weight:600; border-bottom:3px solid transparent; }
QTabBar::tab:selected { color:#046846; border-bottom:3px solid #0f926b; }
QTabBar::tab:hover { background:#ebf4f0; }
QTableWidget,QPlainTextEdit { background:white; border:1px solid #d6e4df; border-radius:8px; color:#173d35; selection-background-color:#d8f6eb; selection-color:#074230; }
QTableWidget::item { padding:5px; border-bottom:1px solid #edf2f0; }
QHeaderView::section { background:#e8f2ed; color:#48635a; border:0; padding:8px; font-size:13px; font-weight:600; }
QToolTip { color:#153d36; background:white; padding:4px; }
QLabel#warning { color:#a13b12; font-weight:600; }
"""


class ModeBox(W.QComboBox):
    def paintEvent(self, event):
        super().paintEvent(event)
        painter = G.QPainter(self)
        painter.setRenderHint(G.QPainter.Antialiasing)
        painter.setPen(G.QPen(G.QColor('#315f52'), 1.7, C.Qt.SolidLine, C.Qt.RoundCap))
        x, y = self.width() - 16, self.height() // 2
        painter.drawLine(x - 4, y - 2, x, y + 2)
        painter.drawLine(x, y + 2, x + 4, y - 2)


def label(style='small', text=''):
    item = W.QLabel()
    item.setTextFormat(C.Qt.PlainText)
    item.setObjectName(style)
    item.setText(text)
    return item


def button(slot, style=''):
    b = W.QPushButton()
    b.setObjectName(style)
    b.clicked.connect(lambda: slot())
    b.setCursor(C.Qt.PointingHandCursor)
    return b


def row(layout, *items):
    h = W.QHBoxLayout()
    h.setSpacing(9)
    for item in items:
        if item is None:
            h.addStretch()
        elif isinstance(item, tuple):
            h.addWidget(*item)
        else:
            h.addWidget(item)
    layout.addLayout(h)
    return h


def table(n):
    t = W.QTableWidget(0, n)
    t.setShowGrid(False)
    t.setTextElideMode(C.Qt.ElideMiddle)
    t.setEditTriggers(W.QAbstractItemView.NoEditTriggers)
    t.setSelectionBehavior(W.QAbstractItemView.SelectRows)
    t.setSelectionMode(W.QAbstractItemView.SingleSelection)
    t.verticalHeader().hide()
    t.verticalHeader().setDefaultSectionSize(37)
    t.horizontalHeader().setDefaultAlignment(C.Qt.AlignLeft | C.Qt.AlignVCenter)
    t.horizontalHeader().setSectionResizeMode(0, W.QHeaderView.Stretch)
    for i in range(1, n):
        t.setColumnWidth(i, 135)
    t.setMinimumHeight(105)
    empty_layout = W.QVBoxLayout(t.viewport())
    t.empty = label()
    t.empty.setAlignment(C.Qt.AlignCenter)
    t.empty.setWordWrap(True)
    t.empty.setAttribute(C.Qt.WA_TransparentForMouseEvents)
    empty_layout.addWidget(t.empty)
    return t


class Panel(Reconnect, Controls, W.QWidget):
    def __init__(self, session, path=None, enable_tray=True):
        super().__init__()
        self.session, self.path = session, path or config_file()
        self.readonly = self.quitting = self.closed = False
        try:
            self.config = read_config(self.path)
        except (OSError, ValueError, TypeError, KeyError, RecursionError) as exc:
            self.readonly = not isinstance(exc, FileNotFoundError)
            self.config = dict(**preferences.defaults(), _vault=None, profile='', rules=[], apps=[], app_mode=False, game=False,
                               language='tr' if C.QLocale.system().name().startswith('tr') else 'en')
        self.status = {'state': 'offline'}
        self.setup_intent()
        self.app_learner = autolearn.Learner(self)
        self.cache_timer = C.QTimer(self)
        self.cache_timer.setSingleShot(True)
        self.cache_timer.timeout.connect(self.flush_cache)
        self.setObjectName('window')
        self.setWindowIcon(icon())
        self.setWindowTitle('RouteLeap · ' + _VERSION_LABEL)
        self.setStyleSheet(CSS)
        self.resize(914, 740)
        self.setAcceptDrops(True)
        layout = W.QVBoxLayout(self)
        layout.setContentsMargins(22, 15, 22, 14)
        layout.setSpacing(12)
        logo = label()
        logo.setPixmap(self.windowIcon().pixmap(34, 34))
        self.lang = button(self.switch_language)
        self.release_reply = None
        self.upgrading = self.automatic = False
        self.release_timer = C.QTimer(self)
        self.release_timer.timeout.connect(self.scheduled_release)
        self.auto_check = W.QCheckBox()
        self.auto_check.setChecked(self.config.get('auto_check') is True)
        self.auto_check.clicked.connect(self.change_checks)
        if self.auto_check.isChecked():
            self.release_timer.start(10000)
        self.check_updates = button(self.check_release)
        row(layout, logo, label('title', 'RouteLeap'), label('tag', _VERSION_LABEL), None,
            self.auto_check, self.check_updates, self.lang)

        hero = W.QFrame()
        hero.setObjectName('hero')
        area = W.QVBoxLayout(hero)
        area.setContentsMargins(20, 17, 20, 17)
        area.setSpacing(10)
        self.state = label('state')
        self.choose = button(self.select_profile, 'choose')
        self.profile = label('pale')
        self.profile.setSizePolicy(W.QSizePolicy.Ignored, W.QSizePolicy.Preferred)
        self.connect_button = button(self.toggle, 'connect')
        self.connect_button.setMinimumWidth(160)
        self.try_button = button(self.try_now, 'choose')
        row(area, self.state, None, self.try_button, self.connect_button)
        self.manage_profiles = button(lambda: profiles_ui.manage(self), 'choose')
        row(area, self.choose, (self.profile, 1), self.manage_profiles)
        self.metrics = []
        line = W.QHBoxLayout()
        for _ in range(4):
            column = W.QVBoxLayout()
            title, value = label('pale'), label('metric')
            column.setSpacing(2)
            column.addWidget(title)
            column.addWidget(value)
            self.metrics.append((title, value))
            line.addLayout(column, 1)
        area.addLayout(line)
        layout.addWidget(hero)

        self.tabs = W.QTabWidget()
        layout.addWidget(self.tabs, 1)
        sites, apps, diagnostics = self.page(), self.page(), self.page()
        self.entry = W.QLineEdit()
        self.entry.setMaxLength(253)
        self.entry.returnPressed.connect(self.add_rule)
        self.mode = ModeBox()
        self.mode.addItems(MODES)
        self.mode.setMinimumWidth(135)
        self.add = button(self.add_rule, 'primary')
        row(sites, (self.entry, 1), self.mode, self.add)
        self.explain = label()
        self.explain.setWordWrap(True)
        sites.addWidget(self.explain)
        self.rules = table(3)
        sites.addWidget(self.rules, 1)
        self.reset = button(self.reset_learning)
        self.remove = button(lambda: self.delete('rules'))
        self.rules.itemSelectionChanged.connect(self.enable_actions)
        self.rules.cellDoubleClicked.connect(self.edit_rule)
        self.game = W.QCheckBox()
        self.game.setChecked(self.config['game'])
        self.game.clicked.connect(self.game_changed)
        row(sites, self.game, None, self.reset, self.remove)

        self.app_mode = W.QCheckBox()
        self.app_mode.setChecked(self.config['app_mode'])
        self.app_mode.clicked.connect(self.app_mode_changed)
        self.pick_app = button(self.add_app)
        self.app_info = label()
        self.app_info.setWordWrap(True)
        row(apps, self.app_mode, None, self.pick_app)
        apps.addWidget(self.app_info)
        self.apps = table(1)
        apps.addWidget(self.apps, 1)
        self.app_counts = label('small')
        self.app_counts.setSizePolicy(W.QSizePolicy.Ignored, W.QSizePolicy.Preferred)
        self.app_counts.setTextInteractionFlags(C.Qt.TextSelectableByMouse)
        apps.addWidget(self.app_counts)
        self.launch = button(self.launch_app, 'primary')
        self.observe = button(self.observe_app)
        self.forget = button(lambda: self.delete('apps'))
        self.apps.itemSelectionChanged.connect(self.enable_actions)
        row(apps, self.forget, None, self.observe, self.launch)

        self.observation = label()
        self.observation.setWordWrap(True)
        diagnostics.addWidget(self.observation)
        self.report_line = label()
        self.report_line.setWordWrap(True)
        diagnostics.addWidget(self.report_line)
        self.doctor = Doctor(self, diagnostics)
        self.history = W.QPlainTextEdit()
        self.history.setReadOnly(True)
        self.history.setMaximumBlockCount(192)
        if self.recent_events():
            self.history.setPlainText(self.recent_events())
        self.clear = button(self.clear_log)
        diagnostics.addWidget(self.history, 1)
        self.diagnose = button(self.check_session, 'primary')
        self.shortcut_session = None
        self.shortcut_switch = W.QCheckBox()
        if os.environ.get('XDG_SESSION_TYPE') != 'wayland':
            self.shortcut_switch.hide()
        self.shortcut_switch.clicked.connect(self.toggle_shortcut)
        row(diagnostics, self.clear, self.shortcut_switch, None, self.diagnose)
        self.message = label()
        self.message.setWordWrap(True)
        layout.addWidget(self.message)
        self.build_tools(sites, apps, diagnostics, row, button, label, table)
        self.tray = None
        if enable_tray and W.QSystemTrayIcon.isSystemTrayAvailable():
            self.tray = W.QSystemTrayIcon(self.windowIcon(), self)
            self.tray.setToolTip('RouteLeap')
            menu = W.QMenu(self)
            self.tray_open = menu.addAction('RouteLeap', self.restore)
            self.tray_tools(menu)
            self.tray_exit = menu.addAction('Quit', self.quit)
            self.tray.setContextMenu(menu)
            self.tray.activated.connect(self.activate)
            self.tray.show()
        self.translate()
        self.hint()
        self.timer = C.QTimer(self)
        self.timer.timeout.connect(self.poll)
        self.timer.start(160)

    def page(self):
        page = W.QWidget()
        self.tabs.addTab(page, '')
        layout = W.QVBoxLayout(page)
        layout.setContentsMargins(0, 14, 0, 0)
        layout.setSpacing(9)
        return layout

    def t(self, en, tr):
        return tr if self.config['language'] == 'tr' else en

    def name(self, code):
        return self.t(*NAMES[code]) if code in NAMES else '—'

    def translate(self):
        t = self.t
        self.lang.setText(t('Türkçe', 'English'))
        self.labels()
        self.update_caption()
        self.auto_check.setText(t('Check every 12 h', '12 saatte bir denetle'))
        self.auto_check.setToolTip(t('Check GitHub while RouteLeap is running. Installation requires confirmation.',
                                     'RouteLeap açıkken GitHub denetlenir. Kurulum için onay gerekir.'))
        self.check_updates.setToolTip(t('Check public Linux releases on GitHub. No automatic downloads.',
                                        'GitHub’da yayımlanan Linux sürümlerini kontrol et. Otomatik indirme yapılmaz.'))
        for i, name in enumerate((t('Sites', 'Siteler'), t('Applications', 'Uygulamalar'),
                                  t('Connection Doctor', 'Bağlantı Doktoru'))):
            self.tabs.setTabText(i, name)
        self.choose.setText(t('Choose profile', 'Profil seç'))
        for (title, _), name in zip(self.metrics, (
                t('WireGuard handshake', 'WireGuard el sıkışması'), t('IP routes', 'IP rotası'),
                t('Received', 'Alınan'), t('Sent', 'Gönderilen'))):
            title.setText(name)
        self.entry.setPlaceholderText(t('Domain or public IP address', 'Alan adı veya genel IP adresi'))
        self.entry.setAccessibleName(self.entry.placeholderText())
        self.mode.setAccessibleName(t('Routing mode', 'Yönlendirme modu'))
        for i, m in enumerate(MODES):
            self.mode.setItemText(i, self.name(m))
        self.add.setText(t('Add / update', 'Ekle / güncelle'))
        self.rules.empty.setText(t('No sites yet. Add a destination above to choose its route.',
                                   'Henüz site eklemediniz. Bağlantı yolunu seçmek için yukarıdan bir hedef ekleyin.'))
        self.apps.empty.setText(t('Add an executable to create a launcher.', 'Başlatmak istediğiniz uygulamanın dosyasını ekleyin.'))
        self.explain.setText(t('Smart checks added domains directly first. Sites sharing an IP may follow the same route.',
                               'Akıllı mod eklediğiniz alan adlarında önce doğrudan yolu dener. Aynı IP’yi paylaşan siteler aynı yolu kullanabilir.'))
        self.rules.setToolTip(t('Double-click a rule to edit its mode.', 'Modu düzenlemek için kurala çift tıklayın.'))
        self.rules.setHorizontalHeaderLabels([t('Destination', 'Hedef'), t('Rule', 'Kural'), t('Result', 'Sonuç')])
        self.reset.setText(t('Clear learned routes', 'Öğrenilenleri temizle'))
        self.game.setText(t('Game mode · TCP 443 only', 'Oyun modu · Yalnız TCP 443'))
        self.game.setToolTip(t('Only TCP 443 to selected destinations uses the tunnel. UDP, including voice and QUIC, stays on the usual route. Disables whole-app routing.',
                               'Seçili hedeflerde yalnız TCP 443 tünele girer. Ses ve QUIC dahil UDP normal yolu izler. Uygulama yönlendirmesini kapatır.'))
        self.remove.setText(t('Remove rule', 'Kuralı kaldır'))
        self.app_mode.setText(t('Enable app routing when connecting', 'Bağlanırken uygulama yönlendirmesini aç'))
        self.pick_app.setText(t('Add application', 'Uygulama ekle'))
        self.apps.setHorizontalHeaderLabels([t('Executable path', 'Çalıştırılabilir dosya yolu')])
        self.app_info.setText(t(
            'Requires 0.0.0.0/0. New connections can match the executable, even in a shared group. If unavailable, launch the app here in a dedicated group.',
            'Profil 0.0.0.0/0 ağına izin vermelidir. Yeni bağlantılar ortak grupta bile uygulamaya göre ayrılabilir. Destek yoksa uygulamayı buradan ayrı bir grupta başlatın.'))
        self.launch.setText(t('Launch in tunnel', 'Tünelde başlat'))
        self.forget.setText(t('Remove from list', 'Listeden kaldır'))
        self.observation.setText(t('A WireGuard handshake confirms peer contact. It does not verify a specific site, call or game. The local encrypted report retains up to 192 connection events.',
                                   'WireGuard el sıkışması karşı uca ulaşıldığını gösterir. Site, arama veya oyun başarısı ayrıca kontrol edilir. Şifreli yerel raporda en fazla 192 bağlantı olayı tutulur.'))
        self.history.setPlaceholderText(t('Session events will appear here.', 'Oturum olayları burada görünecek.'))
        self.clear.setText(t('Clear events', 'Olayları temizle'))
        self.shortcut_switch.setText(t('Emergency shortcut for this session', 'Bu oturum için acil durdurma kısayolu'))
        self.shortcut_switch.setToolTip(t('Choose a shortcut in your desktop portal or bind this command in Settings.',
                                          'Masaüstü portalından bir kısayol seçin veya bu komutu ayarlardan atayın.')
                                        + '\nrouteleap --emergency-stop')
        self.diagnose.setText(t('Check connection', 'Bağlantıyı kontrol et'))
        if self.tray:
            self.tray_exit.setText(t('Quit', 'Çıkış'))
        self.render()

    def hint(self):
        self.message.setObjectName('small')
        self.message.setStyleSheet('color:#c1d9d0;font-size:13px' if self.config['dark'] else 'color:#4c6861;font-size:13px')
        text = self.t('Use First connection to import a profile or review WARP registration.',
                      'Profil aktarmak veya WARP kaydını incelemek için İlk bağlantı’yı seçin.')
        if self.config['profile'] or self.config['active'] >= 0:
            text = self.t('IPv6 requires a compatible profile. Your keyring protects settings.', 'IPv6 için uyumlu profil gerekir. Ayarlarınızı masaüstü anahtarlığı korur.')
            if self.tray:
                text += self.t(' Close to hide in the tray.', ' Kapatınca sistem tepsisine gizlenir.')
        if self.readonly:
            text = self.t('Preferences unavailable. Temporary session only.', 'Tercihler okunamadı. Değişiklikler bu oturumla sınırlı.')
        self.message.setText(text)

    def log(self, message, error=False):
        text = clean_message(message)
        if text:
            self.history.appendPlainText(C.QTime.currentTime().toString('HH:mm:ss') + '   ' + text)
            self.message.setStyleSheet(('color:#ffb893' if error else 'color:#80f1c4') if self.config['dark']
                                       else ('color:#a13b12;font-weight:600' if error else 'color:#14644e'))
            self.message.setText(self.fontMetrics().elidedText(text, C.Qt.ElideRight, max(350, self.width() - 56)))

    def clear_log(self):
        if not self.config['session_events'] or self.save(session_events=[]):
            self.history.clear()
            self.hint()

    def ensure_vault(self):
        if self.readonly:
            return False
        try:
            if not self.config.get('_vault'):
                self.config['_vault'] = vault.create()
            vault._existing(self.config['_vault'])
            return True
        except (vault.Locked, ValueError):
            self.log(self.t('Unlock the desktop keyring first.', 'Önce masaüstü anahtarlığının kilidini açın.'), True)
            return False

    def flush_cache(self):
        self.cache_timer.stop()
        if not self.readonly:
            try:
                write_config(self.path, self.config)
            except (OSError, ValueError):
                self.log(self.t("New events or learned sites could not be saved.", "Yeni olaylar veya siteler kaydedilemedi."), True)

    def save(self, **change):
        new = dict(self.config, **change)
        # Selection edits cannot transfer a previous connection request.
        if self.config['last_request'] and ('profile' in change or 'active' in change or 'slots' in change):
            def selected(data):
                idx = data['active']
                return idx, data['slots'][idx] if idx >= 0 else data['profile']
            if selected(new) != selected(self.config):
                new['last_request'] = ''
                self.action_needed = False
        if not self.readonly:
            try:
                write_config(self.path, new)
            except vault.Locked:
                # Never persist unencrypted settings or silently accept a profile
                # import when the secret store cannot be reached.
                if 'slots' in change or self.config.get('_vault') or self.path.exists():
                    self.log(self.t('Unlock the desktop keyring before saving.',
                                    'Kaydetmeden önce masaüstü anahtarlığının kilidini açın.'), True)
                    return False
                self.readonly = True
                self.log(self.t('Keyring unavailable. Temporary session only.',
                                'Anahtarlık açılamadı. Tercihler bu oturumla sınırlı.'), True)
            except (OSError, ValueError):
                self.log(self.t('Could not save preferences. No changes applied.', 'Tercihler kaydedilemedi. Değişiklik uygulanmadı.'), True)
                return False
        self.cache_timer.stop()
        if {"apps", "app_choices", "learned_apps", "learning", "app_mode", "game", "custom",
                "learn_apps", "rules", "cached", "scopes"}.intersection(change):
            removed = set(self.config.get("learned_apps", [])) - set(new.get("learned_apps", []))
            self.app_learner.clear(removed)
        self.config = new
        self.hint()
        self.render()
        return True

    def switch_language(self):
        if self.save(language=self.t('tr', 'en')):
            self.translate()

    def update_caption(self):
        checking = self.release_reply is not None
        self.check_updates.setEnabled(not checking)
        self.check_updates.setText(self.t('Checking…', 'Kontrol ediliyor…') if checking
                                   else self.t('Check for updates', 'Güncellemeleri denetle'))

    def change_checks(self, enabled):
        if not self.save(auto_check=enabled):
            self.auto_check.setChecked(not enabled)
        elif enabled:
            self.scheduled_release()
        else:
            self.release_timer.stop()
            if self.automatic and self.release_reply is not None:
                self.release_reply.abort()

    def scheduled_release(self):
        if self.closed or not self.auto_check.isChecked():
            return
        self.release_timer.start(60000)
        if updates.due(self.config, C.QDateTime.currentSecsSinceEpoch()):
            self.check_release(True)

    def check_release(self, automatic=False):
        if self.release_reply is not None or self.closed or self.upgrading:
            return
        if self.auto_check.isChecked() and not self.save(last_check=C.QDateTime.currentSecsSinceEpoch()):
            self.release_timer.stop()
            return
        self.automatic = automatic
        self.release_reply = updates.start(self, self.release_result, previews=self.config['preview_updates'])
        self.update_caption()

    def release_result(self, success, tag):
        self.release_reply = None
        if self.closed:
            return
        self.update_caption()
        if tag and not self.config['preview_updates'] and not updates.version(tag)[3]:
            return
        if self.automatic:
            if self.auto_check.isChecked() and success and tag:
                message = self.t('Linux update available', 'Linux güncellemesi var') + ' · ' + tag
                self.log(message)
                if self.tray:
                    self.tray.showMessage('RouteLeap', message)
            return
        if not success:
            self.log(self.t('Could not check Linux releases on GitHub. Try again later.',
                            'GitHub’daki Linux sürümleri kontrol edilemedi. Daha sonra tekrar deneyin.'), True)
        elif not tag:
            self.log(self.t('No newer Linux release found.', 'Daha yeni bir Linux sürümü bulunamadı.'))
        else:
            title = self.t('Linux update available', 'Linux güncellemesi var')
            self.log(title + ' · ' + tag)
            update_ui.prompt(self, tag)

    def dragEnterEvent(self, event):
        if profiles_ui.drop_path(self, event.mimeData()) is not None:
            event.setDropAction(C.Qt.CopyAction)
            event.accept()
        else:
            event.ignore()

    def dropEvent(self, event):
        path = profiles_ui.drop_path(self, event.mimeData())
        if path is not None and profiles_ui.import_drop(self, path):
            event.setDropAction(C.Qt.CopyAction)
            event.accept()
        else:
            event.ignore()

    def check_session(self):
        self.doctor.refresh()
        if self.status['state'] == 'ready':
            self.call(self.session.diagnose)

    def select_profile(self):
        file, _ = W.QFileDialog.getOpenFileName(self, self.choose.text(), '', 'WireGuard (*.conf)')
        if file and file.isprintable() and file.startswith('/'):
            self.save(profile=file, active=-1)

    def toggle(self, *, emergency=False):
        if self.login_wait is not None:
            self.status = {'state': 'offline'}
            self.cancel_request('emergency' if emergency else 'disconnect')
            self.render()
        elif self.status['state'] == 'offline':
            if not self.config['profile'] and self.config['active'] == -1:
                profiles_ui.first_connection(self)
                return
            self.begin_connection()
        elif self.status['state'] != 'disconnecting':
            self.cancel_request('emergency' if emergency else 'disconnect')
            if not self.call(self.session.disconnect, not emergency and self.status['state'] == 'ready'):
                return
            if self.status['state'] == 'connecting':
                self.log(self.t('If the system authorization dialog is still open, cancel it too.',
                                'Sistem yetkilendirme penceresi hâlâ açıksa orada da iptal edin.'))
            self.status = {'state': 'disconnecting'}
            self.render()

    def call(self, function, *args):
        try:
            function(*args)
            return True
        except Exception as exc:
            self.log(str(exc) or self.t('Action failed.', 'İşlem başarısız.'), True)
            return False

    def apply_rules(self, rules):
        kept = {r["target"] for r in rules if r["mode"] == "tunnel"}
        manual = {r["target"] for r in rules}
        scopes = [h for h in self.config["scopes"] if h in kept]
        if self.save(rules=rules, scopes=scopes, cached=[h for h in self.config["cached"] if h not in manual]):
            if isinstance(self.session.options, dict):
                self.session.options["scopes"] = scopes
            if self.status['state'] == 'ready':
                # Old decisions belong to a previous set of preferences.
                self.status = dict(self.status, items=[], learned=0)
                self.render()
                if not self.call(self.session.update, rules):
                    self.log(self.t('Reconnect to apply rules.', 'Kuralları uygulamak için yeniden bağlanın.'), True)
            return True
        return False

    def edit_rule(self, index, column):
        rule = self.config['rules'][index]
        self.entry.setText(rule['target'])
        self.mode.setCurrentIndex(MODES.index(rule['mode']))
        self.mode.setFocus()

    def add_rule(self):
        mode = MODES[self.mode.currentIndex()]
        try:
            target = target_name(self.entry.text(), mode)
        except ValueError:
            self.log(self.t('Enter a public domain. Direct and Tunnel also accept public IP addresses.', 'Geçerli alan adı girin. Doğrudan ve Tünel modları genel IP adresi de kabul eder.'), True)
            return
        rules = [r for r in self.config['rules'] if r['target'] != target]
        if len(rules) >= MAX_RULES:
            self.log(self.t('Rule limit reached.', 'Kural sınırına ulaşıldı.'), True)
            return
        rules.append(dict(target=target, mode=mode))
        if self.apply_rules(rules):
            self.entry.clear()
            self.rules.selectRow(len(rules) - 1)

    def add_app(self):
        file, _ = W.QFileDialog.getOpenFileName(self, self.pick_app.text(), '/usr/bin')
        if not file:
            return
        if (not file.isprintable() or not file.startswith('/') or file.endswith('.desktop')
                or not os.path.isfile(file) or not os.access(file, os.X_OK)):
            self.log(self.t('Choose an executable file.', 'Çalıştırılabilir dosya seçin.'), True)
            return
        file = os.path.realpath(file)
        apps = self.config['apps']
        if file not in apps:
            if len(apps) >= 32:
                self.log(self.t('Application limit reached.', 'Uygulama sınırına ulaşıldı.'), True)
                return
            if not self.save_apps(apps + [file], self.config["app_choices"]):
                return
        self.apps.selectRow(self.config['apps'].index(file))

    def launch_app(self):
        current = self.apps.currentRow()
        if self.launch.isEnabled() and 0 <= current < len(self.config['apps']):
            self.call(self.session.launch, self.config['apps'][current])

    def observed(self):
        if self.status['state'] == 'ready' and self.status.get('apps') and not self.config['game']:
            return self.status.get('observation') or {}
        return {}

    def observe_app(self):
        data = self.observed()
        if data and not data.get('finished'):
            self.call(self.session.stop_observation)
            return
        current = self.apps.currentRow()
        if self.launch.isEnabled() and 0 <= current < len(self.config['apps']):
            if self.call(self.session.observe, self.config['apps'][current]):
                self.hint()

    def render_observation(self):
        t = self.t
        data = self.observed()
        running = bool(data and not data.get('finished'))
        self.observe.setEnabled(running or self.launch.isEnabled())
        self.observe.setText(t('Stop observation', 'Gözlemi durdur') if running
                             else t('Observe for 60 s', '60 sn gözlemle'))
        self.observe.setToolTip(t('Stop counting packets. The application will stay open.',
                                  'Paket sayımını durdurur. Uygulama açık kalır.') if running else
                               t('Select an app already launched here. Counters cover IPv4 and supported IPv6 traffic.',
                                 'Buradan başlattığınız bir uygulamayı seçin. IPv4 ve desteklenen IPv6 trafiği sayılır.'))
        self.app_counts.setVisible(bool(data))
        if not data:
            self.app_counts.clear()
            self.app_counts.setToolTip('')
            return

        def count(key):
            value = data.get(key)
            return str(value) if type(value) is int and value >= 0 else '—'

        elapsed = t('Finished', 'Tamamlandı') if not running else (
            count('remaining') + t(' s left', ' sn kaldı'))
        path = str(data.get('executable') or '—')
        path = ''.join(c for c in path if c.isprintable())
        name = self.app_counts.fontMetrics().elidedText(path, C.Qt.ElideMiddle,
                                                       max(170, self.width() - 380))
        family = "IPv4 + IPv6" if self.status.get("ipv6_profile") else "IPv4"
        summary = family + " " + t("packets", "paketleri") + '  ·  ' + elapsed + '  ·  ' + name
        totals = '     '.join(
            proto.upper() + '  TX ' + count(proto + '_tx') + '  RX ' + count(proto + '_rx')
            for proto in ('tcp', 'udp'))
        self.app_counts.setText(summary + '\n' + totals)
        self.app_counts.setToolTip(path.replace('&', '&amp;').replace('<', '&lt;') + '\n' +
                                  t('TX sent, RX received. Counts do not confirm voice or game quality.',
                                    'TX gönderilen, RX alınan. Paket sayısı görüşme veya oyun kalitesini doğrulamaz.'))

    def delete(self, key):
        table_view = self.apps if key == 'apps' else self.rules
        index = table_view.currentRow()
        if not 0 <= index < len(self.config[key]):
            return
        data = self.config[key].copy()
        data.pop(index)
        if key == 'apps':
            self.save_apps(data, {k:v for k,v in self.config["app_choices"].items() if k in data})
        else:
            self.apply_rules(data)
        table_view.clearSelection()
        self.enable_actions()

    def reset_learning(self):
        value = max(int(self.status.get('learned', 0)), len(self.config['cached']))
        value += len(self.config['learned_apps'])
        preserved = len(self.config["rules"]) + len(self.config["apps"]) + len(self.config["scopes"])
        answer = W.QMessageBox.question(self, self.reset.text(), self.t(
            f'Clear {value} learned routes? {preserved} site, application and subdomain entries will stay. Filters are preserved.',
            f'Öğrenilen {value} yol temizlensin mi? {preserved} site, uygulama ve alt alan kaydı ile filtreler korunur.'),
            W.QMessageBox.Yes | W.QMessageBox.Cancel, W.QMessageBox.Cancel)
        if answer == W.QMessageBox.Yes and self.status['state'] in ('ready','offline'):
            had_apps = bool(self.config['learned_apps'])
            self.app_learner.clear()
            if (self.config['cached'] or had_apps) and not self.save(cached=[], learned_apps=[]):
                return
            if had_apps:
                self.sync_apps()
            if self.status['state'] == 'ready' and self.call(self.session.reset):
                auto = {r['target'] for r in self.config['rules'] if r['mode'] == 'auto'}
                pending = [item for item in self.status.get('items', [])
                           if item['target'] not in auto and item.get('source') != 'learned']
                self.status = dict(self.status, learned=0, items=pending)
                self.render()

    def game_changed(self, active):
        if not self.save(game=active, app_mode=False if active else self.config['app_mode']):
            self.game.setChecked(not active)
            return
        self.app_mode.setChecked(self.config['app_mode'])
        if active:
            self.log(self.t('Game mode keeps UDP on its usual route and turns off whole-app routing.',
                            'Oyun modunda UDP normal yolu izler. Uygulama yönlendirmesi kapatıldı.'))

    def app_mode_changed(self, active):
        if not self.save(app_mode=active):
            self.app_mode.setChecked(not active)

    def enable_actions(self):
        ready = self.status['state'] == 'ready'
        editable = self.status['state'] in ('ready', 'offline')
        self.choose.setEnabled(self.status['state'] == 'offline')
        self.game.setEnabled(self.choose.isEnabled())
        self.app_mode.setEnabled(self.choose.isEnabled() and not self.config['game'])
        self.app_mode.setToolTip(self.t('Turn off Game mode in Sites first.',
                                       'Önce Siteler sekmesinden oyun modunu kapatın.') if self.config['game'] else '')
        for widget in (self.entry, self.mode, self.add):
            widget.setEnabled(editable)
        self.remove.setEnabled(editable and bool(self.rules.selectedItems()))
        self.reset.setEnabled(ready and self.status.get('learned', 0) > 0)
        self.pick_app.setEnabled(editable)
        self.forget.setEnabled(editable and bool(self.apps.selectedItems()))
        self.launch.setEnabled(bool(self.forget.isEnabled() and ready and self.status.get('apps')
                                    and not self.config['game']))
        self.render_observation()
        self.diagnose.setEnabled(editable and self.cleanup_task is None)
        self.tools_state()

    @staticmethod
    def put(table_view, index, col, text):
        item = table_view.item(index, col)
        if item is None:
            item = W.QTableWidgetItem()
            table_view.setItem(index, col, item)
        if text != item.text():
            item.setText(text)
            item.setToolTip(text.replace('&', '&amp;').replace('<', '&lt;'))

    def render(self):
        self.doctor.sync()
        t, s = self.t, self.status
        state = s['state']
        self.state.setText(t('Tunnel verified', 'Tünel doğrulandı') if s.get('verified') is True else self.name(state))
        if self.login_wait is not None:
            self.state.setText(t('Waiting for saved profile (up to 5 min)',
                                 'Kayıtlı profil bekleniyor (en fazla 5 dk)'))
        elif state == 'offline' and self.action_needed:
            self.state.setText(self.name('attention'))
        self.report_line.setText(self.recovery_summary())
        self.try_button.setText(t('Try now', 'Şimdi dene'))
        self.try_button.setVisible(state == 'retrying')
        self.try_button.setEnabled(state == 'retrying')
        self.refresh_retry()
        if self.tray:
            self.tray.setToolTip('RouteLeap · ' + self.state.text())
        self.connect_button.setEnabled(state != 'disconnecting' and self.cleanup_task is None)
        start = (t('Connect', 'Bağlan') if self.config['profile'] or self.config['active'] >= 0
                 else t('First connection…', 'İlk bağlantı…'))
        self.connect_button.setText({'ready': t('Disconnect', 'Bağlantıyı kes'),
                                     'connecting': t('Cancel', 'İptal'),
                                     'retrying': t('Disconnect', 'Bağlantıyı kes'),
                                     'disconnecting': self.name('disconnecting')}.get(
                                      state, start))
        path = self.config['profile']
        if self.config['active'] >= 0:
            path = self.config['slots'][self.config['active']]['name']
        self.profile.setText(Path(path).name if path else t('WireGuard • .conf', 'WireGuard • .conf'))
        self.profile.setToolTip(path.replace('&', '&amp;').replace('<', '&lt;'))
        values = (t('Observed', 'Gözlendi') if s.get('handshake') else t('Waiting', 'Bekleniyor'),
                  str(s.get('routes', 0)), size_text(s.get('rx', 0)), size_text(s.get('tx', 0)))
        for (_, value), text in zip(self.metrics, values):
            value.setText(text if state == 'ready' else '—')
        results = {i['target']: 'partial' if i.get('partial') else i['result'] for i in s.get('items', [])} if state == 'ready' else {}
        self.rules.empty.setVisible(not self.config['rules'])
        self.apps.empty.setVisible(not self.config['apps'])
        self.rules.setRowCount(len(self.config['rules']))
        for idx, rule in enumerate(self.config['rules']):
            self.put(self.rules, idx, 0, rule['target'])
            self.put(self.rules, idx, 1, self.name(rule['mode']))
            self.put(self.rules, idx, 2, self.name(results.get(rule['target'], 'pending')) if state == 'ready' else '—')
        self.refresh_learned()
        self.apps.setRowCount(len(self.config['apps']))
        for idx, filename in enumerate(self.config['apps']):
            self.put(self.apps, idx, 0, filename)
        self.enable_actions()

    def poll(self):
        self.poll_login()
        try:
            events = self.session.poll()
            self.timer.setInterval(2 if getattr(self.session, 'outgoing', None) else 160)
        except Exception as exc:
            self.log(str(exc), True)
            return
        self.refresh_retry()
        for event in events:
            if event.get('event') == 'status' and event.get('state') in ('ready', 'offline', 'connecting', 'retrying'):
                if self.status['state'] == 'disconnecting' and event['state'] != 'offline':
                    continue
                if self.status['state'] != event['state']:
                    self.history.appendPlainText(C.QTime.currentTime().toString('HH:mm:ss') + '   ' + self.name(event['state']))
                self.status = event
                self.track_session(event)
                saved = list(self.config['cached'])
                explicit = {r["target"] for r in self.config["rules"]}
                for item in event.get('items', []):
                    if (item.get("source") == "learned" and item["result"] == "tunnel" and
                            item["target"] not in saved and item["target"] not in explicit):
                        saved.append(item["target"])
                if saved[-128:] != self.config["cached"]:
                    self.config["cached"] = saved[-128:]
                    if not self.readonly and not self.cache_timer.isActive():
                        self.cache_timer.start(2500)
                if event['state'] == 'offline' and self.cache_timer.isActive():
                    self.flush_cache()
                self.render()
                self.app_learner.tick()
            elif event.get('event') == 'report':
                self.report(event)
            elif event.get('event') in ('error', 'info'):
                message = event.get('message', '')
                if message == 'Network changed or resumed. Rechecking routes.':
                    discord_login.invalidate(self)
                    self.app_learner.clear()
                    message = self.t(message, 'Ağ değişti veya sistem uyandı. Yollar yeniden denetleniyor.')
                elif message == 'Trying another IPv4 address for the same WireGuard peer.':
                    message = self.t(message, 'Aynı WireGuard sunucusunun başka bir IPv4 adresi deneniyor.')
                elif message == 'No usable public IPv4 address for the WireGuard hostname.':
                    message = self.t(message, 'Bu WireGuard sunucusu için kullanılabilir bir genel IPv4 adresi bulunamadı.')
                self.log(message, event['event'] == 'error')
        discord_login.tick(self)

    def toggle_shortcut(self, enabled):
        if self.shortcut_session is not None:
            self.shortcut_session.close()
            self.shortcut_session = None
        if not enabled:
            return
        try:
            from .shortcut import Portal
            self.shortcut_session = Portal(self)
            self.shortcut_session.start()
        except (ImportError, OSError, RuntimeError, ValueError):
            self.shortcut_failed()

    def shortcut_failed(self):
        self.shortcut_switch.setChecked(False)
        self.toggle_shortcut(False)
        self.log(self.t('Shortcut unavailable or cancelled. Bind this command in desktop settings',
                        'Kısayol kullanılamıyor veya iptal edildi. Masaüstü ayarlarından şu komutu atayın')
                 + ' · routeleap --emergency-stop', True)

    def restore(self):
        self.showNormal()
        self.raise_()
        self.activateWindow()

    def activate(self, reason):
        if reason in (W.QSystemTrayIcon.Trigger, W.QSystemTrayIcon.DoubleClick):
            self.restore()

    def quit(self, *, preserve_request=False):
        if self.upgrading:
            return
        self.shutting_down = self.shutting_down or preserve_request
        self.quitting = True
        self.close()
        W.QApplication.quit()

    def closeEvent(self, event):
        if self.upgrading:
            event.ignore()
            return
        if not self.quitting and self.tray is not None and W.QSystemTrayIcon.isSystemTrayAvailable():
            event.ignore()
            self.hide()
            return
        if not self.closed:
            if self.shutting_down or W.QApplication.instance().isSavingSession():
                if self.resume_requested:
                    self.record('shutdown')
            elif not self.readonly or self.resume_requested:
                self.cancel_request('quit')
            self.closed = True
            self.doctor.close()
            self.app_learner.clear()
            self.toggle_shortcut(False)
            if self.cache_timer.isActive():
                self.flush_cache()
            self.release_timer.stop()
            self.timer.stop()
            if self.release_reply is not None:
                self.release_reply.abort()
            if self.tray:
                self.tray.hide()
            self.call(self.session.close)
        event.accept()


def main(login=False):
    from .client import Session
    from .emergency import Endpoint
    W.QApplication.setAttribute(C.Qt.AA_EnableHighDpiScaling, True)
    W.QApplication.setAttribute(C.Qt.AA_UseHighDpiPixmaps, True)
    app = W.QApplication([sys.argv[0]])
    app.setStyle('Fusion')
    app.setApplicationName('RouteLeap')
    try:
        instance = preferences.PanelInstance()
        if not instance.claim(login=login):
            return 0
    except OSError:
        W.QMessageBox.warning(None, 'RouteLeap', 'Cannot access the private desktop runtime directory.')
        return 1
    stop_endpoint = None
    try:
        session = Session()
        window = Panel(session)
        app.commitDataRequest.connect(lambda manager: setattr(window, 'shutting_down', True))
        window.show()
        instance.bind(window.restore, window.connect_at_login)
        try:
            stop_endpoint = Endpoint(instance.runtime, window)
        except OSError:
            window.log(window.t('Desktop emergency command unavailable. Use Disconnect here.',
                                'Masaüstü acil durdurma komutu kullanılamıyor. Panelden bağlantıyı kesin.'), True)
        if login:
            C.QTimer.singleShot(0, window.connect_at_login)
        try:
            return app.exec_()
        finally:
            if not window.closed:
                session.close()
    finally:
        if stop_endpoint:
            stop_endpoint.close()
        instance.close()
