# SPDX-License-Identifier: AGPL-3.0-only
"""Optional desktop-only Discord launch for a resumed, authorized login session."""
import os
from pathlib import Path
import stat
import subprocess
import time

from . import preferences
from .filters import Filters

DISCORD = Path('/usr/share/discord/Discord')
DOMAINS = ('discord.com', 'discord.gg', 'discordapp.com', 'discordapp.net',
           'discordcdn.com', 'discord.media')
WAIT = 300


def build(panel):
    from PyQt5 import QtWidgets as W
    box = panel.discord_login = W.QCheckBox()
    box.setChecked(panel.config['discord_login'])
    box.setEnabled(not panel.readonly and panel.connect_login.isChecked())
    box.clicked.connect(lambda value: _toggle(panel, value))
    return box


def labels(panel):
    panel.discord_login.setText(panel.t('Open Discord when connected at login',
                                       'Oturum açınca bağlantı hazırsa Discord’u aç'))
    panel.discord_login.setToolTip(panel.t(
        'Enable both login options. Turn off Discord’s own startup and add a Discord tunnel rule. '
        'RouteLeap waits up to five minutes. Native Discord .deb only.',
        'İki oturum seçeneğini açın. Discord’un kendi otomatik başlangıcını kapatın ve Discord '
        'için tünel kuralı ekleyin. En fazla beş dakika beklenir. Yalnızca yerel Discord .deb paketi.'))


def sync(panel):
    enabled = not panel.readonly and panel.startup.isChecked() and panel.connect_login.isChecked()
    panel.discord_login.setEnabled(enabled)
    if not enabled:
        panel.discord_pending = None
        panel.discord_at_login = False
        if panel.login_wait is not None:
            panel.login_wait = None
            panel.status = {'state': 'offline'}
            panel.render()
        if panel.config['discord_login'] and not panel.readonly:
            panel.save(discord_login=False)
    panel.discord_login.setChecked(panel.config['discord_login'])


def _toggle(panel, value):
    from PyQt5 import QtWidgets as W
    panel.discord_pending = None
    panel.discord_at_login = False
    if not value:
        panel.save(discord_login=False)
    elif not panel.readonly and preferences.login_connect():
        if not _installed() or _autostart():
            panel.log(panel.t(
                'Install the official Discord .deb and disable Discord’s own login startup first.',
                'Önce resmî Discord .deb paketini kurun ve Discord’un kendi otomatik başlangıcını kapatın.'), True)
        elif W.QMessageBox.question(panel, 'Discord', panel.t(
                'At sign-in, wait up to five minutes for the saved connection and Discord tunnel rule, '
                'then open Discord once? Turn off Discord’s own startup first. Its settings stay unchanged.',
                'Oturum açıldığında kayıtlı bağlantı ve Discord tünel kuralı için en fazla beş dakika '
                'bekleyip Discord bir kez açılsın mı? Önce Discord’un kendi otomatik başlangıcını kapatın. '
                'Discord ayarları değişmez.'), W.QMessageBox.Yes | W.QMessageBox.No,
                W.QMessageBox.No) == W.QMessageBox.Yes:
            panel.save(discord_login=True)
    panel.discord_login.setChecked(panel.config['discord_login'])


def _installed():
    """Fixed native package only, never resolve PATH or execute a desktop entry."""
    if os.geteuid() == 0 or os.getuid() != os.geteuid():
        return False
    try:
        for path in (*reversed(DISCORD.parents), DISCORD):
            info = path.lstat()
            if (info.st_uid != 0 or info.st_mode & 0o022 or
                    not (stat.S_ISREG if path == DISCORD else stat.S_ISDIR)(info.st_mode)):
                return False
        return not info.st_mode & (stat.S_ISUID | stat.S_ISGID) and os.access(DISCORD, os.X_OK)
    except OSError:
        return False


def _autostart():
    home = os.environ.get('XDG_CONFIG_HOME') or str(Path.home() / '.config')
    dirs = os.environ.get('XDG_CONFIG_DIRS') or '/etc/xdg'
    seen = set()
    try:
        for root in (home, *dirs.split(':')):
            if not os.path.isabs(root):
                continue
            for entry in (Path(root) / 'autostart').glob('*.desktop'):
                if 'discord' not in entry.name.lower() or entry.name in seen:
                    continue
                seen.add(entry.name)
                info = entry.lstat()
                if not stat.S_ISREG(info.st_mode) or info.st_size > 32768:
                    return True
                lines = {s.strip().lower() for s in entry.read_text(encoding='utf-8').splitlines()}
                if not lines.intersection({'hidden=true', 'x-gnome-autostart-enabled=false'}):
                    return True
        return False
    except (OSError, UnicodeError):
        return True


def _running():
    for entry in Path('/proc').iterdir():
        if entry.name.isdigit():
            try:
                if entry.stat().st_uid == os.getuid() and (entry / 'comm').read_bytes().strip().lower() == b'discord':
                    return True
            except OSError:
                continue
    return False


def _related(host):
    return host in DOMAINS or host.endswith(tuple('.' + d for d in DOMAINS))


def _matches(rule):
    path = Path(rule['path'])
    return path == DISCORD or (rule['match'] == 'name' and path.name == DISCORD.name)


def _policy(panel, event):
    """Return an applied launch path. Never override a direct exception."""
    opts = panel.session.options
    if event.get('handshake') is not True or (opts.get('check_tunnel') and event.get('verified') is not True):
        return None
    dns = event.get('dns')
    if not isinstance(dns, dict):
        return None
    if dns.get('active') is not True:
        if (dns or panel.discord_custom_dns or
                any(opts.get(k) for k in ('doh', 'recover', 'prefer_ipv4', 'learning', 'scopes',
                                           'ads', 'trackers', 'cached'))):
            return None
    sites = {r['target']: r['mode'] for r in panel.config['rules'] if _related(r['target'])}
    targets = set(sites).union(s for s in panel.config['cached'] if _related(s))
    rows = [r for r in event.get('items', []) if _related(r['target'])]
    if ('direct' in sites.values() or targets.difference(r['target'] for r in rows)
            or any(r['result'] != 'tunnel' or r.get('partial') or
                   r.get('observed') in ('direct', 'both', 'reset') for r in rows)):
        return None
    rules = [r for r in opts.get('app_rules', []) if _matches(r)]
    if rules:
        live = [r for r in event.get('applications', []) if _matches(r)]
        def identities(items):
            return sorted((r['path'], r['match']) for r in items)
        if (panel.session.active_apps and identities(live) == identities(rules)
                and all(r['mode'] == 'tunnel' for r in rules + live)
                and all(r['state'] in ('waiting', 'matched') for r in live)):
            return 'app'
        return None
    return 'sites' if rows else None


def _now():
    return time.clock_gettime(time.CLOCK_BOOTTIME)


def arm(panel, profile):
    if (panel.config['discord_login'] and preferences.login_connect() and not panel.readonly
            and not getattr(panel, 'discord_requested', False)):
        filters = Filters(custom=panel.session.options.get('custom', ''))
        panel.discord_custom_dns = bool(filters.exact or filters.children)
        panel.discord_invalidated = None
        until = getattr(panel, 'login_deadline', None) or _now() + WAIT
        panel.discord_pending = profile, panel.session.child, until


def invalidate(panel):
    """Discard evidence from the previous path, even with an unchanged rule revision."""
    if panel.discord_pending:
        panel.discord_invalidated = (panel.status, panel.status.get('rx')
                                      if panel.status.get('handshake') else None)


def _launch(panel, mode):
    if mode == 'app':
        panel.session.launch(str(DISCORD))
        return True
    from PyQt5.QtCore import QProcess
    started, _ = QProcess.startDetached(str(DISCORD), [], '/')
    return started


def tick(panel):
    """Consume the final helper status only, including during background retries."""
    if not panel.discord_pending:
        return
    profile, child, until = panel.discord_pending
    sess, event = panel.session, panel.status
    if (not panel.resume_requested or not panel.config['discord_login'] or panel.readonly
            or panel.config['last_request'] != profile or panel.closed or panel.quitting
            or panel.shutting_down or panel.upgrading or sess.closing or child is None
            or child is not sess.child or child.poll() is not None):
        panel.discord_pending = None
        return
    if _now() >= until:
        panel.discord_pending = None
        panel.log(panel.t('Discord skipped. Connection or rule not ready within five minutes.',
                          'Beş dakikada bağlantı veya kural hazır olmadı. Discord açılmadı.'))
        return
    if event['state'] == 'retrying':
        invalidate(panel)
        return
    if (not sess.approved or event['state'] != 'ready' or sess.outgoing or
            event.get('revision') != sess.revision):
        return
    previous = panel.discord_invalidated
    if previous and previous[0] is event:
        return
    if previous and previous[0] is not None:
        panel.discord_invalidated = (None, previous[1])
    # A recent WireGuard handshake can survive a route change for minutes.
    # After an interruption, require fresh evidence on this authorized session.
    if (previous and previous[1] is not None and event.get('rx', 0) <= previous[1]
            and event.get('verified') is not True):
        return
    mode = _policy(panel, event)
    if not mode:
        return
    panel.discord_pending = None
    try:
        if not preferences.login_connect() or not _installed() or _autostart() or _running():
            panel.log(panel.t('Discord skipped. Check installation, running apps and startup settings.',
                              'Discord açılmadı. Kurulumu, açık uygulamaları ve başlangıç ayarlarını denetleyin.'))
            return
        panel.discord_requested = True
        if (_now() < until and child is sess.child and child.poll() is None
                and not sess.closing and panel.resume_requested and not panel.closed
                and panel.config['last_request'] == profile and panel.config['discord_login']
                and panel.status is event and sess.revision == event['revision']
                and _launch(panel, mode)):
            panel.log(panel.t('Discord launch requested.', 'Discord başlatma isteği gönderildi.'))
            return
    except (ValueError, OSError, RuntimeError, subprocess.SubprocessError):
        pass
    panel.log(panel.t('Could not request Discord launch.', 'Discord başlatma isteği gönderilemedi.'), True)
