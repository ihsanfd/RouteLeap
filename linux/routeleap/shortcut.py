# SPDX-License-Identifier: AGPL-3.0-only
"""Optional Wayland desktop portal. Imported only after an explicit user click."""
import secrets
from gi.repository import Gio, GLib
from PyQt5 import QtCore as C

BUS = 'org.freedesktop.portal.Desktop'
ROOT = '/org/freedesktop/portal/desktop'
SERVICE = 'org.freedesktop.portal.GlobalShortcuts'
REQUEST = 'org.freedesktop.portal.Request'
SESSION = 'org.freedesktop.portal.Session'
ACTION = 'routeleap-stop'


def token():
    return 'rl' + secrets.token_hex(16)


class Portal:
    def __init__(self, panel):
        self.panel = panel
        self.bus = self.session = self.request = None
        self.subs = []
        self.closed = self.bound = False
        self.timer = C.QTimer(panel)
        self.timer.setSingleShot(True)
        self.timer.timeout.connect(self.fail)

    def start(self):
        try:
            self.bus = Gio.bus_get_sync(Gio.BusType.SESSION, None)
            self.owner = self.bus.get_unique_name()[1:].replace('.', '_')
            session_token = token()
            self.session = f'{ROOT}/session/{self.owner}/{session_token}'
            self.subscribe(SESSION, 'Closed', self.session)
            self.subscribe(SERVICE, 'Activated', ROOT)
            self.subscribe(SERVICE, 'ShortcutsChanged', ROOT)
            self.invoke('CreateSession', session_token)
            self.timer.start(120000)
        except (GLib.Error, ValueError, TypeError) as exc:
            raise OSError('Shortcut portal unavailable') from exc

    def subscribe(self, interface, event, path):
        self.subs.append(self.bus.signal_subscribe(
            BUS, interface, event, path, None, Gio.DBusSignalFlags.NONE, self.signal))

    def invoke(self, method, session_token=None):
        handle = token()
        self.request = f'{ROOT}/request/{self.owner}/{handle}'
        self.subscribe(REQUEST, 'Response', self.request)
        options = {'handle_token': GLib.Variant('s', handle)}
        if session_token:
            options['session_handle_token'] = GLib.Variant('s', session_token)
            args = GLib.Variant('(a{sv})', (options,))
        else:
            # Leave the key choice entirely to the desktop and user.
            description = self.panel.t('Disconnect RouteLeap', 'RouteLeap bağlantısını kes')
            shortcut = (ACTION, {'description': GLib.Variant('s', description)})
            args = GLib.Variant('(oa(sa{sv})sa{sv})', (self.session, [shortcut], '', options))
        self.bus.call(BUS, ROOT, SERVICE, method, args, GLib.VariantType.new('(o)'),
                      Gio.DBusCallFlags.NONE, 10000, None, self.submitted, self.request)

    def submitted(self, connection, result, path):
        if self.closed:
            return
        try:
            if connection.call_finish(result).unpack() != (path,):
                self.fail()
        except GLib.Error:
            self.fail()

    def signal(self, bus, sender, path, interface, event, payload, *unused):
        if self.closed:
            return
        try:
            data = payload.unpack()
            if event == 'Closed' and path == self.session:
                self.fail()
            elif event == 'Response' and path == self.request:
                self.request = None
                if data[0] != 0:
                    self.fail()
                elif 'session_handle' in data[1]:
                    if data[1]['session_handle'] != self.session:
                        self.fail()
                    else:
                        self.invoke('BindShortcuts')
                else:
                    self.check_binding(data[1]['shortcuts'])
            elif event == 'Activated' and self.bound and data[:2] == (self.session, ACTION):
                self.panel.emergency_stop()
            elif event == 'ShortcutsChanged' and self.bound and data[0] == self.session:
                self.check_binding(data[1])
        except (GLib.Error, TypeError, KeyError, IndexError, ValueError):
            self.fail()

    def check_binding(self, shortcuts):
        label = next((attributes.get('trigger_description') for name, attributes in shortcuts
                      if name == ACTION), None)
        if not isinstance(label, str) or not label.strip():
            self.fail()
            return
        self.timer.stop()
        self.bound = True
        self.panel.log(self.panel.t('Emergency shortcut', 'Acil durdurma kısayolu') + ' · ' + label)

    def fail(self):
        if not self.closed and self.panel.shortcut_session is self:
            self.panel.shortcut_failed()

    def close(self):
        if self.closed:
            return
        self.closed = True
        self.bound = False
        self.timer.stop()
        self.timer.deleteLater()
        for item in self.subs:
            self.bus.signal_unsubscribe(item)
        for path, interface in ((self.request, REQUEST), (self.session, SESSION)):
            if path:
                self.bus.call(BUS, path, interface, 'Close', None, None,
                              Gio.DBusCallFlags.NO_AUTO_START, 2000, None, None)
