# SPDX-License-Identifier: AGPL-3.0-only
"""User-only socket, real Qt event loop, no tunnel or external desktop changes."""
from concurrent.futures import ThreadPoolExecutor
import os
from pathlib import Path
import socket
import tempfile
import time
import unittest
from unittest.mock import Mock, patch

os.environ.setdefault('QT_QPA_PLATFORM', 'offscreen')
from PyQt5 import QtWidgets as W
from routeleap import emergency as e, gui, preferences


class EmergencyTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.app = W.QApplication.instance() or W.QApplication([])

    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        env = patch.dict(os.environ, XDG_RUNTIME_DIR=temp.name, XDG_SESSION_TYPE='wayland',
                         XDG_CONFIG_HOME=temp.name)
        env.start()
        self.addCleanup(env.stop)
        self.session = Mock()
        self.session.poll.return_value = []
        self.panel = gui.Panel(self.session, self.root / 'fake/config', enable_tray=False)
        self.panel.timer.stop()
        self.addCleanup(self.panel.close)

    def endpoint(self):
        owner = preferences.PanelInstance()
        self.addCleanup(owner.close)
        self.assertTrue(owner.claim())
        endpoint = e.Endpoint(owner.runtime, self.panel)
        self.addCleanup(endpoint.close)
        return endpoint

    def send(self, endpoint):
        with ThreadPoolExecutor(max_workers=1) as pool:
            result = pool.submit(e.request, endpoint.path.parent)
            while not result.done():
                self.app.processEvents()
                time.sleep(.002)
            return result.result()

    def test_active_and_repeated_stop_are_idempotent(self):
        ep = self.endpoint()
        self.assertEqual(ep.path.stat().st_mode & 0o777, 0o600)
        self.assertEqual(self.send(ep), b'idle')
        self.session.disconnect.assert_not_called()
        self.panel.status = dict(state='ready')
        self.panel.hide()
        self.assertEqual(self.send(ep), b'stopping')
        self.assertEqual(self.send(ep), b'stopping')
        self.session.disconnect.assert_called_once()
        self.session.connect.assert_not_called()
        self.assertEqual(self.panel.tabs.currentIndex(), 2)

    def test_connecting_cancellation_and_cleanup(self):
        ep = self.endpoint()
        self.panel.status = dict(state='connecting')
        self.assertEqual(self.send(ep), b'stopping')
        self.session.disconnect.assert_called_once()
        self.assertFalse(ep.pending)
        ep.close()
        self.assertFalse(ep.path.exists())
        with self.assertRaises(FileNotFoundError):
            e.request(ep.path.parent)

    def test_unsupported_and_expired_commands_do_nothing(self):
        ep = self.endpoint()
        self.panel.status = dict(state='ready')
        for packet in (b'connect', e._REQUEST.pack(e._STOP, 0),
                       e._REQUEST.pack(e._STOP, e._now()) + b'junk'):
            with socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET) as sock:
                sock.settimeout(1)
                sock.connect(str(ep.path))
                sock.send(packet)
                for _ in range(8):
                    self.app.processEvents()
                self.assertEqual(sock.recv(5), b'')
        self.session.disconnect.assert_not_called()

    def test_other_uid_and_root_rejected(self):
        fake = Mock()
        fake.getsockopt.return_value = e._CRED.pack(4321, os.getuid() + 1, 0)
        self.assertFalse(e._same_user(fake))
        with patch.object(e.os, 'getuid', return_value=0), self.assertRaises(PermissionError):
            e.request(self.root)

    def test_only_fresh_exact_command_can_stop_and_never_start(self):
        ep = e.Endpoint.__new__(e.Endpoint)
        ep.panel = self.panel
        self.panel.status = dict(state='ready')
        def deliver(data):
            conn = Mock()
            conn.recv.return_value = data
            ep.pending = {conn: Mock()}
            ep._read(conn)
            conn.close.assert_called_once()
            self.assertEqual(ep.pending, {})
            return conn
        for bad in (b'start', e._REQUEST.pack(e._STOP, 0),
                    e._REQUEST.pack(e._STOP, e._now() + 10**10), e._REQUEST.pack(b'different', e._now())):
            deliver(bad).send.assert_not_called()
        self.session.disconnect.assert_not_called()
        deliver(e._REQUEST.pack(e._STOP, e._now())).send.assert_called_with(b'stopping')
        self.panel.status = dict(state='offline')
        deliver(e._REQUEST.pack(e._STOP, e._now())).send.assert_called_with(b'idle')
        self.session.disconnect.assert_called_once()
        self.session.connect.assert_not_called()

    def test_does_not_overwrite_unrelated_files_or_unlink_replacements(self):
        runtime = self.root / 'endpoint'
        runtime.mkdir(mode=0o700)
        path = runtime / 'emergency.sock'
        path.write_text('unrelated')
        with self.assertRaises(PermissionError):
            e.Endpoint(runtime, self.panel)
        self.assertEqual(path.read_text(), 'unrelated')
        path.unlink()
        path.symlink_to(runtime / 'unrelated')
        with self.assertRaises(PermissionError):
            e.Endpoint(runtime, self.panel)
        self.assertTrue(path.is_symlink())
        ep = self.endpoint()
        ep.path.unlink()
        ep.path.write_text('preserve')
        ep.close()
        self.assertEqual(ep.path.read_text(), 'preserve')

    def test_portal_opt_in_session_scope_and_cancellation(self):
        try:
            from routeleap import shortcut as p
        except ImportError:
            self.skipTest('Optional PyGObject not installed')
        panel = self.panel
        panel.status = dict(state='ready')
        self.assertFalse(panel.shortcut_switch.isChecked())
        self.assertIsNone(panel.shortcut_session)
        bus = Mock()
        bus.get_unique_name.return_value = ':1.222'
        with patch.object(p.Gio, 'bus_get_sync', return_value=bus):
            panel.shortcut_switch.click()
            portal = panel.shortcut_session
            self.assertEqual(bus.call.call_args.args[3], 'CreateSession')
            def answer(payload):
                v = p.GLib.Variant('(ua{sv})', (0, payload))
                portal.signal(bus, None, portal.request, p.REQUEST, 'Response', v)
            answer({'session_handle': p.GLib.Variant('s', portal.session)})
            self.assertEqual(bus.call.call_args.args[3], 'BindShortcuts')
            self.assertNotIn('preferred_trigger', str(bus.call.call_args.args[4]))
            binding = p.GLib.Variant('a(sa{sv})', [(p.ACTION,
                {'trigger_description': p.GLib.Variant('s', 'Test shortcut')})])
            answer({'shortcuts': binding})
            self.assertTrue(portal.bound)
            def trigger(path, action):
                v = p.GLib.Variant('(osta{sv})', (path, action, 1, {}))
                portal.signal(bus, None, p.ROOT, p.SERVICE, 'Activated', v)
            trigger('/another/session', p.ACTION)
            trigger(portal.session, 'not-stop')
            self.session.disconnect.assert_not_called()
            trigger(portal.session, p.ACTION)
            self.session.disconnect.assert_called_once()
            panel.shortcut_switch.click()
            self.assertTrue(portal.closed)
            self.assertIsNone(panel.shortcut_session)
            self.assertEqual(bus.call.call_args.args[3], 'Close')
            panel.shortcut_switch.click()
            portal = panel.shortcut_session
            answer({'shortcuts': p.GLib.Variant('a(sa{sv})', [])})
            self.assertFalse(panel.shortcut_switch.isChecked())
            self.assertTrue(portal.closed)
            self.assertIn('routeleap --emergency-stop', panel.history.toPlainText())
