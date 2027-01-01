# SPDX-License-Identifier: AGPL-3.0-only
"""No external DNS or HTTP requests. The address family is observable."""
import os
import socket
import unittest
from io import BytesIO
from unittest.mock import Mock, patch

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
from routeleap import diagnostics as d, monitor


class Controls(unittest.TestCase):
    def test_ipv6_socket_and_sni(self):
        addr = "2606:4700:4700::1111"
        with patch.object(socket, "getaddrinfo", return_value=[(None,) * 4 + ((addr, 443, 0, 0),)]) as lookup, \
                patch.object(socket, "socket") as make, patch.object(d.ssl, "create_default_context") as ctx:
            tls = ctx.return_value.wrap_socket.return_value.__enter__.return_value
            tls.makefile.return_value.__enter__.return_value.readline.return_value = b"HTTP/1.1 403 Denied\r\n"
            self.assertEqual(d.control(d.V6_HOSTS[0]), "ok")
            lookup.assert_called_once_with("example.com.", 443, socket.AF_INET6, socket.SOCK_STREAM)
            make.assert_called_once_with(socket.AF_INET6, socket.SOCK_STREAM)
            self.assertEqual(ctx.return_value.wrap_socket.call_args.kwargs["server_hostname"], "example.com")

    def test_no_connection_to_mismatched_or_scoped_addresses(self):
        with patch.object(socket, "getaddrinfo") as lookup, patch.object(socket, "socket") as make:
            for ip in ("::1", "fe80::1%3", "fd00::1", "::ffff:1.1.1.1", "1.1.1.1", "ff02::1"):
                lookup.return_value = [(None,) * 4 + ((ip, 443),)]
                self.assertEqual(d.control(d.V6_HOSTS[0]), "unknown")
            make.assert_not_called()

    def test_resolver_priority_change(self):
        a = b"nameserver 192.0.2.1\nnameserver 2001:db8::1\n"
        b = b"\n".join(reversed(a.splitlines()))
        with patch.object(monitor.Path, "open", side_effect=[BytesIO(a), BytesIO(b""), BytesIO(b), BytesIO(b"")]):
            self.assertNotEqual(monitor.resolver_scope(), monitor.resolver_scope())


class Loss(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.app = d.W.QApplication.instance() or d.W.QApplication([])

    def setUp(self):
        w = self.window = d.W.QWidget()
        w.tabs = d.W.QTabWidget(w)
        w.status = {"state": "offline"}
        w.upgrading = False
        w.t = lambda en, tr: en
        w.pause_recovery = Mock()
        self.addCleanup(w.close)
        self.doc = d.Doctor(w, d.W.QVBoxLayout(w))
        self.addCleanup(self.doc.close)
        self.retry = self.enterContext(patch.object(d.C.QTimer, "singleShot"))
        self.launch = self.enterContext(patch.object(self.doc, "_launch"))
        self.doc.consent = True
        self.report("ok", "ok")
        w.status = {"state": "ready", "network_generation": 1}
        self.doc.sync()

    def report(self, v4, v6):
        self.doc._result("network", {**dict.fromkeys(d.HOSTS, v4), **dict.fromkeys(d.V6_HOSTS, v6)})

    def test_partial_failure_is_visible_without_pausing(self):
        for _ in range(2):
            self.report("ok", "https")
        self.assertIn("During ✓ / HTTPS ×", self.doc.summary())
        for _ in range(2):
            self.report("dns", "ok")
        self.assertIn("During DNS × / ✓", self.doc.summary())
        self.retry.assert_not_called()
        self.window.pause_recovery.assert_not_called()

    def test_both_families_must_repeat_same_failure(self):
        self.report("dns", "https")
        self.report("https", "dns")
        self.report("https", "unknown")
        self.report("dns", "https")
        self.window.pause_recovery.assert_not_called()
        self.report("dns", "https")
        self.window.pause_recovery.assert_called_once_with("network")

    def test_new_uplink_discards_old_approval_and_queued_retry(self):
        self.report("https", "https")
        timer = self.retry.call_args.args[1]
        self.window.status["network_generation"] = 2
        self.doc.sync()
        self.launch.reset_mock()
        timer()
        self.launch.assert_not_called()
        self.assertFalse(self.doc.baseline)
        self.assertFalse(self.doc.rows)
        self.report("https", "https")
        self.report("https", "https")
        self.window.pause_recovery.assert_not_called()

    def test_retry_after_long_delay_requires_fresh_pair(self):
        with patch.object(d.time, "monotonic", side_effect=[10, 27, 29]):
            self.report("dns", "dns")
            self.report("dns", "dns")
            self.window.pause_recovery.assert_not_called()
            self.report("dns", "dns")
            self.window.pause_recovery.assert_called_once_with("network")
