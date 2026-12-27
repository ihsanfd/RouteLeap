# SPDX-License-Identifier: AGPL-3.0-only
"""In-memory HTTPS fixtures and offscreen controls. Never use a live service."""
import io
import os
import socket
import ssl
import unittest
from unittest.mock import Mock, patch

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
from PyQt5 import QtWidgets as W
from routeleap import service_probe as probe, service_ui as ui

GATEWAY = b'{"url":"wss://gateway.discord.gg/"}'
HOME = (b'<!DOCTYPE html><html><head><title>Roblox: Play</title>'
        b'<link href="https://images.rbxcdn.com/example.ico" rel="icon"></head></html>')


class ProbeTest(unittest.TestCase):
    def setUp(self):
        self.raw, self.tls = Mock(), Mock()
        self.ctx = Mock()
        self.ctx.wrap_socket.return_value.__enter__ = Mock(return_value=self.tls)
        self.ctx.wrap_socket.return_value.__exit__ = Mock(return_value=False)
        sock = patch.object(socket, "socket")
        self.sock = sock.start()
        self.addCleanup(sock.stop)
        self.sock.return_value.__enter__.return_value = self.raw
        dns = patch.object(socket, "getaddrinfo", return_value=[(2, 1, 6, "", ("1.1.1.1", 443))])
        self.dns = dns.start()
        self.addCleanup(dns.stop)
        context = patch.object(ssl, "create_default_context", return_value=self.ctx)
        context.start()
        self.addCleanup(context.stop)

    def respond(self, body=GATEWAY, mime="application/json", status=200, size=None):
        size = len(body) if size is None else size
        self.tls.makefile.return_value = io.BytesIO(
            (f"HTTP/1.1 {status} response\r\nContent-Type: {mime}; charset=utf-8\r\n"
             "Set-Cookie: secret=never_replay\r\nLocation: https://other.invalid/\r\n"
             f"Content-Length: {size}\r\n\r\n").encode() + body)

    def test_discord_gateway_get_only_no_session_credentials(self):
        self.respond()
        self.assertEqual(probe.check("discord"), "ok")
        self.dns.assert_called_once_with("discord.com.", 443, socket.AF_INET, socket.SOCK_STREAM)
        self.raw.connect.assert_called_once_with(("1.1.1.1", 443))
        self.ctx.wrap_socket.assert_called_once_with(self.raw, server_hostname="discord.com")
        self.tls.sendall.assert_called_once_with(
            b"GET /api/v10/gateway HTTP/1.1\r\nHost: discord.com\r\nAccept: application/json\r\n"
            b"Accept-Encoding: identity\r\nUser-Agent: RouteLeap\r\nConnection: close\r\n\r\n")

    def test_roblox_requires_title_and_trusted_page_marker(self):
        self.respond(HOME, "text/html")
        self.assertEqual(probe.check("roblox"), "ok")
        self.ctx.wrap_socket.assert_called_once_with(self.raw, server_hostname="www.roblox.com")
        self.assertTrue(self.tls.sendall.call_args.args[0].startswith(b"GET / HTTP/1.1\r\nHost: www.roblox.com"))
        for data in (b"<title>Roblox</title>", HOME.replace(b"rbxcdn.com", b"rbxcdn.com.bad"),
                     HOME.replace(b"Roblox: Play", b"Blocked Roblox"), b"robot check"):
            self.respond(data, "text/html")
            self.assertEqual(probe.check("roblox"), "content")

    def test_gateway_errors_and_spoofed_urls(self):
        for body in (b"{}", b"<html>access denied", b'{"url":"wss://gateway.discord.gg.bad/"}',
                     b'{"url":"not-trusted","url":"wss://gateway.discord.gg/"}', b"x" * 8193):
            self.respond(body)
            self.assertEqual(probe.check("discord"), "content")
        self.respond(size=len(GATEWAY)+1)
        self.assertEqual(probe.check("discord"), "content")
        self.respond(mime="text/plain")
        self.assertEqual(probe.check("discord"), "content")

    def test_one_request_no_redirect_or_retry(self):
        for status, expected in [(302,"redirect"), (403,"denied"), (429,"denied"), (502,"http")]:
            self.respond(status=status)
            self.tls.sendall.reset_mock()
            self.assertEqual(probe.check("discord"), expected)
            self.tls.sendall.assert_called_once()

    def test_private_address_redirect_refused_before_connection(self):
        with self.assertRaises(ValueError):
            probe.check("https://other.invalid/")
        self.dns.assert_not_called()
        for bad in ("127.0.0.1", "192.168.1.5", "169.254.2.1", "224.0.0.1", "0.0.0.0"):
            self.dns.return_value = [(2,1,6,"",("1.1.1.1",443)),(2,1,6,"",(bad,443))]
            self.assertEqual(probe.check("roblox"), "dns")
        self.sock.assert_not_called()

    def test_alternate_before_get_only(self):
        self.dns.return_value *= 2
        self.dns.return_value.append((2,1,6,"",("9.9.9.9",443)))
        self.raw.connect.side_effect = [TimeoutError(), None]
        self.respond()
        self.assertEqual(probe.check("discord"), "ok")
        self.assertEqual(self.raw.connect.call_args.args[0], ("9.9.9.9", 443))
        self.tls.sendall.assert_called_once()
        self.raw.connect.reset_mock(side_effect=True)
        self.tls.sendall.reset_mock()
        self.tls.sendall.side_effect = TimeoutError()
        self.assertEqual(probe.check("discord"), "timeout")
        self.raw.connect.assert_called_once()
        self.tls.sendall.assert_called_once()

    def test_no_secret_exception_text(self):
        self.ctx.wrap_socket.side_effect = ssl.SSLError("SECRET")
        self.assertEqual(probe.check("discord"), "tls")
        self.raw.connect.side_effect = TimeoutError("SECRET")
        self.assertEqual(probe.check("discord"), "timeout")
        self.assertEqual(probe.main(["discord"]), 2)


class ServicePanelTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.app = W.QApplication.instance() or W.QApplication([])

    def setUp(self):
        self.p = p = W.QWidget()
        self.addCleanup(p.close)
        p.status = {"state":"offline"}
        p.closed = p.upgrading = False
        p.cleanup_task = None
        p.log = Mock()
        p.t = lambda a,b: a
        p.btn = ui.build(p)
        ui.labels(p)

    def test_cancel_or_state_change_no_worker(self):
        p = self.p
        with patch.object(W.QMessageBox, "question", return_value=W.QMessageBox.Cancel) as ask, \
                patch.object(ui.C, "QProcess") as worker:
            p.btn.menu().actions()[0].trigger()
            self.assertIn("https://discord.com/api/v10/gateway", ask.call_args.args[2])
            self.assertEqual(ask.call_args.args[-1], W.QMessageBox.Cancel)
            worker.assert_not_called()
            p.status["state"] = "connecting"
            ui.state(p)
            self.assertFalse(p.btn.isEnabled())
            p.t = lambda a,b: b
            ui.labels(p)
            self.assertIn("Hizmeti", p.btn.text())

    def test_explicitly_confirmed_worker_only_receives_constant_name(self):
        p = self.p
        with patch.object(W.QMessageBox, "question", return_value=W.QMessageBox.Yes), \
                patch.object(ui.C, "QProcess") as worker:
            p.btn.menu().actions()[1].trigger()
            task = worker.return_value
            task.start.assert_called_once_with("/usr/bin/python3", ["-I", "-B", probe.__file__,
                                                                    "--public-get", "roblox"])
            self.assertFalse(p.btn.isEnabled())
            self.assertEqual(set(task.setProcessEnvironment.call_args.args[0].keys()), {"LANG", "PATH"})
            task.readAllStandardOutput.return_value = b"ok\n"
            task.finished.connect.call_args.args[0](0, worker.NormalExit)
            self.assertTrue(p.btn.isEnabled())
            self.assertIn("Roblox", p.log.call_args.args[0])
            self.assertFalse(p.log.call_args.args[1])


if __name__ == "__main__":
    unittest.main()
