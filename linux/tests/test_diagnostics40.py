# SPDX-License-Identifier: AGPL-3.0-only
"""No external traffic, network namespaces or elevated permissions."""
import os
import socket
import unittest
from unittest.mock import Mock, patch

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
from routeleap import diagnostics as d


class Controls(unittest.TestCase):
    def test_public_only_and_fixed_hosts(self):
        with patch.object(socket, "getaddrinfo") as resolve, patch.object(socket, "socket") as connect:
            with self.assertRaises(ValueError):
                d.control("arbitrary.example")
            resolve.assert_not_called()
            for private in ("127.0.0.1", "169.254.169.254", "100.64.0.1", "192.168.0.1", "224.0.0.1"):
                resolve.return_value = [(None,) * 4 + ((ip, 443),) for ip in ("1.1.1.1", private)]
                self.assertEqual(d.control(d.HOSTS[0]), "unknown")
            resolve.side_effect = socket.gaierror(socket.EAI_AGAIN, "temporary")
            self.assertEqual(d.control(d.HOSTS[1]), "dns")
            connect.assert_not_called()

    def test_head_only_and_no_redirect_or_cookies(self):
        with patch.object(socket, "getaddrinfo", return_value=[(None,) * 4 + (("1.1.1.1", 443),)]), \
                patch.object(socket, "socket") as make, patch.object(d.ssl, "create_default_context") as ctx:
            raw = make.return_value.__enter__.return_value
            tls = ctx.return_value.wrap_socket.return_value.__enter__.return_value
            reply = tls.makefile.return_value.__enter__.return_value
            reply.readline.return_value = b"HTTP/1.1 302 Found\r\n"
            self.assertEqual(d.control("example.com"), "ok")
            raw.connect.assert_called_once_with(("1.1.1.1", 443))
            ctx.return_value.wrap_socket.assert_called_once_with(raw, server_hostname="example.com")
            tls.sendall.assert_called_once_with(b"HEAD / HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\r\n")
            reply.readline.assert_called_once_with(256)
            raw.connect.side_effect = TimeoutError()
            self.assertEqual(d.control("example.com"), "https")
            raw.connect.side_effect = d.ssl.SSLError()
            self.assertEqual(d.control("example.com"), "unknown")

    def test_nonrecursive_localhost_only(self):
        import dns.message
        import dns.rrset
        import dns.query
        def answer(query, address, timeout):
            self.assertEqual(address, "127.0.0.53")
            self.assertEqual(query.flags, 0)
            self.assertEqual(query.question[0].name.to_text(), "localhost.")
            result = dns.message.make_response(query)
            result.answer.append(dns.rrset.from_text("localhost.", 10, "IN", "A", "127.0.0.1"))
            return result
        with patch.object(dns.query, "udp", side_effect=answer), patch.object(dns.query, "tcp", side_effect=OSError()):
            self.assertTrue(d._stub(False))
            self.assertFalse(d._stub(True))


class Panel(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.app = d.W.QApplication.instance() or d.W.QApplication([])

    def setUp(self):
        self.window = w = d.W.QWidget()
        w.tabs = d.W.QTabWidget(w)
        w.status = {"state": "offline"}
        w.upgrading = False
        w.pause_recovery = Mock()
        w.t = lambda en, tr: en
        self.doctor = d.Doctor(w, d.W.QVBoxLayout(w))
        self.doctor.sync()
        self.addCleanup(w.close)
        self.addCleanup(self.doctor.close)
        self.good = dict.fromkeys(d.HOSTS, "ok")
        self.failed = dict.fromkeys(d.HOSTS, "https")

    def state(self, value):
        self.window.status = {"state": value, "dns": {"active": True}}
        self.doctor.sync()

    def test_off_by_default_and_nested_consent_dialog(self):
        doctor = self.doctor
        with patch.object(d.C, "QProcess") as proc:
            def refuse(*args):
                doctor._launch("network")
                return d.W.QMessageBox.No
            with patch.object(d.W.QMessageBox, "question", side_effect=refuse):
                doctor.opt.click()
            self.state("connecting")
            self.state("ready")
            self.state("offline")
            proc.assert_not_called()
            self.assertFalse(doctor.consent)
            with patch.object(d.W.QMessageBox, "question", return_value=d.W.QMessageBox.Yes):
                doctor.opt.click()
            self.assertEqual(proc.call_count, 4)  # two hosts on each family
            self.assertTrue(doctor.consent)
            doctor.opt.click()
            self.assertFalse(doctor.consent)
            self.assertFalse(doctor.tasks)
            self.assertFalse(doctor.rows)
            self.assertFalse(doctor.baseline)

    @patch.object(d.C.QTimer, "singleShot")
    @patch.object(d.Doctor, "_launch")
    def test_independent_controls_repeated_after_healthy_baseline(self, launch, timer):
        doctor = self.doctor
        doctor._result("network", self.good)
        self.state("connecting")
        self.state("ready")
        doctor._result("network", self.failed)
        timer.assert_called_once()
        doctor._result("network", dict(self.failed, **{d.HOSTS[1]: "ok"}))
        doctor._result("network", self.failed)
        doctor._result("network", dict(self.failed, **{d.HOSTS[1]: "unknown"}))
        doctor._result("network", self.failed)
        self.window.pause_recovery.assert_not_called()
        doctor._result("network", self.failed)
        doctor._result("network", self.failed)
        self.window.pause_recovery.assert_called_once_with("network")
        self.state("disconnecting")
        self.state("offline")
        doctor._result("network", self.good)
        self.assertIn("Before ✓", doctor.summary())
        self.assertIn("During HTTPS ×", doctor.summary())
        self.assertIn("After ✓", doctor.summary())
        self.window.t = lambda en, tr: tr
        self.assertIn("Önce ✓", doctor.summary())

    @patch.object(d.C.QTimer, "singleShot")
    @patch.object(d.Doctor, "_launch")
    def test_incomplete_baseline_or_changed_session(self, launch, timer):
        doctor = self.doctor
        doctor._result("network", self.good)
        doctor.tasks["network"] = {"pending": Mock()}
        self.state("connecting")
        self.state("ready")
        doctor._result("network", self.failed)
        doctor._result("network", self.failed)
        self.window.pause_recovery.assert_not_called()
        self.state("offline")
        doctor._result("network", self.good)
        self.state("connecting")
        self.state("ready")
        doctor._result("network", self.failed)
        self.state("disconnecting")
        self.state("offline")
        timer.call_args.args[1]()
        self.window.pause_recovery.assert_not_called()
        self.assertFalse(doctor.failures)

    @patch.object(d.C.QTimer, "singleShot")
    @patch.object(d.Doctor, "_launch")
    def test_both_dns_transports_must_fail_twice_while_active(self, launch, timer):
        doctor = self.doctor
        doctor._result("dns", dict(stub=True, udp=True, tcp=True))
        self.state("connecting")
        self.state("ready")
        lost = dict(stub=True, udp=False, tcp=False)
        doctor._result("dns", dict(lost, udp=True))
        doctor._result("dns", dict(lost, tcp=True))
        self.window.status["dns"]["active"] = False
        doctor._result("dns", lost)
        doctor._result("dns", lost)
        self.window.status["dns"]["active"] = True
        doctor._result("dns", lost)
        self.window.pause_recovery.assert_not_called()
        timer.assert_called_once()
        doctor._result("dns", lost)
        self.window.pause_recovery.assert_called_once_with("dns")

    @patch.object(d.Doctor, "_launch")
    def test_old_result_does_not_authorize_recovery(self, launch):
        doctor = self.doctor
        doctor._result("network", self.good)
        doctor.sampled["network"] -= 121
        self.state("connecting")
        self.state("ready")
        self.assertFalse(doctor.rows)
        self.assertFalse(doctor.baseline)
        doctor._result("network", self.failed)
        doctor._result("network", self.failed)
        self.window.pause_recovery.assert_not_called()

    def test_close_during_probe_reaps_child(self):
        class Inert(d.C.QProcess):
            def start(self, executable, args):
                super().start(executable, ["-IB", "-c", "import time; time.sleep(2)"])
        with patch.object(d.C, "QProcess", Inert):
            self.doctor.refresh()
            child = self.doctor.tasks["dns"]["local"]
            self.doctor.close()
            self.assertEqual(child.state(), Inert.NotRunning)
            self.assertFalse(self.doctor.tasks)
            self.assertFalse(self.doctor.local)
