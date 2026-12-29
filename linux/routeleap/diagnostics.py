# SPDX-License-Identifier: AGPL-3.0-only
"""Read-only Linux diagnostics. Each probe runs in a bounded unprivileged process."""
import ipaddress
import json
import os
from pathlib import Path
import signal
import socket
import ssl
import subprocess
import sys
import time

HOSTS = ("example.com", "www.iana.org")
RESULTS = ("ok", "dns", "https", "unknown")
STUB = "127.0.0.53"


def _rules(family):
    if family == "-6" and not Path("/proc/net/if_inet6").exists():
        return 0
    rows = json.loads(subprocess.check_output(
        ["/usr/sbin/ip", family, "-N", "-j", "rule", "show"],
        timeout=1, stderr=subprocess.DEVNULL))
    # These are possible policy matches. Only the privileged guardian may
    # establish ownership by checking its private receipt and kernel state.
    return sum(r.get("priority") in (16571, 16572, 16573)
               and str(r.get("table")) in ("254", "main", "48931", "48932") for r in rows)


def _stub(tcp):
    import dns.message
    import dns.query
    import dns.exception
    import dns.rcode
    import dns.rdatatype
    # Non-recursive, absolute localhost name to the local resolved stub only.
    question = dns.message.make_query("localhost.", "A", flags=0)
    try:
        query = dns.query.tcp if tcp else dns.query.udp
        reply = query(question, STUB, timeout=.65)
        return bool(question.is_response(reply) and reply.rcode() == dns.rcode.NOERROR
                    and any(r.address == "127.0.0.1" for row in reply.answer
                            if row.name == question.question[0].name and row.rdtype == dns.rdatatype.A
                            for r in row))
    except (dns.exception.DNSException, OSError, EOFError, ValueError):
        return False


def local():
    data = dict(interface=None, rules=None, receipt=None, stub=None, udp=None, tcp=None)
    try:
        data["interface"] = any(name == "rlwg0" for _, name in socket.if_nameindex())
    except OSError:
        pass
    try:
        data["rules"] = _rules("-4") + _rules("-6")
    except (OSError, ValueError, TypeError, subprocess.SubprocessError):
        pass
    try:
        inode = os.stat("/proc/self/ns/net").st_ino
        Path(f"/run/routeleap-{inode}.json").lstat()
        data["receipt"] = True
    except FileNotFoundError:
        data["receipt"] = False
    except OSError:
        pass
    try:
        with open("/etc/resolv.conf", "rb") as stream:
            data["stub"] = any(line.split()[:2] == [b"nameserver", STUB.encode()]
                               for line in stream.read(65536).splitlines())
    except OSError:
        pass
    for name in ("udp", "tcp"):
        data[name] = _stub(name == "tcp")
    return data


def control(name):
    """A fixed public HEAD over the user's effective IPv4 path. No proxy or redirect."""
    if name not in HOSTS:
        raise ValueError("Unknown control")
    try:
        rows = socket.getaddrinfo(name + ".", 443, socket.AF_INET, socket.SOCK_STREAM)
        peers = [ipaddress.IPv4Address(r[4][0]) for r in rows]
        if not peers or any(not a.is_global or a.is_multicast or a.is_reserved
                            or str(a).startswith(("192.0.0.", "192.88.99.")) for a in peers):
            return "unknown"
    except socket.gaierror as exc:
        return "dns" if exc.errno in (socket.EAI_AGAIN, socket.EAI_NONAME, socket.EAI_FAIL) else "unknown"
    try:
        ctx = ssl.create_default_context()
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as raw:
            raw.settimeout(2)
            raw.connect((str(peers[0]), 443))
            with ctx.wrap_socket(raw, server_hostname=name) as tls:
                tls.sendall(f"HEAD / HTTP/1.1\r\nHost: {name}\r\nConnection: close\r\n\r\n".encode("ascii"))
                with tls.makefile("rb") as response:
                    status = response.readline(256).split()
                    # Any valid HTTP response over authenticated TLS proves
                    # transport. A 403 is not evidence of a broken network.
                    if (len(status) >= 2 and status[0] in (b"HTTP/1.0", b"HTTP/1.1")
                            and len(status[1]) == 3 and status[1].isdigit()
                            and 100 <= int(status[1]) < 600):
                        return "ok"
    except (ssl.SSLError, PermissionError):
        return "unknown"
    except (ConnectionError, TimeoutError):
        return "https"
    except OSError:
        return "unknown"
    return "unknown"


def main(args):
    if len(args) != 1 or args[0] not in ("local", *HOSTS) or not os.getuid() or os.getuid() != os.geteuid():
        return 2
    signal.alarm(8)
    data = local() if args[0] == "local" else control(args[0])
    print(json.dumps(data))
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))


from PyQt5 import QtCore as C, QtWidgets as W


def _healthy(kind, row):
    return (row.get("stub") is True and row.get("udp") is True and row.get("tcp") is True
            if kind == "dns" else all(row.get(k) == "ok" for k in HOSTS))


def _lost(kind, row):
    return (row.get("stub") is True and row.get("udp") is False and row.get("tcp") is False
            if kind == "dns" else all(row.get(k) in ("dns", "https") for k in HOSTS))


class Doctor:
    def __init__(self, panel, layout):
        self.panel = panel
        self.local = {}
        self.rows = {}
        self.baseline = {}
        self.sampled = {}
        self.tasks = {}
        self.failures = set()
        self.phase = "before"
        self.state = "offline"
        self.consent = self.paused = self.closed = False
        self.details = W.QLabel()
        self.details.setTextFormat(C.Qt.PlainText)
        self.details.setObjectName("small")
        self.details.setWordWrap(True)
        self.opt = W.QCheckBox()
        self.opt.clicked.connect(self.permission)
        self.row = W.QHBoxLayout()
        self.row.addWidget(self.details, 1)
        self.row.addWidget(self.opt)
        layout.addLayout(self.row)
        panel.tabs.currentChanged.connect(self.open)

    def open(self, index):
        if index == 2:
            self.refresh()

    def permission(self, active):
        t = self.panel.t
        self._cancel("network")
        self.consent = False
        self.rows.clear()
        self.baseline.pop("network", None)
        self.sampled.pop("network", None)
        if active:
            prompt = t("Compare system IPv4 DNS and HTTPS for example.com and www.iana.org before, "
                       "during and after connecting while this panel is running? Both sites see your exit IP. "
                       "A repeated failure of both previously reachable sites can pause routing.",
                       "Panel açıkken bağlantı öncesinde, sırasında ve sonrasında example.com ve www.iana.org "
                       "için sistem IPv4 DNS ve HTTPS sonuçları karşılaştırılsın mı? İki site de çıkış IP’nizi "
                       "görür. Önceden erişilen iki hedef de art arda yanıt vermezse yönlendirme duraklatılabilir.")
            accepted = W.QMessageBox.question(self.panel, self.opt.text(), prompt,
                                              W.QMessageBox.Yes | W.QMessageBox.No, W.QMessageBox.No)
            self.consent = accepted == W.QMessageBox.Yes and not self.closed
            self.opt.setChecked(self.consent)
            if self.opt.isChecked() and self.state in ("ready", "offline"):
                self._launch("network")
        self._labels()

    def _cancel(self, kind):
        self.failures.discard(kind)
        pending = self.tasks.pop(kind, {})
        for process in list(pending.values()):
            process.kill()
            process.waitForFinished(300)
            process.deleteLater()

    def _launch(self, kind):
        if (self.closed or kind in self.tasks or self.panel.upgrading
                or kind == "network" and not self.consent):
            return
        keys = ("local",) if kind == "dns" else HOSTS
        pending = self.tasks[kind] = {key: C.QProcess(self.panel) for key in keys}
        row = {}

        def start(key, child):
            def done(code, status=C.QProcess.NormalExit):
                if self.closed or self.tasks.get(kind) is not pending or pending.pop(key, None) is not child:
                    return
                try:
                    raw = bytes(child.readAllStandardOutput())
                    child.deleteLater()
                except RuntimeError:
                    # Qt can tear down a child during destruction of the parent.
                    return
                value = None
                if status == C.QProcess.NormalExit and code == 0 and len(raw) < 1024:
                    try:
                        value = json.loads(raw)
                    except ValueError:
                        pass
                if kind == "network":
                    row[key] = value if value in RESULTS else "unknown"
                elif isinstance(value, dict):
                    row.update(value)
                if not pending:
                    self.tasks.pop(kind)
                    self._result(kind, row)
            child.finished.connect(done)
            child.errorOccurred.connect(lambda error: done(-1) if error == C.QProcess.FailedToStart else None)
            child.setStandardInputFile(C.QProcess.nullDevice())
            child.setStandardErrorFile(C.QProcess.nullDevice())
            env = C.QProcessEnvironment()
            env.insert("PATH", "/usr/bin:/bin")
            env.insert("LANG", "C.UTF-8")
            child.setProcessEnvironment(env)
            child.start("/usr/bin/python3", ["-IB", str(Path(__file__).resolve()), key])

        for key, process in list(pending.items()):
            start(key, process)

    def _result(self, kind, row):
        if kind == "dns":
            self.local = row
        else:
            self.rows[self.phase] = row
        self._labels()
        if self.state == "offline":
            self.baseline[kind] = _healthy(kind, row)
            self.sampled[kind] = time.monotonic()
        elif (self.state == "ready" and self.baseline.get(kind) and not self.paused
              and (kind == "network" or self.panel.status.get("dns", {}).get("active") is True)
              and _lost(kind, row)):
            if kind in self.failures:
                self.paused = True
                self.panel.pause_recovery(kind)
            else:
                self.failures.add(kind)
                C.QTimer.singleShot(2000, lambda: self._launch(kind) if kind in self.failures else None)
        else:
            self.failures.discard(kind)

    def refresh(self):
        if self.state in ("ready", "offline", "retrying"):
            self._launch("dns")
            if self.state != "retrying" and self.consent:
                self._launch("network")

    def sync(self):
        state = self.panel.status["state"]
        if self.state != state:
            previous, self.state = self.state, state
            if state in ("connecting", "ready") and previous == "offline":
                # An old or still running preflight cannot justify a pause.
                for kind in list(self.baseline):
                    if kind in self.tasks or time.monotonic() - self.sampled[kind] > 120:
                        self.baseline.pop(kind)
                        if kind == "network":
                            self.rows.clear()
            self._cancel("dns")
            self._cancel("network")
            self.local = {}
            if state == "connecting":
                self.paused = False
                if previous == "offline":
                    self.rows = {"before": self.rows[self.phase]} if self.phase in self.rows else {}
                self.phase = "during"
            elif state in ("ready", "offline"):
                self.phase = "after" if state == "offline" else "during"
                if self.phase == "after":
                    self.baseline.clear()
                    self.sampled.clear()
                if self.panel.tabs.currentIndex() == 2 or self.baseline.get("dns"):
                    self._launch("dns")
                if self.consent and (previous != "retrying" or self.phase not in self.rows):
                    self._launch("network")
        self._labels()

    def _labels(self):
        self.opt.setText(self.panel.t("Compare network…", "Ağı karşılaştır…"))
        msg = self.summary()
        self.details.setText(msg)
        self.details.setToolTip(msg)

    def summary(self):
        t = self.panel.t
        data = self.local
        def flag(key):
            return ("—" if data.get(key) is None else t("yes", "var") if data[key] else t("no", "yok"))
        rules = data.get("rules")
        lines = [t("Link", "Arayüz") + " " + flag("interface")
                 + " · " + t("Rules", "Kural") + " " + (str(rules) if type(rules) is int else "—")
                 + " · " + t("Receipt", "Kayıt") + " " + flag("receipt")
                 + " · DNS " + flag("stub") + " · UDP " + flag("udp") + " · TCP " + flag("tcp")]
        if self.rows:
            legend = {"ok": "✓", "dns": "DNS ×", "https": "HTTPS ×", "unknown": "?"}
            phases = tuple(zip(("before", "during", "after"),
                               (t("Before", "Önce"), t("During", "Açık"), t("After", "Sonra"))))
            for name in HOSTS:
                lines.append(name + "   " + "   ·   ".join(
                    label + " " + legend[self.rows.get(key, {}).get(name, "unknown")] for key, label in phases))
        return "\n".join(lines)

    def close(self):
        self.consent = False
        self.closed = True
        self._cancel("dns")
        self._cancel("network")
