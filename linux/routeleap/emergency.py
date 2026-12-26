# SPDX-License-Identifier: AGPL-3.0-only
"""One authenticated, stop-only IPC endpoint per running user panel."""
import os
import socket
import stat
import struct
import sys
import time

_CRED = struct.Struct('=iII')
_STOP = b'RouteLeap/stop/1'
_REQUEST = struct.Struct('!16sQ')
_TIMEOUT = 3
_REPLIES = {b'idle': 'No active RouteLeap connection.',
            b'stopping': 'Disconnect requested. This does not confirm cleanup.'}


def _check_user():
    if not os.getuid() or os.getuid() != os.geteuid():
        raise PermissionError('Start as the desktop user.')


def _endpoint(runtime):
    _check_user()
    for directory, mask in [(runtime.parent, 0o022), (runtime, 0o077)]:
        info = directory.lstat()
        if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & mask:
            raise PermissionError('Unsafe runtime directory')
    return runtime / 'emergency.sock'


def _identity(path):
    info = path.lstat()
    if (not stat.S_ISSOCK(info.st_mode) or info.st_uid != os.getuid()
            or info.st_nlink != 1 or stat.S_IMODE(info.st_mode) != 0o600):
        raise PermissionError('Unexpected emergency endpoint')
    return info.st_dev, info.st_ino


def _same_user(conn):
    pid, uid, _ = _CRED.unpack(conn.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, _CRED.size))
    return pid > 0 and uid == os.getuid()


def _now():
    return time.clock_gettime_ns(time.CLOCK_BOOTTIME)


def request(runtime):
    path = _endpoint(runtime)
    identity = _identity(path)
    with socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET) as conn:
        conn.settimeout(_TIMEOUT)
        conn.connect(os.fspath(path))
        if not _same_user(conn) or _identity(path) != identity:
            raise PermissionError('Wrong panel owner')
        conn.sendall(_REQUEST.pack(_STOP, _now()))
        reply = conn.recv(32)
        if reply not in _REPLIES:
            raise OSError('Missing acknowledgement')
        return reply


def main():
    from .preferences import PanelInstance
    try:
        result = request(PanelInstance().runtime)
    except (FileNotFoundError, ConnectionRefusedError):
        print('No running RouteLeap panel for this user.', file=sys.stderr)
        return 3
    except OSError:
        print('RouteLeap could not confirm the request. Check the panel.', file=sys.stderr)
        return 4
    print(_REPLIES[result])
    return 0


class Endpoint:
    """Create only after acquiring the existing exclusive PanelInstance lock."""
    def __init__(self, runtime, panel):
        from PyQt5 import QtCore as C
        self.path = _endpoint(runtime)
        self.panel = panel
        self.pending = {}
        try:
            _identity(self.path)
        except FileNotFoundError:
            pass
        else:
            self.path.unlink()  # stale socket from a previous owner of this lock
        listener = socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET)
        try:
            listener.setblocking(False)
            listener.bind(os.fspath(self.path))
            self.path.chmod(0o600)
            self.identity = _identity(self.path)
            listener.listen(8)
            self.listener = listener
            self.notifier = C.QSocketNotifier(listener.fileno(), C.QSocketNotifier.Read)
            self.notifier.activated.connect(self._accept)
        except Exception:
            listener.close()
            raise

    def _accept(self, _):
        from PyQt5 import QtCore as C
        try:
            conn, _ = self.listener.accept()
        except OSError:
            return
        try:
            conn.setblocking(False)
            if len(self.pending) >= 8 or not _same_user(conn):
                conn.close()
                return
            notify = C.QSocketNotifier(conn.fileno(), C.QSocketNotifier.Read)
            self.pending[conn] = notify
            notify.activated.connect(lambda _: self._read(conn))
            timer = C.QTimer(notify)
            timer.setSingleShot(True)
            timer.timeout.connect(lambda: self._drop(conn))
            timer.start(1000)
        except OSError:
            self._drop(conn)

    def _drop(self, conn):
        notify = self.pending.pop(conn, None)
        if notify:
            notify.setEnabled(False)
            notify.deleteLater()
        conn.close()

    def _read(self, conn):
        try:
            self.pending[conn].setEnabled(False)
            data = conn.recv(_REQUEST.size + 1)
            if len(data) != _REQUEST.size:
                return
            op, issued = _REQUEST.unpack(data)
            if op != _STOP or not 0 <= _now() - issued < _TIMEOUT * 1_000_000_000:
                return
            if self.panel.closed:
                return
            self.panel.emergency_stop()
            state = self.panel.status['state']
            conn.send({'disconnecting': b'stopping', 'offline': b'idle'}.get(state, b'failed'))
        except (OSError, KeyError):
            pass
        finally:
            self._drop(conn)

    def close(self):
        if self.listener.fileno() < 0:
            return
        self.notifier.setEnabled(False)
        self.notifier.deleteLater()
        for conn in tuple(self.pending):
            self._drop(conn)
        self.listener.close()
        try:
            if _identity(self.path) == self.identity:
                self.path.unlink()
        except OSError:
            pass
