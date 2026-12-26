# SPDX-License-Identifier: AGPL-3.0-only
"""One short-lived cleanup process. No listener, shell, profile or user paths."""
import fcntl
import json
import os
import re
import select
import stat
import subprocess
import sys

from .network import IFACE, NetworkError, ip, policy, run

NFT = '/usr/sbin/nft'
_CHILD = """import sys
sys.path.insert(0, '/usr/lib/routeleap')
from routeleap.guardian import child
raise SystemExit(child(int(sys.argv[1])))
"""


def _lock(fd):
    ns = os.stat('/proc/self/ns/net').st_ino
    disk = os.lstat(f'/run/routeleap-{ns}.lock')
    if not (stat.S_ISREG(disk.st_mode) and disk.st_uid == 0 and not disk.st_mode & 0o077
            and os.path.samestat(os.fstat(fd), disk)):
        raise NetworkError('Session lock changed.')
    # This succeeds only for a shared open file description while the helper
    # holds the lock. Never unlock it explicitly, including during normal exit.
    fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)


def _rules():
    result = {}
    for row in json.loads(ip('-N', '-j', 'rule', 'show')):
        result.setdefault(row.get('priority'), []).append(row)
    return result


def _handle(name):
    entries = json.loads(run(NFT, '-j', '-a', 'list', 'table', 'ip', name))['nftables']
    found = [row['table'] for row in entries if 'table' in row]
    if len(found) == 1 and found[0].get('family') == 'ip' and found[0].get('name') == name:
        value = found[0].get('handle')
        if type(value) is int and value > 0:
            return value
    raise NetworkError('Cannot establish RouteLeap table ownership.')


class Session:
    def __init__(self, lock, index, alias, uid, game):
        if (type(index) is not int or index < 1 or type(uid) is not int or
                not 0 <= uid < 4294967295 or type(game) is not bool or
                not re.fullmatch(r'routeleap-[0-9a-f]{32}', alias)):
            raise ValueError()
        self.lock, self.index, self.alias, self.uid = lock, index, alias, uid
        self.tables = {}
        self.identify()
        now = _rules()
        self.rows = {}
        for args in policy(uid, game):
            rows = now.get(int(args[1]), [])
            if len(rows) != 1:
                raise NetworkError('Unexpected policy rule ownership.')
            # Keep the kernel representation too. A replacement with additional
            # selectors must not be deleted even if the original args match.
            self.rows[args] = rows[0]

    def identify(self):
        _lock(self.lock)
        records = json.loads(ip('-j', '-d', 'link', 'show', 'dev', IFACE))
        if (len(records) != 1 or records[0].get('ifname') != IFACE or
                records[0].get('ifindex') != self.index or records[0].get('ifalias') != self.alias or
                records[0].get('linkinfo', {}).get('info_kind') != 'wireguard'):
            raise NetworkError('RouteLeap link identity changed.')

    def track(self, kind, table):
        if kind == 'dns' and table is None:
            self.tables.pop(kind, None)
            return None
        if kind == 'dns' and re.fullmatch(f'ip rldns_{self.uid}_[0-9a-f]{{12}}', table):
            pass
        elif kind != 'apps' or table != f'ip rla_{self.uid}':
            raise ValueError()
        name = table[3:]
        handle = _handle(name)
        self.tables[kind] = name, handle
        return handle

    def cleanup(self):
        self.identify()
        failed = False
        for name, handle in self.tables.values():
            try:
                if _handle(name) != handle:
                    raise NetworkError('RouteLeap table identity changed.')
                # Deleting by handle also protects against a same-name race.
                run(NFT, 'delete', 'table', 'ip', 'handle', str(handle))
            except Exception:
                failed = True
        try:
            now = _rules()
        except Exception:
            now = {}
            failed = True
        for args, saved in reversed(self.rows.items()):
            rows = now.get(int(args[1]), [])
            if not rows:
                continue
            if rows != [saved]:
                failed = True
                continue
            try:
                ip('rule', 'del', *args)
            except NetworkError:
                failed = True
        self.identify()
        # Only link-bound routes disappear. Never flush a policy table.
        ip('link', 'del', 'dev', IFACE)
        if failed:
            raise NetworkError('A session object changed or could not be removed.')


def _receive():
    line = sys.stdin.buffer.readline(512)
    if not line:
        return None
    if not line.endswith(b'\n'):
        raise ValueError()
    return json.loads(line)


def child(lock):
    if os.geteuid() != 0:
        return 1
    os.set_inheritable(lock, False)
    session = None
    armed = False
    try:
        session = Session(lock, *_receive())
        armed = True
        print('ready', flush=True)
        while True:
            update = _receive()
            if update is None:
                break
            if update == 'done':
                armed = False
                return 0
            kind, name, handle = update
            if session.track(kind, name) != handle:
                # Handle changed between capture and acknowledgement. Never
                # claim a replacement table, even on subsequent helper death.
                session.tables.pop(kind, None)
                return 1
            print('ok', flush=True)
    except Exception:
        return 1
    finally:
        if armed:
            session.cleanup()
    return 0


class Guardian:
    def __init__(self, lock, index, alias, uid, game):
        self.session = Session(lock, index, alias, uid, game)
        # exec discards all parent memory (including the WireGuard key), and a
        # separate session prevents terminal hangup from disabling recovery.
        self.proc = subprocess.Popen(
            ['/usr/bin/python3', '-IB', '-c', _CHILD, str(lock)], cwd='/',
            env={'PATH': '/usr/sbin:/usr/bin:/sbin:/bin', 'LC_ALL': 'C'},
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
            start_new_session=True, close_fds=True, pass_fds=(lock,), bufsize=0)
        try:
            self.send([index, alias, uid, game], b'ready\n')
        except Exception:
            self.finish()
            raise NetworkError('Could not arm network recovery.') from None

    def check(self):
        if self.proc.poll() is not None:
            raise NetworkError('RouteLeap network recovery stopped.')

    def send(self, value, expected):
        self.check()
        line = json.dumps(value, separators=(',', ':')).encode() + b'\n'
        if len(line) > 512 or self.proc.stdin.write(line) != len(line):
            raise NetworkError('Could not notify RouteLeap recovery.')
        if expected is not None and (not select.select([self.proc.stdout], [], [], 7)[0] or
                                     self.proc.stdout.readline(32) != expected):
            raise NetworkError('RouteLeap recovery did not acknowledge.')

    def track(self, kind, table):
        handle = self.session.track(kind, table)
        self.send([kind, table, handle], b'ok\n')

    def finish(self):
        self.proc.stdin.close()
        try:
            if self.proc.wait(timeout=10):
                raise NetworkError('RouteLeap recovery failed.')
        finally:
            self.proc.stdout.close()

    def close(self):
        try:
            self.session.cleanup()
            self.send('done', None)
        finally:
            self.finish()
