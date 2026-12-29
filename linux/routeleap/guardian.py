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
import tempfile
from pathlib import Path

from .network import IFACE, NetworkError, ip, ip6, policy, run

NFT = '/usr/sbin/nft'
EMPTY, BUSY, REFUSED, INCOMPLETE = 10, 11, 12, 13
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


def _rules(tool):
    result = {}
    for row in json.loads(tool('-N', '-j', 'rule', 'show')):
        result.setdefault(row.get('priority'), []).append(row)
    return result


def _handle(name, family):
    entries = json.loads(run(NFT, '-j', '-a', 'list', 'table', family, name))['nftables']
    found = [row['table'] for row in entries if 'table' in row]
    if len(found) == 1 and found[0].get('family') == family and found[0].get('name') == name:
        value = found[0].get('handle')
        if type(value) is int and value > 0:
            return value
    raise NetworkError('Cannot establish RouteLeap table ownership.')


def _namespace():
    return os.stat('/proc/self/ns/net').st_ino


def _receipt():
    return Path(f'/run/routeleap-{_namespace()}.json')


def _record(session):
    # Under the shared session lock, before acknowledging any configuration.
    _lock(session.lock)
    meta = os.fstat(session.lock)
    data = dict(version=1, namespace=_namespace(), lock=[meta.st_dev, meta.st_ino],
                uid=session.uid, index=session.index, alias=session.alias, game=session.game,
                rules=list(session.rows.values()), tables=session.tables)
    if session.dual:
        data.update(version=2, rules6=list(session.rows6.values()))
    path = _receipt()
    fd, tmp = tempfile.mkstemp(dir=path.parent, prefix='.routeleap-')
    try:
        with os.fdopen(fd, 'w', encoding='ascii') as out:
            json.dump(data, out, separators=(',', ':'), ensure_ascii=True)
            if out.tell() > 16384:
                raise ValueError()
            out.flush()
            os.fsync(out.fileno())
        os.replace(tmp, path)
    finally:
        Path(tmp).unlink(missing_ok=True)


def _read(path):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK)
    with os.fdopen(fd, 'rb') as stream:
        meta = os.fstat(fd)
        if (not stat.S_ISREG(meta.st_mode) or meta.st_uid != 0 or meta.st_nlink != 1 or
                stat.S_IMODE(meta.st_mode) != 0o600 or not 0 < meta.st_size <= 16384):
            raise ValueError()
        return json.loads(stream.read(16385))


class Session:
    def _identity(self, lock, index, alias, uid, game, dual):
        if (type(index) is not int or index < 1 or type(uid) is not int or
                not 0 <= uid < 4294967295 or type(game) is not bool or type(dual) is not bool or
                not re.fullmatch(r'routeleap-[0-9a-f]{32}', alias)):
            raise ValueError()
        self.lock, self.index, self.alias, self.uid = lock, index, alias, uid
        self.game, self.dual = game, dual
        self.tables = {}
        self.identify()

    def __init__(self, lock, index, alias, uid, game, dual=False):
        self._identity(lock, index, alias, uid, game, dual)
        self.rows = self._capture(ip)
        self.rows6 = self._capture(ip6) if dual else {}

    def _capture(self, tool):
        now = _rules(tool)
        captured = {}
        for args in policy(self.uid, self.game):
            rows = now.get(int(args[1]), [])
            if len(rows) != 1:
                raise NetworkError('Unexpected policy rule ownership.')
            # Keep the kernel representation too. A replacement with additional
            # selectors must not be deleted even if the original args match.
            captured[args] = rows[0]
        return captured

    def _verify(self, tool, previous):
        now = _rules(tool)
        verified = {}
        for args, saved in zip(policy(self.uid, self.game), previous, strict=True):
            priority = int(args[1])
            current = now.get(priority, [])
            if not isinstance(saved, dict) or saved.get('priority') != priority or (current and current != [saved]):
                raise ValueError()
            if current:
                verified[args] = saved
        return verified

    def _family(self, kind):
        return 'inet' if kind == 'evidence' or (self.dual and kind == 'apps') else 'ip'

    @classmethod
    def restore(cls, lock, uid, receipt):
        """Preflight the entire saved state before touching a single object."""
        info = os.fstat(lock)
        if not isinstance(receipt, dict):
            raise ValueError()
        dual = receipt.get('version') == 2
        expected = {'version', 'namespace', 'lock', 'index', 'alias', 'uid', 'game', 'tables', 'rules'}
        if dual:
            expected.add('rules6')
        if (set(receipt) != expected
                or any(type(receipt[k]) is not int for k in ('version', 'namespace', 'uid'))
                or not isinstance(receipt['tables'], dict) or not isinstance(receipt['rules'], list)
                or (dual and not isinstance(receipt['rules6'], list))
                or receipt['version'] not in (1, 2) or receipt['namespace'] != _namespace()
                or receipt['lock'] != [info.st_dev, info.st_ino] or receipt['uid'] != uid):
            raise ValueError()
        session = cls.__new__(cls)
        session._identity(lock, receipt['index'], receipt['alias'], uid, receipt['game'], dual)
        session.rows = session._verify(ip, receipt['rules'])
        session.rows6 = session._verify(ip6, receipt['rules6']) if dual else {}
        for kind, (name, handle) in receipt['tables'].items():
            family = session._family(kind)
            table = family + ' ' + name
            session.validate_name(kind, table)
            if type(handle) is not int or handle <= 0:
                raise ValueError()
            rows = json.loads(run(NFT, '-j', 'list', 'tables', family))['nftables']
            existing = {row['table']['name'] for row in rows if 'table' in row
                        and row['table']['family'] == family}
            if name in existing and session.track(kind, table) != handle:
                raise ValueError()
        return session

    def identify(self):
        _lock(self.lock)
        records = json.loads(ip('-j', '-d', 'link', 'show', 'dev', IFACE))
        if (len(records) != 1 or records[0].get('ifname') != IFACE or
                records[0].get('ifindex') != self.index or records[0].get('ifalias') != self.alias or
                records[0].get('linkinfo', {}).get('info_kind') != 'wireguard'):
            raise NetworkError('RouteLeap link identity changed.')

    def validate_name(self, kind, table):
        if kind == 'evidence' and re.fullmatch(f'inet rlev_{self.uid}_[0-9a-f]{{12}}', table):
            return
        if kind == 'dns' and re.fullmatch(f'ip rldns_{self.uid}_[0-9a-f]{{12}}', table):
            return
        if kind != 'apps' or table != f'{self._family(kind)} rla_{self.uid}':
            raise ValueError()

    def track(self, kind, table):
        if kind == 'dns' and table is None:
            self.tables.pop(kind, None)
            return None
        self.validate_name(kind, table)
        family, name = table.split(' ')
        handle = _handle(name, family)
        self.tables[kind] = name, handle
        return handle

    def verify_removed(self):
        # The ACK from a delete is not a snapshot. Check only identities that
        # were part of this session and never mutate anything on readback.
        _lock(self.lock)
        for tool, records in ((ip6, self.rows6), (ip, self.rows)):
            if records:
                now = _rules(tool)
                if any(saved in now.get(int(args[1]), ()) for args, saved in records.items()):
                    raise NetworkError('RouteLeap policy still visible.')
        for family in {self._family(k) for k in self.tables}:
            rows = json.loads(run(NFT, '-j', 'list', 'tables', family))['nftables']
            names = {row['table']['name'] for row in rows if 'table' in row
                     and row['table']['family'] == family}
            if any(name in names for kind, (name, _) in self.tables.items() if self._family(kind) == family):
                raise NetworkError('RouteLeap table name still in use.')

    def cleanup(self, *, manual=False):
        self.identify()
        failed = False
        for kind, (name, handle) in self.tables.items():
            family = self._family(kind)
            try:
                if _handle(name, family) != handle:
                    raise NetworkError('RouteLeap table identity changed.')
                # Deleting by handle also protects against a same-name race.
                run(NFT, 'delete', 'table', family, 'handle', str(handle))
            except Exception:
                if manual:
                    raise
                failed = True
        for tool, records in ((ip6, self.rows6), (ip, self.rows)):
            if not records:
                continue
            try:
                now = _rules(tool)
            except Exception:
                if manual:
                    raise
                now = {}
                failed = True
            for args, saved in reversed(records.items()):
                rows = now.get(int(args[1]), [])
                if not rows:
                    continue
                if rows != [saved]:
                    if manual:
                        raise NetworkError('Policy changed during recovery.')
                    failed = True
                    continue
                try:
                    tool('rule', 'del', *args)
                except NetworkError:
                    if manual:
                        raise
                    failed = True
        try:
            self.verify_removed()
        except Exception:
            # Manual repair can be retried while the link still proves ownership.
            if manual:
                raise
            failed = True
        self.identify()
        # Only link-bound routes disappear. Never flush a policy table.
        ip('link', 'del', 'dev', IFACE)
        links = json.loads(ip('-j', 'link', 'show'))
        if any(r.get('ifname') == IFACE or r.get('ifindex') == self.index for r in links):
            raise NetworkError('Could not verify RouteLeap link removal.')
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
        _record(session)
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
            _record(session)
            print('ok', flush=True)
    except Exception:
        return 1
    finally:
        if armed:
            session.cleanup()
            _receipt().unlink(missing_ok=True)
    return 0


class Guardian:
    def __init__(self, lock, index, alias, uid, game, dual=False):
        self.session = Session(lock, index, alias, uid, game, dual)
        # exec discards all parent memory (including the WireGuard key), and a
        # separate session prevents terminal hangup from disabling recovery.
        self.proc = subprocess.Popen(
            ['/usr/bin/python3', '-IB', '-c', _CHILD, str(lock)], cwd='/',
            env={'PATH': '/usr/sbin:/usr/bin:/sbin:/bin', 'LC_ALL': 'C'},
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
            start_new_session=True, close_fds=True, pass_fds=(lock,), bufsize=0)
        try:
            self.send([index, alias, uid, game] + ([True] if dual else []), b'ready\n')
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
            _receipt().unlink(missing_ok=True)
            self.send('done', None)
        finally:
            self.finish()


def _recover(uid):
    path = _receipt()
    try:
        lock = os.open(f'/run/routeleap-{_namespace()}.lock',
                       os.O_RDWR | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK)
    except FileNotFoundError:
        return REFUSED if os.path.lexists(path) else EMPTY
    try:
        try:
            _lock(lock)
        except BlockingIOError:
            return BUSY
        try:
            receipt = _read(path)
        except FileNotFoundError:
            return EMPTY
        session = Session.restore(lock, uid, receipt)
        try:
            session.cleanup(manual=True)
            path.unlink()
        except Exception:
            return INCOMPLETE
        return 0
    finally:
        os.close(lock)


def recover():
    if os.geteuid() != 0 or len(sys.argv) != 1:
        return REFUSED
    try:
        raw = os.environ.get('PKEXEC_UID', '')
        if not re.fullmatch('[1-9][0-9]{0,9}', raw) or int(raw) >= 4294967295:
            return REFUSED
        os.chdir('/')
        os.umask(0o077)
        os.environ.clear()
        os.environ.update(PATH='/usr/sbin:/usr/bin:/sbin:/bin', LC_ALL='C')
        return _recover(int(raw))
    except Exception:
        return REFUSED
