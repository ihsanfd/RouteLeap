# SPDX-License-Identifier: AGPL-3.0-only
"""Polkit package transaction. The only input is a newer Linux version tag."""
import fcntl
import os
from pathlib import Path
import re
import signal
import stat
import subprocess
import sys
import tempfile
import urllib.request

from . import __version__

REPO = 'ihsanfd/RouteLeap'
REPO_ID = '1512326849'
WORKFLOW = REPO + '/.github/workflows/linux-preview.yml'
REF = 'refs/heads/linux/preview-0.1.0'
BUNDLE = 'routeleap.deb.sigstore.json'
CURRENT = 'linux-v' + __version__
_NUMBER = r'(0|[1-9][0-9]{0,8})'
_TAG = re.compile(r'linux-v' + r'\.'.join([_NUMBER] * 3) + r'(?:-preview\.([1-9][0-9]{0,8}))?')
ENV = dict(PATH='/usr/sbin:/usr/bin:/sbin:/bin', LANG='C.UTF-8', HOME='/root',
           DEBIAN_FRONTEND='noninteractive')
BLOCKED, RESTORED, BROKEN, BUSY, NO_GH, APT_BUSY = range(40, 46)


def version(tag):
    match = _TAG.fullmatch(tag) if isinstance(tag, str) else None
    if not match:
        raise ValueError('Invalid Linux tag')
    major, minor, patch, preview = match.groups()
    return int(major), int(minor), int(patch), preview is None, int(preview or 0)


def deb_version(tag):
    version(tag)
    return tag[7:].replace('-preview.', '~preview.')


def asset(tag):
    version(tag)
    return 'routeleap_' + tag[7:] + '_amd64.deb'


class ReleaseRedirect(urllib.request.HTTPRedirectHandler):
    """Allow only the release CDN. Never follow arbitrary URLs in metadata."""
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        if not newurl.startswith(('https://release-assets.githubusercontent.com/',
                                  'https://objects.githubusercontent.com/')):
            raise ValueError('Unexpected redirect')
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def fetch(directory, tag, name, limit):
    version(tag)
    if name not in (asset(tag), BUNDLE):
        raise ValueError('Unknown asset')
    url = f'https://github.com/{REPO}/releases/download/{tag}/{name}'
    client = urllib.request.build_opener(urllib.request.ProxyHandler({}), ReleaseRedirect())
    path = directory / name
    with client.open(url, timeout=15) as reply:
        if reply.status != 200:
            raise ValueError('HTTP error')
        data = reply.read(limit + 1)
        if not data or len(data) > limit or int(reply.headers.get('Content-Length', len(data))) != len(data):
            raise ValueError('Invalid size')
    with path.open('xb') as out:
        out.write(data)
    return path


def run(*args, env=ENV, timeout=20, **kwargs):
    return subprocess.run(args, cwd='/', env=env, timeout=timeout,
                          stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                          input=kwargs.pop('input', b''), check=True, **kwargs).stdout


def trusted_cli(path):
    for entry in [path, *path.parents]:
        info = entry.lstat()
        kind = stat.S_ISREG if entry == path else stat.S_ISDIR
        if not kind(info.st_mode) or info.st_uid or info.st_mode & 0o022:
            return False
    return os.access(path, os.X_OK)


def find_gh():
    for path in (Path('/usr/local/bin/gh'), Path('/usr/bin/gh')):
        try:
            if trusted_cli(path):
                return path
        except OSError:
            pass
    return None


def verify(gh, package, bundle):
    # A private, empty HOME keeps user credentials, config and aliases out of
    # verification. gh uses its signed TUF metadata, never a release-supplied root.
    home = str(package.parent)
    env = dict(ENV, HOME=home, GH_CONFIG_DIR=home, GH_PROMPT_DISABLED='1',
               GH_NO_UPDATE_NOTIFIER='1', GH_NO_EXTENSION_UPDATE_NOTIFIER='1',
               GH_TELEMETRY_DISABLED='1')
    result = run(gh, 'attestation', 'verify', package, '--bundle', bundle,
                 '--repo', REPO, '--source-ref', REF, '--signer-workflow', WORKFLOW,
                 '--deny-self-hosted-runners', '--format', 'json', '--jq',
                 '.[].verificationResult.signature.certificate.sourceRepositoryIdentifier',
                 env=env, timeout=60)
    if result.splitlines() != [REPO_ID.encode('ascii')]:
        raise ValueError('Untrusted repository')


def inspect(package, tag):
    for field, value in [('Package', 'routeleap'), ('Version', deb_version(tag)), ('Architecture', 'amd64')]:
        if run('/usr/bin/dpkg-deb', '-f', package, field) != (value + '\n').encode():
            raise ValueError('Unexpected package')


def prepare(gh, directory, tag):
    version(tag)
    folder = directory / tag
    folder.mkdir(mode=0o700)
    bundle = fetch(folder, tag, BUNDLE, 1024 * 1024)
    package = fetch(folder, tag, asset(tag), 32 * 1024 * 1024)
    verify(gh, package, bundle)
    # Even parsing the package is forbidden until the attestation verifies.
    inspect(package, tag)
    return package


def installed(tag):
    row = run('/usr/bin/dpkg-query', '-W', '-f=${Status} ${Architecture} ${Version}', 'routeleap')
    return row == ('install ok installed amd64 ' + deb_version(tag)).encode()


# No desktop, credentials, network permissions or user settings are needed.
_SMOKE = """
import os, sys, tempfile
with tempfile.TemporaryDirectory() as home:
    os.environ.update(HOME=home, XDG_RUNTIME_DIR=home, XDG_CONFIG_HOME=home)
    sys.path.insert(0, '/usr/lib/routeleap')
    from routeleap import __version__, helper
    from routeleap.client import Session
    from routeleap.gui import Panel, W
    if __version__ != sys.argv[1]:
        raise RuntimeError()
    app = W.QApplication([])
    panel = Panel(Session(), enable_tray=False)
    panel.show()
    app.processEvents()
    if not panel.isVisible() or panel.grab().isNull() or panel.status['state'] != 'offline':
        raise RuntimeError()
    panel.close()
    print('ready')
"""


def smoke(tag):
    if not installed(tag):
        raise RuntimeError('Version not installed')
    user = dict(user=65534, group=65534, extra_groups=(), umask=0o077,
                env=dict(ENV, HOME='/nonexistent', QT_QPA_PLATFORM='offscreen'))
    if (run('/usr/bin/routeleap', '--version', **user).strip() != ('RouteLeap Linux ' + tag[7:]).encode()
            or run('/usr/lib/routeleap/policy', input=b'direct 1.1.1.1 1.1.1.1=direct\n', **user) != b'direct\n'
            or run('/usr/bin/python3', '-I', '-B', '-c', _SMOKE, tag[7:], **user) != b'ready\n'):
        raise RuntimeError('Readiness failed')


def _install_locked(package):
    # Only this file. No repositories, extra packages or dependency changes.
    run('/usr/bin/dpkg', '--install', package, timeout=None, umask=0o022,
        env=dict(ENV, DPKG_FRONTEND_LOCKED='1'))


def transaction(previous, candidate, tag):
    """Called only with two verified, private packages and the session lock."""
    # apt and dpkg coordinate through a POSIX record lock. Hold it across both
    # installation and smoke checks so no other frontend can interleave.
    fd = os.open('/var/lib/dpkg/lock-frontend',
                 os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_CLOEXEC, 0o640)
    try:
        meta = os.fstat(fd)
        if not stat.S_ISREG(meta.st_mode) or meta.st_uid or meta.st_mode & 0o022:
            return BLOCKED
        try:
            fcntl.lockf(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except (BlockingIOError, PermissionError):
            return APT_BUSY
        return _activate(previous, candidate, tag)
    finally:
        os.close(fd)


def _activate(previous, candidate, tag):
    if version(tag) <= version(CURRENT) or not installed(CURRENT):
        return BLOCKED
    try:
        _install_locked(candidate)
        smoke(tag)
        return 0
    except Exception:
        try:
            _install_locked(previous)
            smoke(CURRENT)
            return RESTORED
        except Exception:
            return BROKEN


def upgrade(tag, directory):
    if version(tag) <= version(CURRENT) or not installed(CURRENT):
        return BLOCKED
    gh = find_gh()
    if not gh:
        return NO_GH
    previous = prepare(gh, directory, CURRENT)
    candidate = prepare(gh, directory, tag)
    # Reuse the interface lock. A running session must never be displaced.
    ns = os.stat('/proc/self/ns/net').st_ino
    fd = os.open(f'/run/routeleap-{ns}.lock',
                 os.O_RDWR | os.O_CREAT | os.O_CLOEXEC | os.O_NOFOLLOW, 0o600)
    try:
        meta = os.fstat(fd)
        if not stat.S_ISREG(meta.st_mode) or meta.st_uid or meta.st_mode & 0o077:
            return BLOCKED
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            return BUSY
        # Do not abandon dpkg or rollback if the panel closes.
        signal.alarm(0)
        for sig in (signal.SIGINT, signal.SIGHUP, signal.SIGTERM):
            signal.signal(sig, signal.SIG_IGN)
        return transaction(previous, candidate, tag)
    finally:
        os.close(fd)


def main():
    if os.geteuid() or len(sys.argv) != 2:
        return BLOCKED
    os.umask(0o077)
    os.chdir('/')
    os.environ.clear()
    os.environ.update(ENV)
    def expired(*_):
        raise TimeoutError()
    signal.signal(signal.SIGALRM, expired)
    signal.alarm(240)
    try:
        with tempfile.TemporaryDirectory(prefix='routeleap-', dir='/var/tmp') as directory:
            return upgrade(sys.argv[1], Path(directory))
    except Exception:
        return BLOCKED
    finally:
        signal.alarm(0)
