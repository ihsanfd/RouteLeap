# SPDX-License-Identifier: AGPL-3.0-only
"""No installation, network or privileges. The separate VM test runs dpkg."""
from pathlib import Path
from tempfile import TemporaryDirectory
import subprocess
import unittest
from unittest.mock import call, patch, Mock
from routeleap import upgrade as u

NEXT = 'linux-v12.34.56-preview.7'


class UpgradeTest(unittest.TestCase):
    def test_tag_and_dpkg_mapping(self):
        self.assertEqual(u.deb_version(NEXT), '12.34.56~preview.7')
        self.assertEqual(u.deb_version('linux-v12.34.56'), '12.34.56')
        self.assertEqual(u.asset(NEXT), 'routeleap_12.34.56-preview.7_amd64.deb')
        for tag in ('linux-v0.1.0~preview.1', 'linux-v1.2.3/foo', 'v1.2.3', '--help', '10', None):
            with self.assertRaises(ValueError):
                u.upgrade(tag, Path('/unreachable'))

    def test_strict_redirect(self):
        redir = u.ReleaseRedirect()
        for url in ('http://release-assets.githubusercontent.com/f',
                    'https://release-assets.githubusercontent.com.invalid/f',
                    'https://release-assets.githubusercontent.com@invalid/f',
                    'file:///etc/passwd', 'https://localhost/'):
            with self.assertRaises(ValueError):
                redir.redirect_request(None, None, 302, '', {}, url)
        req = u.urllib.request.Request('https://github.com/ihsanfd/RouteLeap/')
        target = 'https://release-assets.githubusercontent.com/f?token=123'
        self.assertEqual(redir.redirect_request(req, None, 302, '', {}, target).full_url, target)

    def test_https_size_and_asset(self):
        with TemporaryDirectory() as td, patch.object(u.urllib.request, 'build_opener') as opener:
            reply = opener.return_value.open.return_value.__enter__.return_value
            reply.status, reply.headers, reply.read.return_value = 200, {}, b'content'
            with self.assertRaises(ValueError):
                u.fetch(Path(td), NEXT, u.BUNDLE, 5)
            with self.assertRaises(ValueError):
                u.fetch(Path(td), NEXT, '../other', 50)
            out = u.fetch(Path(td), NEXT, u.BUNDLE, 100)
            self.assertEqual(out.read_bytes(), b'content')
            opener.return_value.open.assert_called_with(
                'https://github.com/ihsanfd/RouteLeap/releases/download/' + NEXT + '/' + u.BUNDLE, timeout=15)

    def test_verification_flags_environment_and_repository_id(self):
        with patch.object(u, 'run', return_value=b'1512326849\n') as run:
            cli, package, bundle = '/usr/bin/gh', Path('/private/release.deb'), Path('/private/bundle')
            u.verify(cli, package, bundle)
            argv, opts = run.call_args
            self.assertEqual(argv[:4], (cli, 'attestation', 'verify', package))
            self.assertIn('--deny-self-hosted-runners', argv)
            for key, value in (('--source-ref', 'refs/heads/linux/preview-0.1.0'), ('--bundle', bundle),
                               ('--signer-workflow', 'ihsanfd/RouteLeap/.github/workflows/linux-preview.yml'),
                               ('--repo', 'ihsanfd/RouteLeap')):
                self.assertEqual(argv[argv.index(key) + 1], value)
            self.assertEqual(opts['env']['HOME'], '/private')
            self.assertFalse({'GH_TOKEN', 'GITHUB_TOKEN', 'LD_PRELOAD'} & opts['env'].keys())
            for run.return_value in (b'', b'1234\n', b'1512326849\n1234\n'):
                with self.assertRaises(ValueError):
                    u.verify(cli, package, bundle)

    def test_authentication_before_parsing_or_running(self):
        with TemporaryDirectory() as td, patch.object(u, 'fetch'), patch.object(
                u, 'verify', side_effect=ValueError()), patch.object(u, 'inspect') as inspect:
            with self.assertRaises(ValueError):
                u.prepare('/usr/bin/gh', Path(td), NEXT)
            inspect.assert_not_called()

    def test_reject_wrong_deb_version_arch_or_package(self):
        for row in ((b'other\n',), (b'routeleap\n', b'12.34.56\n'),
                    (b'routeleap\n', b'12.34.56~preview.7\n', b'arm64\n')):
            with patch.object(u, 'run', side_effect=row), self.assertRaises(ValueError):
                u.inspect(Path('/fake'), NEXT)

    def test_two_packages_required_before_update(self):
        with patch.object(u, 'installed', return_value=True), patch.object(u, 'find_gh',
                return_value='/usr/bin/gh'), patch.object(u, 'prepare', side_effect=['old', ValueError()]) as prep, patch.object(
                u, 'transaction') as transaction:
            with self.assertRaises(ValueError):
                u.upgrade(NEXT, Path('/fake'))
            self.assertEqual([c.args[-1] for c in prep.call_args_list], [u.CURRENT, NEXT])
            transaction.assert_not_called()

    def test_stale_or_downgrade_blocked(self):
        with patch.object(u, 'installed', return_value=False), patch.object(u, '_install_locked') as install:
            self.assertEqual(u._activate('old', 'new', NEXT), u.BLOCKED)
            install.assert_not_called()
        with patch.object(u, 'installed', return_value=True), patch.object(u, '_install_locked') as install:
            for tag in (u.CURRENT, 'linux-v0.0.1'):
                self.assertEqual(u._activate('old', 'new', tag), u.BLOCKED)
            install.assert_not_called()

    def test_install_failure_and_readiness_rollback(self):
        failure = subprocess.CalledProcessError(1, '/usr/bin/dpkg')
        cases = [
            ([None], [None], 0, [call(NEXT)]),
            ([failure, None], [None], u.RESTORED, [call(u.CURRENT)]),
            ([None, None], [RuntimeError(), None], u.RESTORED, [call(NEXT), call(u.CURRENT)]),
            ([None, failure], [RuntimeError()], u.BROKEN, [call(NEXT)]),
            ([None, None], [RuntimeError(), RuntimeError()], u.BROKEN, [call(NEXT), call(u.CURRENT)])]
        for install, smoke, expected, health in cases:
            with self.subTest(expected=expected), patch.object(u, 'installed', return_value=True), patch.object(
                    u, '_install_locked', side_effect=install) as put, patch.object(u, 'smoke', side_effect=smoke) as check:
                self.assertEqual(u._activate('old', 'new', NEXT), expected)
                self.assertEqual(put.call_args_list, [call('new')] + ([call('old')] if expected else []))
                self.assertEqual(check.call_args_list, health)

    def test_cli_owner_and_mode(self):
        path = Mock()
        path.parents = []
        for uid, mode in ((1000, 0o100755), (0, 0o100775), (0, 0o120755)):
            path.lstat.return_value = Mock(st_uid=uid, st_mode=mode)
            self.assertFalse(u.trusted_cli(path))

    def test_smoke_unprivileged_and_offscreen(self):
        with patch.object(u, 'installed', return_value=True), patch.object(u, 'run', side_effect=[
                b'RouteLeap Linux 12.34.56-preview.7\n', b'direct\n', b'ready\n']) as run:
            u.smoke(NEXT)
            for args, kwargs in run.call_args_list:
                self.assertEqual(kwargs['user'], 65534)
                self.assertEqual(kwargs['extra_groups'], ())
                self.assertEqual(kwargs['env']['QT_QPA_PLATFORM'], 'offscreen')

    def test_apt_frontend_held_across_activation(self):
        with patch.object(u.os, 'open', return_value=123) as opened, patch.object(
                u.os, 'fstat', return_value=Mock(st_uid=0, st_mode=0o100640)), patch.object(
                u.os, 'close') as close, patch.object(u.fcntl, 'lockf') as lock, patch.object(
                u, '_activate', return_value=0) as activate:
            lock.side_effect = BlockingIOError()
            self.assertEqual(u.transaction('old', 'new', NEXT), u.APT_BUSY)
            activate.assert_not_called()
            close.assert_called_once_with(123)
            close.reset_mock()
            lock.side_effect = None
            def during_install(*args):
                close.assert_not_called()
                lock.assert_called_with(123, u.fcntl.LOCK_EX | u.fcntl.LOCK_NB)
                return 0
            activate.side_effect = during_install
            self.assertEqual(u.transaction('old', 'new', NEXT), 0)
            self.assertEqual(opened.call_args.args[0], '/var/lib/dpkg/lock-frontend')
            close.assert_called_once_with(123)
        with patch.object(u, 'run') as run:
            u._install_locked('candidate')
            self.assertEqual(run.call_args.kwargs['env']['DPKG_FRONTEND_LOCKED'], '1')
