# SPDX-License-Identifier: AGPL-3.0-only
"""No real routing, privileges, namespaces, or kernel changes."""
import contextlib
import io
import json
import os
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from routeleap import guardian as g

ALIAS = 'routeleap-' + '4' * 32
ARM = [23, ALIAS, 1000, True]
DNS = 'ip rldns_1000_123456abcdef'
APP = 'ip rla_1000'


class GuardianTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.receipt = Path(temp.name) / 'record.json'
        paths = patch.object(g, '_receipt', return_value=self.receipt)
        paths.start()
        self.addCleanup(paths.stop)
        self.lock = tempfile.TemporaryFile()
        self.addCleanup(self.lock.close)
        self.link = dict(ifname='rlwg0', ifalias=ALIAS, ifindex=23, linkinfo=dict(info_kind='wireguard'))
        self.rows = [dict(priority=int(row[1]), src='all', other=list(row[2:])) for row in g.policy(1000, True)]
        self.tables = {APP[3:]: 605, DNS[3:]: 309}
        self.deletes = []

        def ip(*args):
            if args == ('-j', '-d', 'link', 'show', 'dev', 'rlwg0'):
                return json.dumps([self.link])
            if args == ('-N', '-j', 'rule', 'show'):
                return json.dumps(self.rows)
            if args == ('-j', 'link', 'show'):
                return json.dumps([] if ('link', 'del', 'dev', 'rlwg0') in self.deletes else [self.link])
            if args[:2] == ('rule', 'del'):
                self.rows[:] = [r for r in self.rows if r['priority'] != int(args[3])]
            self.deletes.append(args)

        def nft(*args):
            if args == (g.NFT, '-j', 'list', 'tables', 'ip'):
                return json.dumps(dict(nftables=[dict(table=dict(name=name, family='ip'))
                                                 for name in self.tables]))
            if args[:6] == (g.NFT, '-j', '-a', 'list', 'table', 'ip'):
                return json.dumps(dict(nftables=[dict(table=dict(
                    name=args[6], family='ip', handle=self.tables[args[6]]))]))
            if args[1:3] == ('delete', 'table'):
                self.tables = {name: h for name, h in self.tables.items() if h != int(args[-1])}
            self.deletes.append(args)

        for name, side in (('_lock', lambda fd: None), ('ip', ip), ('run', nft)):
            patcher = patch.object(g, name, side_effect=side)
            patcher.start()
            self.addCleanup(patcher.stop)

    def test_exact_only_with_dynamic_tables(self):
        session = g.Session(8, *ARM)
        session.track('dns', DNS)
        session.track('apps', APP)
        self.rows.append(dict(priority=444, src='all', table=12345))
        session.cleanup()
        self.assertEqual(self.deletes, [
            (g.NFT, 'delete', 'table', 'ip', 'handle', '309'),
            (g.NFT, 'delete', 'table', 'ip', 'handle', '605'),
            ('rule', 'del', 'priority', '16573', 'uidrange', '1000-1000', 'ipproto', 'tcp',
             'dport', '443', 'lookup', '48931'),
            ('rule', 'del', 'priority', '16572', 'fwmark', '0x524c01', 'lookup', '48932'),
            ('rule', 'del', 'priority', '16571', 'fwmark', '0x524c02', 'lookup', 'main'),
            ('link', 'del', 'dev', 'rlwg0')])

    def test_successful_ack_without_removal_is_incomplete(self):
        session = g.Session(8, *ARM)
        session.track('dns', DNS)
        perform = g.run.side_effect
        def acknowledge(*args):
            if args[1] != 'delete':
                return perform(*args)
        with patch.object(g, 'run', side_effect=acknowledge), self.assertRaises(g.NetworkError):
            session.cleanup(manual=True)
        self.assertNotIn(('link', 'del', 'dev', 'rlwg0'), self.deletes)
        self.assertIn(DNS[3:], self.tables)

    def test_link_replacement_on_readback_is_reported_once(self):
        session = g.Session(8, *ARM)
        perform = g.ip.side_effect
        def reload(*args):
            if args == ('-j', 'link', 'show'):
                return json.dumps([dict(ifname='rlwg0', ifindex=88)])
            return perform(*args)
        with patch.object(g, 'ip', side_effect=reload), self.assertRaises(g.NetworkError):
            session.cleanup()
        self.assertEqual(self.deletes.count(('link', 'del', 'dev', 'rlwg0')), 1)

    def test_changed_link_or_lock_protects_replacements(self):
        session = g.Session(8, *ARM)
        session.track('dns', DNS)
        saved = self.link.copy()
        for changes in [dict(ifindex=42), dict(ifname='another'), dict(ifalias='not-ours'),
                        dict(linkinfo=dict(info_kind='dummy'))]:
            self.link = dict(saved, **changes)
            with self.assertRaises(g.NetworkError):
                session.cleanup()
        self.link = saved
        with patch.object(g, '_lock', side_effect=g.NetworkError()), self.assertRaises(g.NetworkError):
            session.cleanup()
        self.assertFalse(self.deletes)

    def test_changed_and_duplicate_rules_or_handles_preserved(self):
        session = g.Session(8, *ARM)
        session.track('apps', APP)
        self.tables[APP[3:]] = 606
        self.rows[0]['src'] = '192.0.2.12'
        self.rows.append(self.rows[1].copy())
        with self.assertRaises(g.NetworkError):
            session.cleanup()
        self.assertEqual(self.deletes, [('rule', 'del', *g.policy(1000, True)[2]),
                                        ('link', 'del', 'dev', 'rlwg0')])

    def test_no_external_table_targets_or_stale_dns(self):
        session = g.Session(8, *ARM)
        session.track('dns', DNS)
        session.track('dns', None)
        for kind, name in [('apps', 'ip rla_1001'), ('dns', 'ip rldns_1000_abcdefgh1234'),
                           ('dns', 'ip rldns_999_123456abcdef'), ('dns', 'ip filter'),
                           ('apps', APP + ' ; flush ruleset'), ('other', APP)]:
            with self.assertRaises(ValueError):
                session.track(kind, name)
        session.cleanup()
        self.assertFalse(any(row[0] == g.NFT for row in self.deletes))

    def watch(self, *records):
        data = b''.join(json.dumps(line).encode() + b'\n' for line in (ARM, *records))
        stdin = SimpleNamespace(buffer=io.BytesIO(data))
        with patch.object(g.sys, 'stdin', stdin), patch.object(g.os, 'geteuid', return_value=0), patch.object(
                g.os, 'set_inheritable'), contextlib.redirect_stdout(io.StringIO()):
            return g.child(self.lock.fileno())

    def snapshot(self):
        session = g.Session(self.lock.fileno(), *ARM)
        session.track('apps', APP)
        session.track('dns', DNS)
        g._record(session)
        return json.loads(self.receipt.read_text())

    def test_atomic_private_metadata_and_link_refusal(self):
        data = self.snapshot()
        self.assertEqual(self.receipt.stat().st_mode & 0o777, 0o600)
        self.assertEqual(set(data), {'version', 'namespace', 'lock', 'uid', 'index', 'alias',
                                     'game', 'rules', 'tables'})
        with patch.object(g.os, 'replace', side_effect=OSError()), self.assertRaises(OSError):
            self.snapshot()
        self.assertEqual(json.loads(self.receipt.read_text()), data)
        self.assertEqual(list(self.receipt.parent.iterdir()), [self.receipt])
        symlink = self.receipt.with_name('link')
        symlink.symlink_to(self.receipt)
        with self.assertRaises(OSError):
            g._read(symlink)
        self.receipt.chmod(0o644)
        with self.assertRaises(ValueError):
            g._read(self.receipt)

    def test_manual_recovery_preflight_mismatch_refuses_every_mutation(self):
        data = self.snapshot()
        for change in (dict(namespace=0), dict(index=55), dict(alias='routeleap-' + 'a' * 32),
                       dict(uid=1002), dict(lock=[0, 2]), dict(rules=[]),
                       dict(tables={'apps': ['rla_1000', 9]}), dict(tables={'dns': ['other', 309]})):
            with self.assertRaises((ValueError, g.NetworkError)):
                g.Session.restore(self.lock.fileno(), 1000, dict(data, **change))
        self.rows[-1]['extra'] = 'added by administrator'
        with self.assertRaises(ValueError):
            g.Session.restore(self.lock.fileno(), 1000, data)
        self.assertFalse(self.deletes)

    def test_manual_recovery_busy_then_partial_then_idempotent(self):
        data = self.snapshot()
        self.rows.pop(1)
        del self.tables[DNS[3:]]
        self.tables['unrelated'] = 1
        def read(path):
            if not path.exists():
                raise FileNotFoundError()
            return data
        with patch.object(g.os, 'open', side_effect=lambda *a: os.dup(self.lock.fileno())), patch.object(
                g, '_read', side_effect=read):
            with patch.object(g, '_lock', side_effect=BlockingIOError()):
                self.assertEqual(g._recover(1000), g.BUSY)
            self.assertFalse(self.deletes)
            self.assertEqual(g._recover(1000), 0)
            self.assertFalse(self.receipt.exists())
            self.assertEqual(g._recover(1000), g.EMPTY)
        self.assertEqual(self.deletes, [(g.NFT, 'delete', 'table', 'ip', 'handle', '605'),
                                        ('rule', 'del', *g.policy(1000, True)[2]),
                                        ('rule', 'del', *g.policy(1000, True)[0]),
                                        ('link', 'del', 'dev', 'rlwg0')])

    def test_manual_failure_keeps_link_and_receipt_for_retry(self):
        data = self.snapshot()
        current = g.run.side_effect
        def fail_on_delete(*args):
            if args[1] == 'delete':
                raise g.NetworkError('Simulated failure')
            return current(*args)
        with patch.object(g.os, 'open', side_effect=lambda *a: os.dup(self.lock.fileno())), patch.object(
                g, '_read', return_value=data), patch.object(g, 'run', side_effect=fail_on_delete):
            self.assertEqual(g._recover(1000), g.INCOMPLETE)
        self.assertTrue(self.receipt.exists())
        self.assertFalse(self.deletes)

    def test_pkexec_invocation_rejects_arguments_and_missing_owner(self):
        with patch.object(g, '_recover') as activate, patch.object(g.os, 'geteuid', return_value=0):
            for uid, argv in [('', ['recover']), ('0', ['recover']), ('1000', ['recover', '/other'])]:
                with patch.dict(os.environ, PKEXEC_UID=uid), patch.object(g.sys, 'argv', argv):
                    self.assertEqual(g.recover(), g.REFUSED)
            activate.assert_not_called()

    def test_private_eof_only_triggers_crash_recovery(self):
        self.assertEqual(self.watch(['apps', APP, 605], ['dns', DNS, 309], 'done'), 0)
        self.assertFalse(self.deletes)
        self.assertEqual(self.watch(['apps', APP, 605], ['dns', DNS, 309]), 0)
        self.assertEqual(len(self.deletes), 6)
        self.assertFalse(self.receipt.exists())

    def test_race_before_acknowledgement_rejects_new_owner(self):
        self.assertEqual(self.watch(['apps', APP, 604]), 1)
        self.assertEqual(len(self.deletes), 4)
        self.assertFalse(any(row[0] == g.NFT for row in self.deletes))

    def test_normal_helper_reaps_child_and_explicitly_disarms(self):
        with patch.object(g.subprocess, 'Popen') as popen, patch.object(g.select, 'select',
                return_value=([1], [], [])):
            proc = popen.return_value
            proc.poll.return_value = None
            proc.stdin.write.side_effect = len
            proc.stdout.readline.side_effect = [b'ready\n', b'ok\n']
            proc.wait.return_value = 0
            guard = g.Guardian(8, *ARM)
            guard.track('apps', APP)
            guard.close()
            self.assertTrue(popen.call_args.kwargs['close_fds'])
            self.assertTrue(popen.call_args.kwargs['start_new_session'])
            self.assertEqual(popen.call_args.kwargs['pass_fds'], (8,))
            proc.stdin.write.assert_called_with(b'"done"\n')
            proc.stdin.close.assert_called_once()
            proc.stdout.close.assert_called_once()
            proc.wait.assert_called_once()

    def test_real_unprivileged_pipe_reaps_normal_exit(self):
        if os.geteuid() == 0:
            self.skipTest('Unprivileged fixture only')
        script = """import os,sys,json
assert os.geteuid() != 0
os.fstat(int(sys.argv[1]))
assert len(json.loads(input())) == 4
print('ready', flush=True)
assert json.loads(input()) == 'done'
"""
        with open('/dev/null', 'rb') as fd, patch.object(g, '_CHILD', script):
            watcher = g.Guardian(fd.fileno(), *ARM)
            watcher.close()
            self.assertEqual(watcher.proc.returncode, 0)
            self.assertTrue(watcher.proc.stdout.closed)
            self.assertTrue(watcher.proc.stdin.closed)
