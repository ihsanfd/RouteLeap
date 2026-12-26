# SPDX-License-Identifier: AGPL-3.0-only
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
from routeleap import identity as mod

ROW = dict(path="/opt/desktop/Game", match="path", mode="tunnel")
NAME = dict(ROW, match="name", mode="direct")


class SocketTests(unittest.TestCase):
    def test_kernel_key_includes_uid_namespace_name_device_and_inode(self):
        key = mod._pack(2601, 1000, os.makedev(8, 0x1234), 2**44, 'Game')
        self.assertEqual(len(key), 280)
        cookie, ino, dev, uid, name = mod._KEY.unpack(key)
        self.assertEqual((cookie, ino, dev, uid, name.rstrip(b'\0')),
                         (2601, 2**44, 8 << 20 | 0x1234, 1000, b'Game'))
        for bad in ('', 'a' * 256, 'game\0'):
            with self.assertRaises(ValueError):
                mod._pack(1, 1000, 2, 3, bad)

    def test_direct_rule_wins_conflict_in_both_orders(self):
        for rules in ([ROW, NAME], [NAME, ROW]):
            ids = {rules.index(NAME): (0, 0), rules.index(ROW): (1, 2)}
            tags, keys = mod.plan(1000, rules, ids, 454)
            self.assertEqual(list(tags), [rules.index(NAME)])
            self.assertEqual(keys[0][0], mod._pack(454, 1000, 0, 0, "Game"))
        rules = [dict(ROW, mode="direct"), dict(NAME, mode="tunnel")]
        tags, keys = mod.plan(1000, rules, {0: (3, 4), 1: (0, 0)}, 454)
        self.assertNotEqual(tags[0].mark, tags[1].mark)
        self.assertNotEqual(keys[0][0], keys[1][0])

    def test_adding_an_application_keeps_unrelated_socket_marks(self):
        key = mod._pack(99, 1000, 3, 10, "Game")
        prior = {(key, ROW["path"], "tunnel"): 2**30}
        other = dict(ROW, path="/opt/desktop/Other")
        tags, _ = mod.plan(1000, [other, ROW], {0: (3, 11), 1: (3, 10)}, 99, prior)
        self.assertEqual(tags[1].mark, 2**30)
        self.assertNotEqual(tags[0].mark, 2**30)
        tags, _ = mod.plan(1000, [dict(ROW, mode="direct")], {0: (3, 10)}, 99, prior)
        self.assertNotEqual(tags[0].mark, 2**30)

    def test_no_hash_collisions_or_reserved_marks(self):
        with patch.object(mod.secrets, 'randbits', side_effect=[0, 0x524c01, 2**27, 2**27, 2**26]):
            tags, _ = mod.plan(1000, [ROW, dict(ROW, path="/opt/b/Game")],
                               {0: (3, 4), 1: (3, 5)}, 454)
        self.assertEqual([row.mark for row in tags.values()], [2**27, 2**26])

    def test_unavailable_link_and_idempotent_close(self):
        instance = mod.SocketIdentity()
        with patch.object(mod, '_OBJECT', Path(__file__)), \
             patch.object(mod, '_attach', side_effect=OSError('unsupported')):
            instance.start(1000, Path("/fixture"), [NAME])
            self.assertFalse(instance.rules)
            self.assertIsNone(instance.fd)
        instance.fd = os.open('/dev/null', os.O_RDONLY)
        fd = instance.fd
        instance.close()
        instance.close()
        with self.assertRaises(OSError):
            os.fstat(fd)

    def test_alias_or_replacement_does_not_claim_a_matching_path(self):
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / "exe"
            path.touch()
            st = path.stat()
            rule = mod.SocketRule(1, st.st_dev, st.st_ino)
            self.assertTrue(rule.matches(path.parent))
            os.link(path, path.parent / "other")
            self.assertFalse(rule.matches(path.parent))
            path.unlink()
            path.touch()
            self.assertFalse(rule.matches(path.parent))
