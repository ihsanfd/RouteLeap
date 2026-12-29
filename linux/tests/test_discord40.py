# SPDX-License-Identifier: AGPL-3.0-only
"""No real launch, login, network, profile store or privileged helper."""
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import Mock, patch
from types import SimpleNamespace

import test_intent38 as fixture
from routeleap import discord_login as discord, preferences


class DiscordTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.env = patch.dict(os.environ, XDG_CONFIG_HOME=tmp.name, XDG_CONFIG_DIRS=tmp.name)
        self.env.start()
        self.addCleanup(self.env.stop)
        preferences.startup(True, connect=True)
        self.clock = Mock(return_value=12)
        self.launch = Mock(return_value=True)
        for obj in (patch.object(discord, '_launch', self.launch),
                    patch.object(discord, '_now', self.clock),
                    patch.object(discord, '_running', return_value=False),
                    patch.object(discord, '_installed', return_value=True)):
            obj.start()
            self.addCleanup(obj.stop)
        child = Mock()
        child.poll.return_value = None
        session = SimpleNamespace(approved=True, revision=1, child=child, active_apps=False,
                                  options={}, outgoing=b'', closing=False)
        event = dict(state='ready', handshake=True, dns={}, revision=1,
                     items=[dict(target='discord.com', result='tunnel')])
        config = dict(discord_login=True, last_request='a'*64,
                      rules=[dict(target='discord.com', mode='tunnel')], cached=[])
        self.p = SimpleNamespace(session=session, status=event, config=config, resume_requested=True,
                                 discord_pending=None, readonly=False, quitting=False, closed=False,
                                 shutting_down=False, upgrading=False, log=Mock(), t=lambda en, tr: en)
        discord.arm(self.p, 'a'*64)

    def test_requires_fresh_policy_and_authorized_handshake(self):
        p = self.p
        p.session.approved = False
        discord.tick(p)
        p.session.approved = True
        for update in (dict(handshake=False), dict(revision=0), dict(state='retrying'), dict(dns=None),
                       dict(items=[]), dict(items=[dict(target='discord.com', result='conflict')]),
                       dict(items=[dict(target='discord.com', result='tunnel', partial=True)]),
                       dict(items=[dict(target='discord.com', result='tunnel', observed='reset')])):
            before = p.status
            p.status = dict(before, **update)
            discord.tick(p)
            p.status = before
        p.session.options['doh'] = True
        discord.tick(p)
        p.status['dns'] = {'active': False}
        discord.tick(p)
        self.launch.assert_not_called()
        p.status['dns']['active'] = True
        discord.tick(p)
        discord.tick(p)
        self.launch.assert_called_once_with(p, 'sites')

    def test_direct_conflict_and_unrelated_routes(self):
        p = self.p
        p.config['rules'] = []
        p.status['items'] = [dict(target='notdiscord.com', result='tunnel')]
        discord.tick(p)
        p.config['rules'] = [dict(target='discord.com', mode='direct')]
        p.status['items'].append(dict(target='discord.com', result='tunnel'))
        discord.tick(p)
        self.launch.assert_not_called()

    def test_scoped_application_launch_only_after_app_ready(self):
        p = self.p
        p.config['rules'] = p.status['items'] = []
        rule = dict(path=str(discord.DISCORD), mode='tunnel', match='path')
        p.session.options['app_rules'] = [rule]
        discord.tick(p)
        p.session.active_apps = True
        p.status['applications'] = [dict(rule, state='unavailable')]
        discord.tick(p)
        p.status['applications'] = [dict(rule, state='waiting')]
        rule['mode'] = 'direct'
        discord.tick(p)
        self.launch.assert_not_called()
        rule['mode'] = 'tunnel'
        discord.tick(p)
        self.launch.assert_called_once_with(p, 'app')

    def test_stop_revoke_profile_timeout_and_restart_cancel(self):
        p = self.p
        for obj, key, replacement in ((p.config, 'last_request', 'b'*64),
                                      (p.config, 'discord_login', False),
                                      (vars(p), 'resume_requested', False),
                                      (vars(p.session), 'child', None),
                                      (vars(p), 'shutting_down', True)):
            discord.arm(p, 'a'*64)
            old, obj[key] = obj[key], replacement
            discord.tick(p)
            obj[key] = old
            discord.tick(p)
        discord.arm(p, 'a'*64)
        self.clock.return_value = 312
        discord.tick(p)
        self.assertIsNone(p.discord_pending)
        self.launch.assert_not_called()

    def test_foreign_startup_is_untouched(self):
        entry = self.root / 'autostart' / 'discord.desktop'
        original = '[Desktop Entry]\nExec=/bin/false\n'
        entry.write_text(original)
        discord.tick(self.p)
        self.launch.assert_not_called()
        self.assertEqual(entry.read_text(), original)
        entry.write_text(original + 'Hidden=true\n')
        self.assertFalse(discord._autostart())

    def test_no_duplicate_or_missing_package_and_lost_login(self):
        for attr, value in (('_installed', False), ('_running', True)):
            discord.arm(self.p, 'a'*64)
            with patch.object(discord, attr, return_value=value):
                discord.tick(self.p)
            discord.tick(self.p)
        discord.arm(self.p, 'a'*64)
        preferences.startup(True, connect=False)
        discord.tick(self.p)
        self.launch.assert_not_called()


class DiscordLoginUI(unittest.TestCase):
    setUpClass = classmethod(fixture.RequestTest.setUpClass.__func__)
    open_panel = fixture.RequestTest.open_panel
    _spawn = fixture.RequestTest._spawn
    send = fixture.RequestTest.send

    def setUp(self):
        self.launch = Mock(return_value=True)
        for obj in (patch.object(discord, '_launch', self.launch),
                    patch.object(discord, '_running', return_value=False),
                    patch.object(discord, '_installed', return_value=True),
                    patch.object(discord, '_autostart', return_value=False)):
            obj.start()
            self.addCleanup(obj.stop)
        fixture.RequestTest.setUp(self)

    def test_only_previously_connected_login_can_launch(self):
        w = self.window
        self.assertFalse(w.config['discord_login'])
        self.assertTrue(w.save(discord_login=True))
        w.connect_at_login()
        self.assertIsNone(w.discord_pending)
        w.shutting_down = True
        w.close()
        other = self.open_panel()
        other.connect_at_login()
        self.assertIsNotNone(other.discord_pending)
        self.send(other, 'authorized')
        self.send(other, state='ready', handshake=True, dns={}, revision=0,
                  items=[dict(target='gateway.discord.gg', result='tunnel')])
        self.launch.assert_called_once_with(other, 'sites')
        other.cancel_request('disconnect')
        self.assertIsNone(other.discord_pending)

    def test_manual_start_does_not_arm(self):
        w = self.window
        self.assertTrue(w.save(discord_login=True))
        w.begin_connection()
        self.assertIsNone(w.discord_pending)

    def test_opt_in_confirm_then_revoke(self):
        w = self.window
        box = fixture.gui.W.QMessageBox
        with patch.object(box, 'question', return_value=box.No):
            w.discord_login.click()
        self.assertFalse(w.config['discord_login'])
        with patch.object(box, 'question', return_value=box.Yes):
            w.discord_login.click()
        self.assertTrue(w.config['discord_login'])
        w.connect_login.click()
        self.assertFalse(w.discord_login.isEnabled())
        self.assertFalse(w.config['discord_login'])
