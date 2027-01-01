# SPDX-License-Identifier: AGPL-3.0-only
"""Synthetic desktop login, delayed mounts and stale status. No live profiles or helpers."""
import unittest
from unittest.mock import Mock, patch

import test_discord40 as discord_fixture
import test_intent38 as login_fixture
from routeleap import discord_login as discord, preferences, reconnect
from test_profile import BASE


class DelayedLogin(unittest.TestCase):
    setUpClass = classmethod(login_fixture.RequestTest.setUpClass.__func__)
    open_panel = login_fixture.RequestTest.open_panel
    _spawn = login_fixture.RequestTest._spawn
    send = login_fixture.RequestTest.send

    def setUp(self):
        discord_fixture.DiscordLoginUI.setUp(self)
        self.clock = self.enterContext(patch.object(discord, '_now', return_value=0))
        self.assertTrue(self.window.save(discord_login=True))
        self.window.toggle()
        self.window.shutting_down = True
        self.window.close()
        self.conf.unlink()
        self.panel = self.open_panel()
        self.panel.connect_at_login()
        self.assertIsNotNone(self.panel.login_wait)
        self.assertIn('Waiting for saved profile', self.panel.state.text())
        self.spawn.reset_mock()

    def advance(self, when):
        self.clock.return_value = when
        self.panel.poll()

    def ready(self):
        self.send(self.panel, state='ready', handshake=True, revision=0, dns={},
                  items=[dict(target='discord.com', result='tunnel')])

    def test_same_profile_returns_late_and_launches_only_once(self):
        for when in (0, 59, 60):
            self.panel.connect_at_login()
            self.advance(when)
        self.spawn.assert_not_called()
        self.conf.write_text(BASE)
        self.advance(90)
        self.spawn.assert_called_once()
        self.send(self.panel, 'authorized')
        self.send(self.panel, state='retrying', reason='network', retry_in=10)
        self.advance(299)
        self.ready()
        self.ready()
        self.panel.connect_at_login()
        self.launch.assert_called_once_with(self.panel, 'sites')
        self.spawn.assert_called_once()

    def test_helper_cannot_restart_discord_clock(self):
        self.conf.write_text(BASE)
        self.advance(90)
        self.send(self.panel, 'authorized')
        self.advance(300)
        self.ready()
        self.launch.assert_not_called()
        self.assertIsNone(self.panel.discord_pending)

    def test_expiry_before_authorization_is_terminal(self):
        self.conf.write_text(BASE)
        self.advance(300)
        self.advance(3600)
        self.assertTrue(self.panel.action_needed)
        self.assertIsNone(self.panel.login_wait)
        self.spawn.assert_not_called()

    def test_replaced_contents_need_a_manual_choice(self):
        self.conf.write_text(BASE.replace('51820', '51821'))
        self.advance(90)
        self.assertTrue(self.panel.action_needed)
        self.conf.write_text(BASE)
        self.advance(95)
        self.spawn.assert_not_called()

    def test_cancel_persists_before_any_prompt(self):
        self.panel.toggle()
        self.conf.write_text(BASE)
        self.advance(90)
        self.assertEqual(self.panel.status['state'], 'offline')
        self.assertEqual(login_fixture.gui.read_config(self.panel.path)['last_request'], '')
        self.spawn.assert_not_called()

    def test_disable_and_reenable_does_not_replay(self):
        self.panel.connect_login.click()
        self.panel.connect_login.click()
        self.conf.write_text(BASE)
        self.advance(90)
        self.spawn.assert_not_called()

    def test_external_revocation(self):
        preferences.startup(True, connect=False)
        self.conf.write_text(BASE)
        self.advance(90)
        self.assertIsNone(self.panel.login_wait)
        self.spawn.assert_not_called()


class StaleStatus(unittest.TestCase):
    setUp = discord_fixture.DiscordTest.setUp

    def test_old_ready_event_cannot_launch_after_network_change(self):
        self.p.status.update(rx=500)
        discord.invalidate(self.p)
        discord.tick(self.p)
        self.p.status = dict(self.p.status)
        discord.tick(self.p)
        self.launch.assert_not_called()
        self.p.status = dict(self.p.status, rx=900)
        discord.tick(self.p)
        discord.arm(self.p, 'a'*64)
        discord.tick(self.p)
        self.launch.assert_called_once_with(self.p, 'sites')

    def test_wrong_rule_with_same_count(self):
        p = self.p
        p.config['rules'] = []
        p.status['items'] = []
        p.session.active_apps = True
        rule = dict(path=str(discord.DISCORD), mode='tunnel', match='path')
        p.session.options['app_rules'] = [rule]
        p.status['applications'] = [dict(rule, match='name', state='waiting')]
        discord.tick(p)
        self.launch.assert_not_called()

    def test_stop_in_last_preflight(self):
        with patch.object(discord, '_running', side_effect=lambda: setattr(self.p, 'resume_requested', False)):
            discord.tick(self.p)
        self.launch.assert_not_called()


class SingleWake(unittest.TestCase):
    def test_first_route_appearing_only_wakes_peer_once(self):
        h = reconnect.Health()
        peer = Mock()
        sample = dict(rx=0, tx=0, handshake=False)
        with patch.object(reconnect, 'has_route', side_effect=(False, True)), \
                patch.object(reconnect, 'wake_peer') as wake:
            self.assertEqual(h.update(peer, sample, 0)['reason'], 'network')
            h.update(peer, sample, 4)
            wake.assert_called_once_with(peer)
