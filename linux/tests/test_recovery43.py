# SPDX-License-Identifier: AGPL-3.0-only
import io
import unittest
from unittest.mock import Mock, patch
from routeleap import dnsproxy, features


class Recovery(unittest.TestCase):
    def stub(self, config, row=''):
        files = [io.StringIO("head\n" + row), io.StringIO("head\n"), io.BytesIO(config)]
        with patch.object(dnsproxy.Path, 'open', side_effect=files):
            return dnsproxy._stubs(1000)

    def test_only_expected_stub_can_wait(self):
        with self.assertRaises(dnsproxy.StubPending):
            self.stub(b'nameserver 127.0.0.53\n')
        with self.assertRaises(RuntimeError) as err:
            self.stub(b'nameserver 192.0.2.1\n')
        self.assertNotIsInstance(err.exception, dnsproxy.StubPending)

    def test_unrelated_listener_never_retried(self):
        with self.assertRaisesRegex(RuntimeError, 'separately') as err:
            self.stub(b'nameserver 127.0.0.53\n', '0: 3500007F:0035 0 0A 0 0 0 1000\n')
        self.assertNotIsInstance(err.exception, dnsproxy.StubPending)

    def test_stale_opted_in_probe_replaced_once_after_recovery(self):
        f = features.Features(Mock(), {'check_tunnel': True}, Mock())
        self.addCleanup(f.close)
        f.verified = True
        task = Mock()
        f.job = ('www.cloudflare.com', True, task)
        with patch.object(f, 'request') as request:
            f.link_health(True)
            f.link_health(True)
            self.assertIsNone(f.verified)
            task.cancel.assert_called_once()
            request.assert_not_called()
            f.link_health(False)
            f.link_health(False)
            request.assert_called_once_with("www.cloudflare.com", True)

    def test_reconnect_without_opt_in_stays_local(self):
        f = features.Features(Mock(), {}, Mock())
        self.addCleanup(f.close)
        with patch.object(f, 'request') as request:
            f.link_health(True)
            f.link_health(False)
            request.assert_not_called()
