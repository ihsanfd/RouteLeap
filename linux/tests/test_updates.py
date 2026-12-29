# SPDX-License-Identifier: AGPL-3.0-only
"""Release metadata and request policy tests, without outbound connections."""
import json
import unittest

from unittest.mock import patch

from routeleap import updates


def release(tag, **fields):
    return dict({'tag_name': tag, 'draft': False, 'html_url': updates.RELEASES + tag,
                 'prerelease': '-preview.' in tag}, **fields)


def check(*rows):
    return updates.newer(json.dumps(rows).encode())


class ReleaseTest(unittest.TestCase):
    def test_preview_upgrade_and_current_install(self):
        old = 'linux-v0.3.8-preview.1'
        rows = [release('v0.4.0'), release(old), release(updates.CURRENT)]
        self.assertIsNone(check(*rows))
        candidate = updates.CURRENT
        with patch.object(updates, 'CURRENT', old):
            self.assertEqual(check(*rows), candidate)
            self.assertIsNone(updates.newer(json.dumps(rows).encode(), previews=False))

    @patch.object(updates, 'CURRENT', 'linux-v0.3.6-preview.1')
    def test_numeric_order_and_platform(self):
        self.assertEqual(check(release('v1.0.0'), release('linux-v0.3.6-preview.2'),
                               release('linux-v0.3.6-preview.10'), release('linux-v9.9.9', draft=True)),
                         'linux-v0.3.6-preview.10')
        self.assertEqual(check(release('linux-v0.3.6-preview.9'), release('linux-v0.3.6')),
                         'linux-v0.3.6')
        self.assertIsNone(check(release(updates.CURRENT), release('linux-v0.1.0-preview.4'), release('v0.3.6')))

    def test_no_linux_release_is_not_up_to_date(self):
        for blob in (b'[]', b'{}', b'{', b'null', b' ' * (updates.MAX_BYTES + 1)):
            with self.assertRaises(ValueError):
                updates.newer(blob)
        with self.assertRaises(ValueError):
            check(release('v1.1.0'), release('linux-v1.0.0-preview.1', prerelease=False),
                  release('linux-v0.3.6', html_url='https://other.example/'))

    def test_constructs_only_canonical_release_links(self):
        for tag in ('linux-v1.0.0/../../file', 'linux-v1.2.3%20', 'linux-v01.0.0',
                    'linux-v1.0.0-preview.0', 'Linux-v1.0.0', 'linux-v1.0.0.exe', 'v1.0.0', None):
            with self.assertRaises(ValueError):
                updates.page(tag)
        self.assertEqual(updates.page('linux-v1.0.0'),
                         'https://github.com/ihsanfd/RouteLeap/releases/tag/linux-v1.0.0')

    def test_no_auth_cookies_or_redirects(self):
        req = updates.request()
        self.assertEqual(req.url().toString(),
                         'https://api.github.com/repos/ihsanfd/RouteLeap/releases?per_page=100')
        self.assertEqual({bytes(k).lower() for k in req.rawHeaderList()}, {b'user-agent', b'accept'})
        self.assertEqual(req.attribute(req.RedirectPolicyAttribute), req.ManualRedirectPolicy)
        for attr in (req.CookieLoadControlAttribute, req.CookieSaveControlAttribute,
                     req.AuthenticationReuseAttribute):
            self.assertEqual(req.attribute(attr), req.Manual)


class _Reply(updates.C.QObject):
    readyRead = updates.C.pyqtSignal()
    finished = updates.C.pyqtSignal()

    def __init__(self, body, code):
        super().__init__()
        self.body = body
        self.code = code
        self.aborted = False

    def setReadBufferSize(self, limit):
        self.limit = limit

    def bytesAvailable(self):
        return len(self.body)

    def readAll(self):
        return self.body

    def attribute(self, key):
        return self.code

    def error(self):
        return 1 if self.aborted else 0

    def abort(self):
        self.aborted = True
        self.finished.emit()


class NetworkTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        from PyQt5.QtWidgets import QApplication
        import os
        os.environ.setdefault('QT_QPA_PLATFORM', 'offscreen')
        cls.app = QApplication.instance() or QApplication([])

    def test_queued_completion_errors_limits_and_timeout(self):
        from unittest.mock import patch, Mock
        payload = json.dumps([release('linux-v1.0.0')]).encode()
        for body, code, expected in (
                (payload, 200, (True, 'linux-v1.0.0')),
                (payload, 302, (False, None)),
                (payload, 429, (False, None)),
                (b'{}', 200, (False, None)),
                (b' ' * (updates.MAX_BYTES + 1), 200, (False, None)),
                (payload, None, (False, None))):
            with self.subTest(code=code, length=len(body)), patch.object(
                    updates.N, 'QNetworkAccessManager') as mocked:
                reply = _Reply(body, code)
                mocked.return_value.get.return_value = reply
                callback = Mock()
                handle = updates.start(self.app, callback)
                callback.assert_not_called()
                self.assertIs(handle, reply)
                reply.readyRead.emit()
                timer = reply.findChild(updates.C.QTimer)
                self.assertEqual(timer.interval(), 12000)
                if code is None:
                    timer.timeout.emit()
                elif not reply.aborted:
                    reply.finished.emit()
                self.assertFalse(timer.isActive())
                callback.assert_called_once_with(*expected)


class ScheduleTest(unittest.TestCase):
    def test_opt_in_twelve_hours(self):
        now = 100000
        for invalid in (None, 'yes', 1, False):
            self.assertFalse(updates.due(dict(auto_check=invalid), now))
        self.assertTrue(updates.due(dict(auto_check=True), now))
        self.assertTrue(updates.due(dict(auto_check=True, last_check=now - 43200), now))
        self.assertFalse(updates.due(dict(auto_check=True, last_check=now - 43199), now))
        self.assertTrue(updates.due(dict(auto_check=True, last_check=now + 12), now))

    def test_stable_only_ignores_higher_previews(self):
        preview = release('linux-v12.0.0-preview.1')
        stable = release('linux-v1.2.3')
        blob = json.dumps([preview, stable]).encode()
        self.assertEqual(updates.newer(blob), 'linux-v12.0.0-preview.1')
        self.assertEqual(updates.newer(blob, previews=False), 'linux-v1.2.3')
        self.assertIsNone(updates.newer(json.dumps([preview]).encode(), previews=False))
        with self.assertRaises(ValueError):
            updates.newer(b'[]', previews=False)
