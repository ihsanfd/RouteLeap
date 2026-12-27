# SPDX-License-Identifier: AGPL-3.0-only
"""Synthetic enrollment records only. No external connection or real registration."""
import base64
import contextlib
import io
import json
import socket
import ssl
import unittest
from unittest.mock import Mock, patch

from routeleap import enroll
from routeleap.profile import parse_profile

PRIVATE, PUBLIC, SERVER = [base64.b64encode(bytes([n]) * 32).decode() for n in (1, 2, 3)]
TOKEN, ID = "fixture-token-not-real", "fixture-device"
HOST = "engage.cloudflareclient.com"


def config(endpoint=None):
    return dict(key=PUBLIC, id=ID, token=TOKEN, enabled=True, tunnel_type="wireguard",
                config=dict(interface=dict(addresses=dict(v4="172.16.0.2/32")), peers=[
                    dict(public_key=SERVER, endpoint=endpoint if endpoint is not None
                         else {"host": HOST + ":2408"})]))


def reply(value, status=200):
    conn = Mock()
    response = conn.getresponse.return_value
    response.status = status
    response.length = 0
    response.read1.side_effect = [value if isinstance(value, bytes) else json.dumps(value).encode(), b""]
    return conn


class TestEnrollment(unittest.TestCase):
    def setUp(self):
        def mock(target, name, **kwargs):
            scope = patch.object(target, name, **kwargs)
            self.addCleanup(scope.stop)
            return scope.start()

        self.pair = mock(enroll, "_pair", return_value=(PRIVATE, PUBLIC))
        self.connect = mock(enroll.http.client, "HTTPSConnection")
        self.dns = mock(socket, "getaddrinfo", side_effect=AssertionError("Unexpected DNS"))
        self.sock = mock(socket.socket, "connect", side_effect=AssertionError("Unexpected socket"))

    def tearDown(self):
        self.dns.assert_not_called()
        self.sock.assert_not_called()

    def reject(self):
        out = io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(out):
            with self.assertRaises(ValueError) as caught:
                enroll.register(accepted=True)
        self.assertEqual(str(caught.exception), "WARP registration unavailable or response incompatible.")
        self.assertTrue(caught.exception.__suppress_context__)
        self.assertEqual(out.getvalue(), "")

    def test_consent_requires_boolean_true_before_key_generation(self):
        for value in (False, 1, "true", None, []):
            with self.assertRaises(ValueError):
                enroll.register(accepted=value)
        with self.assertRaises(ValueError):
            enroll.register()
        self.pair.assert_not_called()
        self.connect.assert_not_called()

    def test_verified_tls_post_and_only_canonical_profile_fields(self):
        conn = reply(config(), 201)
        self.connect.return_value = conn
        result = enroll.register(accepted=True)
        self.connect.assert_called_once()
        args, kwargs = self.connect.call_args
        self.assertEqual(args, ("api.cloudflareclient.com",))
        self.assertTrue(0 < kwargs["timeout"] <= 6)
        ctx = kwargs["context"]
        self.assertEqual(ctx.verify_mode, ssl.CERT_REQUIRED)
        self.assertTrue(ctx.check_hostname)
        method, path, raw, headers = conn.request.call_args.args
        self.assertEqual((method, path), ("POST", "/v0a5641/reg"))
        self.assertNotIn("Authorization", headers)
        self.assertNotIn("Cookie", headers)
        self.assertEqual(headers["User-Agent"], "RouteLeap-Linux")
        body = json.loads(raw)
        self.assertRegex(body.pop("tos"), r"^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{3}Z$")
        self.assertEqual(body, dict(key=PUBLIC, key_type="curve25519", tunnel_type="wireguard",
                                    model="Linux PC", locale="en_US", fcm_token="",
                                    install_id="", serial_number=""))
        self.assertNotIn(PRIVATE, raw)
        self.assertEqual(conn.getresponse.return_value.read1.call_args_list[0].args, (65537,))
        conn.close.assert_called_once()
        for sensitive in (TOKEN, ID, PUBLIC):
            self.assertNotIn(sensitive, result)
        profile = parse_profile(result)
        self.assertEqual((profile.endpoint_host, profile.endpoint_port), (HOST, 2408))
        self.assertEqual((profile.address, profile.mtu), ("172.16.0.2", 1280))
        self.assertEqual(tuple(map(str, profile.allowed)), ("0.0.0.0/0",))
        self.assertIn("PersistentKeepalive = 25", profile.config("1.1.1.1"))
        self.assertNotIn(PRIVATE, repr(profile))

    def test_one_authorized_details_request_same_host_and_id(self):
        post = reply(dict(id=ID, token=TOKEN))
        get = reply(config())
        self.connect.side_effect = [post, get]
        text = enroll.register(accepted=True)
        self.assertNotIn(TOKEN, text)
        self.assertEqual(self.connect.call_count, 2)
        for call in self.connect.call_args_list:
            self.assertEqual(call.args, ("api.cloudflareclient.com",))
        method, path, raw, headers = get.request.call_args.args
        self.assertEqual((method, path, raw), ("GET", "/v0a5641/reg/" + ID, None))
        self.assertEqual(headers["Authorization"], "Bearer " + TOKEN)
        self.assertNotIn("Cookie", headers)
        post.close.assert_called_once()
        get.close.assert_called_once()

    def test_path_header_injection_and_device_mismatch(self):
        for bad in ("", "../other", "a\r\nBearer secret", "with space", "x" * 129, 123):
            for field in ("id", "token"):
                obj = dict(id=ID, token=TOKEN)
                obj[field] = bad
                self.connect.reset_mock()
                self.connect.return_value = reply(obj)
                self.reject()
                self.connect.assert_called_once()
        self.connect.side_effect = [reply(dict(id=ID, token=TOKEN)), reply(dict(config(), id="other"))]
        self.reject()

    def test_no_redirect_auth_retry_or_post_replay(self):
        for status in (301, 302, 307, 308, 401, 429, 500):
            conn = reply(config(), status)
            self.connect.reset_mock()
            self.connect.return_value = conn
            self.reject()
            self.connect.assert_called_once()
            conn.request.assert_called_once()
            conn.getresponse.return_value.read1.assert_not_called()
            conn.close.assert_called_once()
        failed = reply(config())
        failed.request.side_effect = TimeoutError(TOKEN + PRIVATE)
        self.connect.reset_mock()
        self.connect.return_value = failed
        self.reject()
        failed.close.assert_called_once()
        self.connect.assert_called_once()

    def test_dual_stack_profile_from_provider(self):
        item = config()
        addresses = item["config"]["interface"]["addresses"]
        addresses["v6"] = "2606:4700::1234/128"
        self.connect.return_value = reply(item)
        self.assertEqual(parse_profile(enroll.register(accepted=True)).address6, "2606:4700::1234")
        for invalid in ("::1", "fe80::1%eth0", "2001:db8::1", "2606:4700::1/64", "2606::1\nDNS=8.8.8.8"):
            addresses["v6"] = invalid
            self.connect.return_value = reply(item)
            self.reject()

    def test_bad_shape_bad_keys_body_and_private_endpoint(self):
        duplicate = b'{"enabled":false,' + json.dumps(config()).encode()[1:]
        oversized = json.dumps(config()).encode() + b" " * 65536
        for value in (b"{", oversized, duplicate, [],
                      {}, dict(config(), enabled=False), dict(config(), enabled="false"),
                      dict(config(), key=SERVER), dict(config(), tunnel_type="masque")):
            self.connect.return_value = reply(value)
            self.reject()
        for key in ("short", PUBLIC, PRIVATE, "A" * 43 + "="):
            item = config()
            item["config"]["peers"][0]["public_key"] = key
            self.connect.return_value = reply(item)
            self.reject()
        for ip in ("169.254.0.1", "127.0.0.1", "0.0.0.0", "224.0.0.1", "10.2.0.1/24"):
            item = config()
            item["config"]["interface"]["addresses"]["v4"] = ip
            self.connect.return_value = reply(item)
            self.reject()

    def test_endpoint_policy_and_permitted_port_fallback(self):
        for endpoint in ({"host": HOST + ".invalid:2408"}, {"host": "evilcloudflareclient.com:2408"},
                         {"host": HOST + ":443"}, {"host": "a\n.up.cloudflareclient.com:2408"},
                         {"v4": "10.0.0.1:2408"}, {"v4": "127.0.0.1"},
                         {"v4": "224.0.0.1"}, {"v4": "1.1.1.1:22"},
                         {"v4": "1.1.1.1:bad", "ports": [2408]},
                         {"v4": "1.1.1.1:70000", "ports": [51820]}):
            self.connect.return_value = reply(config(endpoint))
            self.reject()
        for endpoint, port in (({"v4": "1.1.1.1"}, 2408),
                               ({"v4": "1.1.1.1:0"}, 2408),
                               ({"v4": "1.1.1.1:443", "ports": [443, 51820]}, 51820)):
            self.connect.return_value = reply(config(endpoint))
            profile = parse_profile(enroll.register(accepted=True))
            self.assertEqual((profile.endpoint_host, profile.endpoint_port), ("1.1.1.1", port))

    def test_bounded_chunks_errors_and_transport_redaction(self):
        raw = json.dumps(config()).encode()
        conn = reply({})
        self.connect.return_value = conn
        response = conn.getresponse.return_value
        response.read1.side_effect = [raw[:8], raw[8:], b""]
        self.assertEqual(parse_profile(enroll.register(accepted=True)).endpoint_host, HOST)
        self.assertEqual(response.read1.call_args_list[1].args, (65529,))
        response.read1.side_effect = [raw, b""]
        response.length = 1
        self.reject()
        for status in (403, 429, 500):
            self.connect.return_value = reply({"token": TOKEN}, status)
            with self.assertRaises(enroll.RegistrationError) as err:
                enroll.register(accepted=True)
            self.assertEqual((err.exception.kind, err.exception.status), ("http", status))
            self.assertNotIn(TOKEN, str(err.exception))
        self.connect.side_effect = OSError(TOKEN)
        with self.assertRaises(enroll.RegistrationError) as err:
            enroll.register(accepted=True)
        self.assertEqual(err.exception.kind, "network")
        self.assertNotIn(TOKEN, str(err.exception))

    def test_alternate_endpoint_only_from_same_peer(self):
        for host in (None, "x..cloudflareclient.com:2408", "bad.invalid:51820"):
            self.connect.return_value = reply(config(dict(host=host, v4="1.1.1.1:51820")))
            profile = parse_profile(enroll.register(accepted=True))
            self.assertEqual((profile.endpoint_host, profile.endpoint_port), ("1.1.1.1", 51820))
        self.connect.return_value = reply(config(dict(host=None, v4="127.0.0.1:2408")))
        self.reject()

    def test_expired_deadline_and_local_failure_prevent_transmission(self):
        with patch.object(enroll.time, "monotonic", side_effect=[0, 16]):
            self.reject()
        self.pair.return_value = (PRIVATE, PRIVATE)
        self.reject()
        self.pair.side_effect = OSError(PRIVATE)
        self.reject()
        self.connect.assert_not_called()


if __name__ == "__main__":
    unittest.main()
