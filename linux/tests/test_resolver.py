# SPDX-License-Identifier: AGPL-3.0-only
"""In-memory DoH: never contact a DNS service or change the test machine."""
import ssl
import unittest
from unittest.mock import patch
import dns.message
import dns.rrset
from routeleap import dnsproxy, engine, resolver


HOST = "selected.routeleap.net"
RULES = [{"mode": "tunnel", "target": HOST}, {"mode": "auto", "target": "smart.org"},
         {"mode": "direct", "target": "direct." + HOST}]


def reply(wire, *addresses, ttl=55):
    request = dns.message.from_wire(wire)
    response = dns.message.make_response(request)
    response.answer.append(dns.rrset.from_text(request.question[0].name, ttl, "IN", "A", *addresses))
    return response.to_wire()


class ResolverTests(unittest.TestCase):
    def setUp(self):
        self.addCleanup(resolver.configure, False, [], [])
        self.now = self.enterContext(patch.object(resolver, "_now", return_value=10))
        self.post = self.enterContext(patch.object(resolver, "_post"))
        self.post.side_effect = lambda ip, wire, deadline: (reply(wire, "1.2.3.4"), 5)
        resolver.configure(True, RULES, [])

    def test_scoped_only(self):
        for name in ("other.org", "router.local", "127.0.0.1", "direct." + HOST, "outside." + HOST):
            self.assertIsNone(resolver.lookup(name))
        self.post.assert_not_called()
        with patch("routeleap.discovery._suffixes", return_value=frozenset()):
            resolver.configure(True, RULES + [{"mode": "auto", "target": "api.gov.tr"}], [HOST])
        for name in ("direct." + HOST, "a.direct." + HOST, "not" + HOST, "api.gov.tr"):
            self.assertIsNone(resolver.lookup(name))
        self.post.assert_not_called()
        for name in (HOST, "smart.org", "child." + HOST):
            self.assertEqual(resolver.lookup(name), (("1.2.3.4",), 50))
        resolver.configure(False, RULES, [])
        self.assertIsNone(resolver.lookup(HOST))
        self.assertEqual(self.post.call_count, 3)

    def test_client_and_policy_agree_without_forwarding_edns(self):
        proxy = dnsproxy.DNSProxy(1000)
        self.addCleanup(proxy.close)
        q = dns.message.make_query(HOST.upper(), "A", use_edns=True, want_dnssec=True)
        with patch.object(dnsproxy, "_upstream") as stub, patch.object(engine.subprocess, "run") as getent:
            response = dns.message.from_wire(proxy._resolve("127.0.0.53", q.to_wire(), False))
            self.assertTrue(q.is_response(response))
            self.assertEqual(response.answer[0].ttl, 50)
            self.assertEqual(response.answer[0][0].address, "1.2.3.4")
            self.assertFalse(response.flags & dns.flags.AD)
            self.assertEqual(engine.addresses(HOST), ["1.2.3.4"])
            stub.assert_not_called()
            getent.assert_not_called()
        self.post.assert_called_once()
        upstream = dns.message.from_wire(self.post.call_args.args[1])
        self.assertEqual(upstream.edns, -1)
        self.assertFalse(upstream.additional)
        self.assertEqual(upstream.question[0].name.to_text(), HOST + ".")
        self.now.return_value += 20
        self.assertEqual(resolver.lookup(HOST)[1], 30)
        self.now.return_value += 30
        self.assertEqual(resolver.lookup(HOST)[1], 50)
        self.assertEqual(self.post.call_count, 2)

    def test_invalid_answers_and_changed_policy(self):
        for ip in ("127.0.0.1", "10.0.0.1", "224.2.2.1", "192.0.2.1"):
            resolver.configure(True, RULES, [])
            self.post.side_effect = lambda address, wire, deadline: (reply(wire, ip, "1.2.3.4"), 0)
            self.assertIsNone(resolver.lookup(HOST))
        def changed(ip, wire, deadline):
            resolver.configure(False, [], [])
            return reply(wire, "1.2.3.4"), 0
        resolver.configure(True, RULES, [])
        self.post.side_effect = changed
        self.assertIsNone(resolver.lookup(HOST))
        self.assertIsNone(resolver.expires(HOST))

    def test_no_dns_leak_for_blocked_name_or_non_a_types(self):
        proxy = dnsproxy.DNSProxy(1000, custom=HOST)
        self.addCleanup(proxy.close)
        req = dns.message.make_query(HOST, "A")
        blocked = dns.message.from_wire(proxy._resolve("127.0.0.53", req.to_wire(), False))
        self.assertEqual(blocked.rcode(), dns.rcode.NXDOMAIN)
        proxy.update(False, False, "")
        req = dns.message.make_query(HOST, "AAAA")
        original = dns.message.make_response(req).to_wire()
        with patch.object(dnsproxy, "_upstream", return_value=original):
            self.assertEqual(proxy._resolve("127.0.0.53", req.to_wire(), True), original)
        self.post.assert_not_called()

    def test_outage_uses_system_resolver_for_both_consumers(self):
        self.post.side_effect = ssl.SSLError()
        proxy = dnsproxy.DNSProxy(1000)
        self.addCleanup(proxy.close)
        req = dns.message.make_query(HOST, "A").to_wire()
        original = reply(req, "9.8.7.6")
        with patch.object(dnsproxy, "_upstream", return_value=original):
            self.assertEqual(proxy._resolve("127.0.0.53", req, False), original)
        with patch.object(engine.subprocess, "run") as getent:
            getent.return_value.returncode = 0
            getent.return_value.stdout = "9.8.7.6 STREAM"
            self.assertEqual(engine.addresses(HOST), ["9.8.7.6"])
        self.assertEqual([call.args[0] for call in self.post.call_args_list], list(resolver.IPS))


class HttpTransportTests(unittest.TestCase):
    def test_verified_literal_only_and_reject_redirect(self):
        from io import BytesIO
        from unittest.mock import MagicMock
        conn = MagicMock()
        tls = MagicMock()
        context = MagicMock()
        context.wrap_socket.return_value.__enter__.return_value = tls
        with patch.object(resolver.socket, "socket", return_value=conn), patch.object(
                resolver, "_context", return_value=context):
            tls.makefile.return_value = BytesIO(b"HTTP/1.1 200 OK\r\nConnection: close\r\n"
                b"Content-Type: application/dns-message\r\nAge: 2\r\nContent-Length: 12\r\n\r\n123456789abc")
            result = resolver._post("1.1.1.1", b"test", resolver._now() + 2)
            self.assertEqual(result, (b"123456789abc", 2))
            sock = conn.__enter__.return_value
            sock.connect.assert_called_once_with(("1.1.1.1", 443))
            context.wrap_socket.assert_called_once_with(sock, server_hostname="cloudflare-dns.com")
            self.assertIn(b"POST /dns-query HTTP/1.1", tls.sendall.call_args_list[0].args[0])
            tls.makefile.return_value = BytesIO(b"HTTP/1.1 301 Moved\r\nLocation: https://else.org/\r\n\r\n")
            with self.assertRaises(ValueError):
                resolver._post("1.1.1.1", b"test", resolver._now() + 2)
            self.assertEqual(sock.connect.call_count, 2)
