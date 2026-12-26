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


class RecoveryTests(unittest.TestCase):
    def setUp(self):
        self.addCleanup(resolver.configure, False, [], [])
        self.now = self.enterContext(patch.object(resolver, "_now", return_value=10))
        self.post = self.enterContext(patch.object(resolver, "_post"))
        self.post.side_effect = lambda ip, wire, deadline: (reply(wire, "1.2.3.4"), 1)
        self.proxy = dnsproxy.DNSProxy(1000)
        self.addCleanup(self.proxy.close)

    def ask(self, host, address=None, signed=False):
        req = dns.message.make_query(host, "A")
        upstream = dns.message.make_response(req)
        if address:
            upstream.answer.append(dns.rrset.from_text(host + ".", 60, "IN", "A", address))
        else:
            upstream.set_rcode(dns.rcode.NXDOMAIN)
        if signed:
            upstream.flags |= dns.flags.AD
        with patch.object(dnsproxy, "_upstream", return_value=upstream.to_wire()):
            raw = self.proxy._resolve("127.0.0.53", req.to_wire(), False)
        return dns.message.from_wire(raw)

    def test_no_generic_nxdomain_or_local_disclosure(self):
        from routeleap.filters import Filters
        resolver.configure(False, RULES, [])
        self.assertEqual(self.ask(HOST).rcode(), dns.rcode.NXDOMAIN)
        filters = Filters(ads=True, custom="blocked.org")
        names = ["blocked.org", "ads.doubleclick.net", "mail.gov.tr", "a.local", "direct." + HOST]
        with patch("routeleap.discovery._suffixes", return_value=frozenset()):
            resolver.configure(False, RULES, [HOST], recover=True, filters=filters, known=names)
        for name in names + ["not-a-known-site.org", "intranet." + HOST]:
            self.assertEqual(self.ask(name).rcode(), dns.rcode.NXDOMAIN)
        for addr in ("127.0.0.1", "0.0.0.0", "10.0.0.1", "1.1.1.1"):
            self.assertEqual(self.ask(HOST, addr).answer[0][0].address, addr)
        self.assertEqual(self.ask(HOST, signed=True).rcode(), dns.rcode.NXDOMAIN)
        self.post.assert_not_called()

    def test_opted_in_failure_only_and_forget(self):
        resolver.configure(False, RULES, [], recover=True, known=["saved.org"])
        self.assertIsNone(resolver.lookup("smart.org"))
        self.post.assert_not_called()
        for host, bad in ((HOST, None), ("smart.org", resolver.BLOCK_PAGE), ("saved.org", None)):
            self.assertEqual(self.ask(host, bad).answer[0][0].address, "1.2.3.4")
            self.assertEqual(resolver.recover_addresses(host, []), ["1.2.3.4"])
        self.assertEqual(self.post.call_count, 3)
        resolver.forget("saved.org")
        self.assertEqual(self.ask("saved.org").rcode(), dns.rcode.NXDOMAIN)
        self.assertEqual(self.post.call_count, 3)
        # A restored system answer takes precedence over cached recovery.
        self.assertEqual(self.ask(HOST, "8.8.8.8").answer[0][0].address, "8.8.8.8")

    def test_outage_keeps_original_and_backoff(self):
        names = [f"saved{i}.org" for i in range(10)]
        resolver.configure(False, RULES, [], recover=True, known=names)
        self.post.side_effect = TimeoutError()
        for name in names:
            self.assertEqual(self.ask(name).rcode(), dns.rcode.NXDOMAIN)
        self.assertEqual(self.post.call_count, 4 * len(resolver.IPS))
        self.now.return_value += 3
        self.ask(names[0])
        self.assertEqual(self.post.call_count, 4 * len(resolver.IPS))


class PreferIPv4Tests(unittest.TestCase):
    def setUp(self):
        self.addCleanup(resolver.configure, False, [], [])
        self.now = self.enterContext(patch.object(resolver, "_now", return_value=10))
        self.post = self.enterContext(patch.object(resolver, "_post"))
        self.proxy = dnsproxy.DNSProxy(1000)
        self.addCleanup(self.proxy.close)

    def ask(self, name, typ, data, secure=False):
        req = dns.message.make_query(name, typ, want_dnssec=secure)
        resp = dns.message.make_response(req)
        resp.answer.append(dns.rrset.from_text(name + ".", 30, "IN", typ, data))
        with patch.object(dnsproxy, "_upstream", return_value=resp.to_wire()):
            raw = self.proxy._resolve("127.0.0.53", req.to_wire(), False)
        final = dns.message.from_wire(raw)
        self.assertTrue(req.is_response(final))
        return final

    def test_ipv4_evidence_required_and_expires(self):
        addr = "2606:4700:4700::1111"
        resolver.configure(False, RULES, [], prefer_ipv4=True)
        self.assertTrue(self.ask(HOST, "AAAA", addr).answer)
        self.ask(HOST, "A", "1.2.3.4")
        r = self.ask(HOST, "AAAA", addr)
        self.assertFalse(r.answer)
        self.assertEqual(r.rcode(), dns.rcode.NOERROR)
        self.assertTrue(self.ask(HOST, "AAAA", addr, secure=True).answer)
        self.assertTrue(self.ask(HOST, "AAAA", "fd00::1").answer)
        for domain in ("direct." + HOST, "unrelated.org", "mail.gov.tr"):
            self.ask(domain, "A", "1.2.3.4")
            self.assertTrue(self.ask(domain, "AAAA", addr).answer)
        self.now.return_value += 30
        self.assertTrue(self.ask(HOST, "AAAA", addr).answer)
        self.post.assert_not_called()

    def test_only_optional_same_name_ipv6hint_is_removed(self):
        resolver.configure(False, RULES, [], prefer_ipv4=True)
        self.ask(HOST, "A", "1.2.3.4")
        for typ in ("SVCB", "HTTPS"):
            hints = "alpn=h2 ipv6hint=2606:4700:4700::1111 ipv4hint=1.2.3.4"
            now = self.ask(HOST, typ, "1 . " + hints)
            self.assertEqual(set(now.answer[0][0].params), {1, 4})
            for prefix in ("1 . mandatory=ipv6hint ", "1 other.org. "):
                kept = self.ask(HOST, typ, prefix + hints)
                self.assertIn(6, kept.answer[0][0].params)
        self.post.assert_not_called()


class RecoveryControlTests(unittest.TestCase):
    def test_enabling_requires_affirmative_consent(self):
        from unittest.mock import Mock
        from routeleap import controls, preferences
        self.assertFalse(preferences.defaults()["recover"])
        self.assertFalse(preferences.defaults()["prefer_ipv4"])
        panel = Mock()
        dialog = controls.W.QMessageBox
        with patch.object(dialog, "question", return_value=dialog.Cancel) as prompt:
            controls.Controls.preference(panel, panel.recover_dns, "recover", True)
            self.assertEqual(prompt.call_args.args[-1], dialog.Cancel)
            panel.save.assert_not_called()
            panel.recover_dns.setChecked.assert_called_once_with(False)
            prompt.return_value = dialog.Yes
            controls.Controls.preference(panel, panel.recover_dns, "recover", True)
            panel.save.assert_called_once_with(recover=True)

    def test_getent_missing_and_block_page_recovery(self):
        self.addCleanup(resolver.configure, False, [], [])
        resolver.configure(False, RULES, [], recover=True)
        with patch.object(engine.subprocess, "run") as getent, patch.object(resolver, "_post") as post:
            post.side_effect = lambda ip, wire, deadline: (reply(wire, "1.2.3.4"), 0)
            getent.return_value.returncode = 2
            self.assertEqual(engine.addresses(HOST), ["1.2.3.4"])
            self.assertEqual(engine.addresses("untouched.org"), [])
            getent.return_value.returncode = 0
            getent.return_value.stdout = resolver.BLOCK_PAGE + " STREAM\n"
            self.assertEqual(engine.addresses("smart.org"), ["1.2.3.4"])
            self.assertEqual(post.call_count, 2)
