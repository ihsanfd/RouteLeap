# SPDX-License-Identifier: AGPL-3.0-only
"""Dual-stack policy checks without modifying host routes or resolving names."""
import json
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

import dns.message
import dns.rrset

from routeleap import guardian, ipv6, network

HOST = "dual.routeleap.net"
FIRST = "2606:4700:4700::1111"
SECOND = "2606:4700:4700::1112"


class IPv6Tests(unittest.TestCase):
    def test_global_unicast_only(self):
        self.assertTrue(ipv6.public(FIRST))
        for value in ("192.0.2.1", "::", "::1", "::ffff:1.1.1.1", "fd00::3",
                      "fe80::1", "ff05::1", "64:ff9b::1", "2001::1", "2001:1ff::1",
                      "2001:db8::1", "2002::1", "3fff::1", FIRST + "%lo", None):
            self.assertFalse(ipv6.public(value), value)

    def test_local_resolver_deduplicates_and_rejects_unsafe_answers(self):
        with patch.object(ipv6.subprocess, "run") as getent:
            self.assertFalse(ipv6.addresses("--bad.host"))
            getent.assert_not_called()
            reply = getent.return_value
            reply.returncode = 0
            reply.stdout = f"{FIRST} STREAM\n{FIRST} DGRAM\n::ffff:8.8.8.8 STREAM\n"
            self.assertEqual(ipv6.addresses(HOST), [FIRST])
            self.assertEqual(getent.call_args.args[0], ["/usr/bin/getent", "ahostsv6", HOST])
            reply.stdout += "fc00::1 STREAM\n"
            self.assertFalse(ipv6.addresses(HOST))
            reply.stdout = "".join(f"2606:4700:4700::{n} DGRAM\n" for n in range(17))
            self.assertFalse(ipv6.addresses(HOST))

    def test_aaaa_requires_a_complete_public_chain_without_glue(self):
        q = dns.message.make_query(HOST, "AAAA")
        resp = dns.message.make_response(q)
        cname = "edge.routeleap.net."
        resp.answer.append(dns.rrset.from_text(HOST + ".", 20, "IN", "CNAME", cname))
        addr = dns.rrset.from_text(cname, 150, "IN", "AAAA", FIRST)
        resp.additional.append(addr)
        self.assertIsNone(ipv6.observation(q.question[0], resp))
        resp.answer.append(addr)
        self.assertEqual(ipv6.observation(q.question[0], resp), (HOST, (FIRST,), 20))
        resp.answer[1] = dns.rrset.from_text(cname, 150, "IN", "AAAA", FIRST, "fd00::1")
        self.assertIsNone(ipv6.observation(q.question[0], resp))
        resp.answer[1] = dns.rrset.from_text(cname, 0, "IN", "AAAA", FIRST)
        self.assertIsNone(ipv6.observation(q.question[0], resp))

    def test_route_selection_and_removal_are_family_scoped(self):
        p = SimpleNamespace(address="10.77.0.1", address6="fd84:77:88::1")
        net = network.Network(1000, p, "198.51.100.1")
        net.game, net.index, net.link_index = False, 3, Mock(return_value=3)
        with patch.object(network, "ip") as ip4, patch.object(
                network, "ip6", return_value='[{"dev":"rlwg0"}]') as ip6:
            net.apply({FIRST}, set())
            ip6.assert_any_call("route", "add", "table", network.SITES, FIRST + "/128", "dev",
                                network.IFACE, "src", p.address6)
            net.apply(set(), set())
            ip6.assert_called_with("route", "del", "table", network.SITES, FIRST + "/128", "dev",
                                   network.IFACE)
            ip4.assert_not_called()
            net.profile.address6 = None
            with self.assertRaises(network.NetworkError):
                net.apply({FIRST}, set())

    def test_dual_stack_receipt_rejects_foreign_ipv6_rules_before_any_deletion(self):
        g = guardian
        uid = 1000
        v4 = [dict(priority=int(row[1]), table=row[-1]) for row in g.policy(uid, False)]
        v6 = [dict(r, extra="ipv6") for r in v4]
        expected = {"nftables": [{"table": {"family": "inet", "name": "rla_1000", "handle": 8}}]}
        with tempfile.TemporaryDirectory() as tmp, tempfile.TemporaryFile() as lock, patch.object(
                g, "_receipt", return_value=Path(tmp) / "receipt"), patch.object(
                    g.Session, "identify"), patch.object(g, "_lock"), patch.object(
                        g, "ip", return_value=json.dumps(v4)) as ip4, patch.object(
                            g, "ip6", return_value=json.dumps(v6)) as ip6, patch.object(
                                g, "run", return_value=json.dumps(expected)) as nft:
            fd = lock.fileno()
            session = g.Session(fd, 99, "routeleap-" + "a" * 32, uid, False, True)
            with self.assertRaises(ValueError):
                session.track("apps", "ip rla_1000")
            session.track("apps", "inet rla_1000")
            g._record(session)
            receipt = json.loads(g._receipt().read_text())
            self.assertEqual(receipt["rules6"], v6)
            self.assertEqual(receipt["version"], 2)
            ip6.return_value = json.dumps([dict(v6[0], src="other"), *v6[1:]])
            with self.assertRaises(ValueError):
                g.Session.restore(fd, uid, receipt)
            self.assertFalse(any("del" in c.args for tool in (ip4, ip6) for c in tool.call_args_list))
            ip6.return_value = json.dumps(v6)
            restored = g.Session.restore(fd, uid, receipt)
            # Emulate the kernel making successful deletes visible to readback.
            def route(rows):
                def answer(*args):
                    if args[:2] == ("rule", "del"):
                        rows[:] = [row for row in rows if row["priority"] != int(args[3])]
                    return json.dumps(rows)
                return answer
            ip4.side_effect = route(list(v4))
            ip6.side_effect = route(list(v6))
            nft.side_effect = lambda *args: json.dumps({"nftables": []} if "tables" in args else expected)
            restored.cleanup(manual=True)
            nft.assert_any_call(g.NFT, "delete", "table", "inet", "handle", "8")
            for row in g.policy(uid, False):
                ip4.assert_any_call("rule", "del", *row)
                ip6.assert_any_call("rule", "del", *row)
