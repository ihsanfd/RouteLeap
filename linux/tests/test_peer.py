# SPDX-License-Identifier: AGPL-3.0-only
"""Local peer selection and bounded initial fallback. No interface is created."""
import base64
import json
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, call, patch
from routeleap import engine, network, resolver

PEERS = ("1.1.1.1", "1.0.0.1", "9.9.9.9", "8.8.8.8")
KEY = base64.b64encode(b"2" * 32).decode("ascii")


def profile(hostname="peer.routeleap.net"):
    return SimpleNamespace(endpoint_host=hostname, endpoint_port=51820, address="10.2.0.1",
                           _public=b"2" * 32)


class SelectionTests(unittest.TestCase):
    def test_numeric_lan_endpoint_keeps_its_single_address(self):
        with patch.object(engine, "addresses") as lookup:
            self.assertEqual(engine.peer_candidates(profile("192.168.1.8")), ("192.168.1.8",))
            self.assertEqual(engine.peer_candidates(profile("10.2.0.1")), ())
            lookup.assert_not_called()

    def test_only_public_distinct_from_this_hostname(self):
        unsafe = ("0.0.0.0", "10.0.0.8", "127.0.0.1", "169.254.1.1", "203.0.113.1",
                  "192.88.99.1", "192.0.0.9", "100.64.1.1", "198.18.2.1", "224.8.1.1",
                  "240.1.2.3", "192.168.1.1", "172.17.2.2", resolver.BLOCK_PAGE)
        with patch.object(engine.subprocess, "run") as getent, patch.object(resolver, "lookup") as doh:
            getent.return_value.returncode = 0
            getent.return_value.stdout = "".join(f"{a} STREAM\n" for a in unsafe)
            self.assertFalse(engine.peer_candidates(profile()))
            getent.return_value.stdout += "".join(f"{a} STREAM\n{a} DGRAM\n" for a in (*PEERS, "8.8.4.4"))
            self.assertEqual(engine.peer_candidates(profile()), PEERS)
            self.assertEqual(getent.call_args.args[0], ["/usr/bin/getent", "ahostsv4", "peer.routeleap.net"])
            doh.assert_not_called()

    def test_alternates_never_selected_as_site_or_app_route(self):
        net = network.Network(1000, profile(), PEERS[0], alternatives=PEERS[1:])
        net.apps, net.guard = Mock(), Mock()
        net.index, net.link_index = 3, Mock(return_value=3)
        net.apply(set(), {"1.2.3.4"})
        net.apps.start.assert_called_once_with(set(PEERS) | {"1.2.3.4"})
        with self.assertRaises(network.NetworkError):
            net.apply({PEERS[2]}, set())
        with patch.object(engine, "addresses", return_value=[PEERS[1]]), patch.object(engine, "tls_ok") as tls:
            cancelled = Mock()
            cancelled.is_set.return_value = False
            self.assertFalse(engine.observe(dict(target="site.org", mode="auto"),
                                            net.profile, net.endpoints, cancelled))
            tls.assert_not_called()


class RetryTests(unittest.TestCase):
    def setUp(self):
        self.net = network.Network(1000, profile(), PEERS[0], alternatives=PEERS[1:])
        self.net.index = 8
        self.net.link_index = Mock(return_value=8)
        self.run = self.enterContext(patch.object(network, "run"))
        self.route = self.enterContext(patch.object(network, "ip", return_value='[{"dev":"eth0"}]'))
        self.clock = self.enterContext(patch.object(network.time, "monotonic", return_value=100.0))

    def attempt(self, count):
        self.net._initial_retry(0, count)
        self.clock.return_value += 11
        self.net._initial_retry(0, count)

    def test_no_retry_if_idle_or_handshake_ever_seen(self):
        self.attempt(0)
        self.net._initial_retry(123, 10)
        self.attempt(1000)
        self.run.assert_not_called()
        self.route.assert_not_called()

    def test_three_switches_use_same_peer_and_port_only(self):
        for counter, ip in enumerate(PEERS[1:], 1):
            self.run.side_effect = [f"{KEY}\t{self.net.endpoint}:51820\n", f"{KEY}\t0\n", ""]
            self.attempt(counter * 148)
            self.assertEqual(self.net.endpoint, ip)
            self.assertEqual(self.run.call_args, call(network.WG, "set", network.IFACE,
                                                      "peer", KEY, "endpoint", f"{ip}:51820"))
            self.attempt(counter * 148)  # No fresh transmit at the new address.
        self.attempt(2048)
        self.assertEqual(self.run.call_count, 9)
        self.assertEqual(self.net.endpoint, PEERS[-1])

    def test_late_handshake_or_roaming_wins(self):
        self.run.side_effect = [f"{KEY} {PEERS[0]}:51820", f"{KEY} 1720000000"]
        self.attempt(148)
        self.attempt(296)
        self.assertEqual(self.run.call_count, 2)
        self.assertEqual(self.net.endpoint, PEERS[0])

    def test_do_not_overwrite_unexpected_peer(self):
        self.run.side_effect = [f"other {PEERS[0]}:51820", "other 0"]
        self.attempt(148)
        self.assertEqual(self.run.call_count, 2)
        self.assertEqual(self.net.endpoint, PEERS[0])

    def test_never_reenter_tunnel_or_loopback(self):
        self.route.side_effect = [json.dumps([{"dev": dev}]) for dev in ("lo", network.IFACE, None)]
        self.attempt(148)
        self.assertEqual(self.route.call_count, 3)
        self.run.assert_not_called()
