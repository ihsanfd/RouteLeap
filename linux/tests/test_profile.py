# SPDX-License-Identifier: AGPL-3.0-only
"""Parser fixtures are synthetic byte sequences, never real credentials."""
import base64
import ipaddress
import unittest

from routeleap.profile import MAX_PROFILE_BYTES, parse_profile


PRIVATE = base64.b64encode(b"1" * 32).decode()
PUBLIC = base64.b64encode(b"2" * 32).decode()
SHARED = base64.b64encode(b"3" * 32).decode()
BASE = f"""[Interface]
Address = 10.0.0.2/24
PrivateKey = {PRIVATE}

[Peer]
PublicKey = {PUBLIC}
AllowedIPs = 0.0.0.0/0
Endpoint = 198.51.100.1:51820
"""


class TestProfile(unittest.TestCase):
    def bad(self, text):
        with self.assertRaises(ValueError) as caught:
            parse_profile(text)
        for secret in (PRIVATE, PUBLIC, SHARED):
            self.assertNotIn(secret, str(caught.exception))

    def test_profile_and_config(self):
        profile = parse_profile(BASE)
        self.assertEqual(profile.address, "10.0.0.2")
        self.assertEqual(profile.mtu, 1420)
        self.assertEqual(profile.endpoint_host, "198.51.100.1")
        self.assertEqual(profile.endpoint_port, 51820)
        self.assertEqual(profile.allowed, (ipaddress.ip_network("0.0.0.0/0"),))
        self.assertEqual(profile.config(profile.endpoint_host), (
            f"[Interface]\nPrivateKey = {PRIVATE}\n[Peer]\nPublicKey = {PUBLIC}\n"
            "Endpoint = 198.51.100.1:51820\nAllowedIPs = 0.0.0.0/0\nPersistentKeepalive = 0\n"
        ))
        self.assertNotIn(PRIVATE, repr(profile))
        self.assertNotIn(profile.endpoint_host, repr(profile))
        self.assertNotIn(PUBLIC, str(profile))

    def test_dual_stack_and_repeated_lists(self):
        raw = BASE.replace("10.0.0.2/24", "fd00::9/128, 10.0.0.2\nAddress=fd00::1/64")
        raw = raw.replace("PrivateKey", "DNS=10.11.12.13, fd00::1\nDNS=localdomain\nMTU=1340\nPrivateKey")
        raw = raw.replace("0.0.0.0/0", "2001:db8::/32, 10.0.0.0/8\nAllowedIPs=192.0.2.1")
        raw = raw.replace("198.51.100.1", "3x.VPN.EXAMPLE.").replace("[Peer]", "[peer]")
        raw += f"PresharedKey = {SHARED}\nPersistentKeepalive = 25 # note"
        profile = parse_profile("\ufeff# Açıklama\r\n" + raw.replace("\n", "\r\n"))
        self.assertEqual(profile.endpoint_host, "3x.vpn.example.")
        self.assertEqual(profile.mtu, 1340)
        self.assertNotIn(SHARED, repr(profile))
        config = profile.config("172.16.0.9")
        self.assertIn(f"PresharedKey = {SHARED}\n", config)
        self.assertIn("Endpoint = 172.16.0.9:51820\n", config)
        self.assertIn("AllowedIPs = 10.0.0.0/8, 192.0.2.1/32\n", config)
        self.assertIn("PersistentKeepalive = 25\n", config)
        for value in ("DNS", "Address", "MTU", "::", "#", "vpn.example"):
            self.assertNotIn(value, config)

    def test_selective_ipv6_requires_source_default_and_mtu(self):
        dual = BASE.replace("/24", "/24, fd70::7/64, fd70::8/64").replace("0.0.0.0/0", "0.0.0.0/0, ::/0")
        profile = parse_profile(dual)
        self.assertEqual(profile.address6, "fd70::7")
        self.assertIn("AllowedIPs = 0.0.0.0/0, ::/0\n", profile.config(profile.endpoint_host))
        for text in (dual.replace("::/0", "2600::/16"),
                     dual.replace("[Peer]", "MTU=1279\n[Peer]"),
                     dual.replace("fd70::7/64, fd70::8/64", "::, ::1, fe80::1, ff00::9, ::ffff:1.2.3.4"),
                     BASE, BASE + "AllowedIPs=::/0"):
            v4 = parse_profile(text)
            self.assertIsNone(v4.address6)
            self.assertNotIn("::/0", v4.config(v4.endpoint_host))

    def test_off_and_cidr_dedup(self):
        profile = parse_profile(BASE + "PersistentKeepalive=off\nAllowedIPs=0.0.0.0/0\n")
        self.assertEqual(len(profile.allowed), 1)
        self.assertIn("PersistentKeepalive = 0\n", profile.config(profile.endpoint_host))

    def test_missing_wrong_scope_or_repeated_fields(self):
        for line in BASE.splitlines():
            if line:
                self.bad(BASE.replace(line, ""))
        for line in ("[Interface]", "[Peer]", "Address=10.0.0.3", "PrivateKey=" + PRIVATE,
                     "publickey=" + PUBLIC, "Endpoint=192.0.2.33:25", "Malformed", "DNS=",
                     "PresharedKey=" + SHARED + "\nPresharedKey=" + SHARED,
                     "PersistentKeepalive=1\npersistentkeepalive=2"):
            self.bad(BASE + line)
        self.bad(BASE.replace("PrivateKey", f"privatekey={PRIVATE}\nPrivateKey"))
        self.bad(BASE.replace("PrivateKey", "Address=192.0.2.2\nPrivateKey"))
        self.bad(BASE.replace("PrivateKey", "MTU=1280\nmtu=1280\nPrivateKey"))

    def test_no_scripts_or_system_settings(self):
        for directive in ("PreUp", "postup", "PreDown", "PostDown", "SaveConfig", "FwMark",
                          "Table", "ListenPort", "ExecStart", "Include", "Unknown"):
            self.bad(BASE.replace("[Peer]", directive + " = 1234\n[Peer]"))
        for item in ("\x00", "\r", "\x0b", "\u2029", "\x7f", "\u0085", "\ud800"):
            self.bad(BASE + "#" + item)
        self.bad(BASE + "#" * MAX_PROFILE_BYTES)
        self.bad(BASE + "#" + "\u00f6" * (MAX_PROFILE_BYTES // 2))
        self.bad(BASE + "AllowedIPs=" + ",".join(["10.1.2.3"] * 257))

    def test_reject_noncanonical_and_invalid_keys(self):
        for value in ("", "AA", base64.b64encode(bytes(32)).decode(),
                      base64.b64encode(b"x" * 33).decode(), PRIVATE + "=", PRIVATE + "x",
                      PRIVATE[:-1] + "!", PRIVATE[:-2] + "F=", PRIVATE[:4] + " " + PRIVATE[4:]):
            self.bad(BASE.replace(PRIVATE, value))
            self.bad(BASE.replace(PUBLIC, value))
            self.bad(BASE + "PresharedKey=" + value)

    def test_reject_invalid_addresses_or_ports(self):
        for addr in ("::1", "fd00::1%lo", "224.1.2.3", "0.0.0.0", "127.0.0.1", "10.0.0.1/33",
                     "10.0.0.2/255.255.255.0", "192.0.2.1,,", "10.0.0.3/32, 10.0.0.4/32"):
            self.bad(BASE.replace("10.0.0.2/24", addr))
        for prefix in ("::/0", "0.0.0.0/-1", "192.168.5.1/24", "192.0.2.1,"):
            self.bad(BASE.replace("0.0.0.0/0", prefix))
        for endpoint in ("", "[::1]:53", "::1:53", "host:0", "host:-1", "host:65536",
                         "host:1:1", "host:53; echo", "host: 42", "10.0.0.2:123", "0.0.0.0:1",
                         "255.255.255.255:1", "224.0.0.1:1", "127.0.0.1:1", "10..0.0:1",
                         "127.1:5", "0x7f000001:5", "vpn..lan:2", "-bad.local:2", "v_pn:1",
                         "name;touch:1", "x" * 64 + ".host:1"):
            self.bad(BASE.replace("198.51.100.1:51820", endpoint))
        for mtu in ("575", "9001", "-1", "1_500", "12.0", "5" * 4096):
            self.bad(BASE.replace("[Peer]", f"MTU={mtu}\n[Peer]"))
        for value in ("-1", "65536", "no", "1 2"):
            self.bad(BASE + f"PersistentKeepalive={value}")

    def test_revalidate_resolved_endpoint(self):
        profile = parse_profile(BASE.replace("198.51.100.1", "vpn.host.test"))
        for value in ("198.51.100.1\n[Peer]", "::1", "10.0.0.2", "127.0.0.1", 1, None):
            with self.assertRaises(ValueError):
                profile.config(value)
        with self.assertRaises(ValueError):
            parse_profile(BASE).config("1.2.3.4")


if __name__ == "__main__":
    unittest.main()
