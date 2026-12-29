# SPDX-License-Identifier: AGPL-3.0-only
import json
from types import SimpleNamespace
import unittest
from unittest.mock import patch
from routeleap import route_evidence as e
from routeleap import guardian

TABLE = "inet rlev_1000_123456abcdef"
ADDRESS = "93.184.216.34"


class RouteEvidenceTest(unittest.TestCase):
    def setUp(self):
        self.engine = SimpleNamespace(
            items=[dict(target="one", result="tunnel")],
            rows=[({"target": "one"}, {ADDRESS: "verified"})], extra=[])
        self.net = SimpleNamespace(uid=1000)
        self.obs = e.Evidence(self.net)
        self.obs.table = TABLE
        self.obs.handle = 123
        self.obs.owners = {ADDRESS: "one"}

    def test_scope_and_no_verdict(self):
        text = "\n".join(e._rules(TABLE, 1000))
        self.assertNotRegex(text, r"\b(?:accept|log|reject|drop|mark|queue|redirect|dnat)\b")
        self.assertEqual(text.count("meta skuid 1000"), 8)
        self.assertEqual(text.count("tcp flags & rst == rst"), 2)
        self.assertEqual(text.count("timeout 30s"), 8)
        self.assertIn("ip daddr . ip saddr . tcp dport @sent4", text)

    def test_shared_address_pending_and_expired_are_not_evidence(self):
        self.assertEqual(e._unique(self.engine), {ADDRESS: "one"})
        self.engine.extra = [({"target":"two", "expires": e.lease_time() + 20}, {ADDRESS:"direct"})]
        self.assertEqual(e._unique(self.engine), {})
        self.engine.extra = []
        self.engine.items[0]["result"] = "pending"
        self.assertEqual(e._unique(self.engine), {})

    def test_status_expiry_reset_and_identity(self):
        def sample(name, expires, handle=123):
            return json.dumps({"nftables":[{"table":{"name":TABLE.split()[1], "handle":handle}},
                                  {"set":{"name":name, "elem":[{"elem":{"val":ADDRESS,"expires":expires}}]}}]})
        with patch.object(e, "run") as nft:
            nft.return_value = sample("reset4", 10)
            self.assertEqual(self.obs.items(self.engine), [dict(target="one", result="tunnel", observed="reset")])
            self.assertEqual(self.obs.resets, {"one"})
            self.obs.items(self.engine)
            self.assertFalse(self.obs.resets)
            nft.return_value = sample("reset4", 0)
            self.assertEqual(self.obs.items(self.engine), self.engine.items)
            nft.return_value = sample("tunnel4", 10, 124)
            self.assertEqual(self.obs.items(self.engine), self.engine.items)
            self.assertTrue(self.obs.disabled)

    def test_invalidate_and_new_owner_flush_sets(self):
        with patch.object(e, "_apply") as apply, patch.object(e, "_read"):
            self.obs.invalidate()
            self.assertEqual(self.obs.owners, {})
            self.assertIn("flush set " + TABLE + " sent4", apply.call_args.args[0])
            self.assertEqual(self.obs.items(self.engine), self.engine.items)
            self.engine.rows[0][0]["target"] = "new"
            self.engine.items[0]["target"] = "new"
            self.assertEqual(self.obs.items(self.engine), self.engine.items)
            self.assertEqual(self.obs.owners, {ADDRESS: "new"})
            self.assertEqual(apply.call_count, 3)

    def test_watch_name_tied_to_owner_and_family(self):
        session = guardian.Session.__new__(guardian.Session)
        session.uid, session.dual = 1000, False
        self.assertEqual(session._family("evidence"), "inet")
        session.validate_name("evidence", TABLE)
        for val in (TABLE.replace("inet", "ip"), TABLE.replace("1000","1001"), TABLE+"x"):
            with self.assertRaises(ValueError):
                session.validate_name("evidence", val)

    def test_unavailable_is_inert(self):
        with patch.object(e, "run", side_effect=RuntimeError()) as call:
            for _ in range(2):
                self.assertEqual(self.obs.items(self.engine), self.engine.items)
            self.assertEqual(call.call_count, 1)

    def test_annotate_only_known_addresses_without_altering_saved_rules(self):
        from routeleap import routes_ui
        live = dict(direct={ADDRESS}, tunnel={ADDRESS, "1.1.1.1"}, reset={"1.1.1.1"})
        with patch.object(e, "_read", return_value=live):
            result = self.obs.items(self.engine)
        self.assertNotIn("observed", self.engine.items[0])
        self.assertEqual(result[0]["observed"], "both")
        self.assertFalse(self.obs.resets)
        panel = SimpleNamespace(status=dict(items=result),
                                config=dict(cached=["one"], rules=[], apps=[], custom=""),
                                t=lambda en, tr: tr, name=lambda code: code)
        item, = routes_ui.entries(panel)
        self.assertEqual(item["result"], "IP iki yolda · tunnel")
        self.assertTrue(item["active"])
        self.assertNotIn(ADDRESS, json.dumps(result))

    def test_v6_and_nonactive_generation(self):
        ip6 = "2606:4700:4700::1111"
        self.engine.rows = []
        self.engine.extra = [({"target":"one", "expires":e.lease_time()+20}, {ip6:"verified"})]
        self.assertEqual(e._unique(self.engine), {ip6: "one"})
        self.engine.extra[0][0]["expires"] = e.lease_time() - 1
        self.assertEqual(e._unique(self.engine), {})

    def test_terse_read_before_refresh_still_checks_ownership(self):
        with patch.object(e, 'run', return_value=json.dumps(
                {"nftables": [{"table": {"name": TABLE.split()[1], "handle": 999}}]})) as read, \
                patch.object(e, '_apply') as update:
            self.obs.invalidate()
            self.assertIn('-t', read.call_args.args)
            self.assertTrue(self.obs.disabled)
            update.assert_not_called()
