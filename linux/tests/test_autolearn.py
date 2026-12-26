# SPDX-License-Identifier: AGPL-3.0-only
import unittest
from types import SimpleNamespace
from unittest.mock import patch

from routeleap import autolearn as a, preferences

P = "/opt/sample/Chat"
H = {"1.1.1.1":"service-one.org", "9.9.9.9":"service-two.org"}
OBS = [(P, ip) for ip in H]


def config():
    return dict(preferences.defaults(), apps=[], app_mode=True, game=False, learning=True, learn_apps=True)


class LearnTest(unittest.TestCase):
    def test_only_current_verified_disjoint_leases(self):
        state = SimpleNamespace(pending=False,
            items=[dict(target=h, result="tunnel", source="learned") for h in H.values()],
            net=SimpleNamespace(routes=set(H)), base_routes=set(), exceptions=set(),
            dynamic={host:{ip} for ip, host in H.items()},
            extra=[(dict(target=host, mode="auto", expires=500), {ip:"verified"})
                   for ip, host in H.items()])
        with patch.object(a, "lease_time", return_value=100):
            self.assertEqual(a.evidence(state), [[ip, host, 500] for ip, host in H.items()])
            state.pending = True
            self.assertFalse(a.evidence(state))
            state.pending = False
            state.extra.append((dict(target="alias.org", mode="tunnel", expires=500), {"1.1.1.1":"manual"}))
            self.assertEqual(a.evidence(state), [["9.9.9.9","service-two.org",500]])
            state.exceptions = {"9.9.9.9"}
            self.assertFalse(a.evidence(state))
        with patch.object(a, "lease_time", return_value=500):
            self.assertFalse(a.evidence(state))

    @patch("routeleap.association.eligible", return_value=True)
    def test_pair_and_ambiguity(self, _):
        d = config()
        self.assertEqual(a.promotions(d, H, OBS), [P])
        self.assertFalse(a.promotions(d, H, OBS[:1]*3))
        self.assertFalse(a.promotions(d, H, [OBS[0], (P+"2", OBS[1][1])]))
        self.assertFalse(a.promotions(d, dict.fromkeys(H, "one.org"), OBS))
        self.assertFalse(a.promotions(d, H, OBS + [(P,"8.8.8.8")] * 512))

    @patch("routeleap.association.eligible", return_value=True)
    def test_user_choices_and_limits(self, _):
        d = config()
        for changes in (dict(learning=False), dict(learn_apps=False), dict(game=True),
                        dict(app_mode=False), dict(apps=[P]), dict(learned_apps=[P]),
                        dict(custom="direct Chat"),
                        dict(apps=["/another/Chat"], app_choices={"/another/Chat":
                            dict(match="name",mode="direct")}),
                        dict(learned_apps=[P+str(i) for i in range(16)]),
                        dict(apps=[P+str(i) for i in range(32)])):
            with self.subTest(changes=changes):
                self.assertFalse(a.promotions(dict(d, **changes), H, OBS))

    @patch("routeleap.autolearn.os.stat")
    def test_sequential_active_leases_expiry_change_and_replacement(self, lookup):
        lookup.return_value = SimpleNamespace(st_dev=4, st_ino=30, st_ctime_ns=100)
        buffer = a.Recent()
        self.assertEqual(buffer.join(H, OBS[:1], 0), OBS[:1])
        self.assertEqual(buffer.join(H, OBS[1:], 19), OBS)
        self.assertEqual(buffer.join(H, OBS[1:], 20), OBS[1:])
        lookup.return_value.st_ino = 31
        self.assertEqual(buffer.join(H, OBS[:1], 21), OBS[:1])
        self.assertEqual(buffer.join({"9.9.9.9": "service-two.org"}, OBS[1:], 22), OBS[1:])
        buffer.join({}, [], 24)
        self.assertFalse(buffer.samples)

    def test_reject_stale_helper_status_and_expired_evidence(self):
        panel = SimpleNamespace(closed=False, session=SimpleNamespace(revision=5),
            status=dict(state="ready", apps=True, handshake=True, revision=5,
                        app_evidence=[[ip, host, 110] for ip, host in H.items()]),
            config=dict(config(), cached=list(H.values())))
        with patch.object(a, 'lease_time', return_value=100):
            self.assertEqual(a._current(panel), H)
            panel.session.revision = 6
            self.assertFalse(a._current(panel))
            panel.session.revision = 5
            panel.status["handshake"] = False
            self.assertFalse(a._current(panel))
        panel.status["handshake"] = True
        with patch.object(a, 'lease_time', return_value=111):
            self.assertFalse(a._current(panel))
