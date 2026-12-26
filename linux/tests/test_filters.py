# SPDX-License-Identifier: AGPL-3.0-only
import unittest
from unittest.mock import patch
from routeleap import filters
from routeleap.filters import Filters


class FilterTests(unittest.TestCase):
    def test_builtins(self):
        ads = Filters(ads=True)
        trackers = Filters(trackers=True)
        for root in filters.ADS | filters.TRACKERS:
            for name in (root, "A." + root.upper() + "."):
                self.assertFalse(Filters().blocked(name))
                self.assertEqual(ads.blocked(name), root in filters.ADS)
                self.assertEqual(trackers.blocked(name), root in filters.TRACKERS)
            self.assertFalse(Filters(True, True).blocked("not" + root))

    def test_specificity_and_syntax(self):
        p = Filters(True, True, "\ufeff*.shop.org # descendants only\n"
                    "allow *.kids.shop.org\nallow ads.shop.org.\nblock media.kids.shop.org\n"
                    "allow shop.doubleclick.net\n0.0.0.0 news.org\n127.0.0.1 Shop.net\n"
                    ":: video.org\nvideo.org\ndirect Game-2\ndirect game-2\n")
        self.assertEqual(p.entries, 10)
        self.assertEqual(p.direct_apps, {"Game-2", "game-2"})
        for name in ("shop.org", "ads.shop.org", "shop.doubleclick.net",
                     "www.kids.shop.org", "notshop.org", "a.news.org"):
            self.assertFalse(p.blocked(name), name)
        for name in ("media.kids.shop.org", "kids.shop.org", "foo.ads.shop.org",
                     "news.org", "shop.net", "video.org", "ad.shop.doubleclick.net"):
            self.assertTrue(p.blocked(name), name)

    def test_protected(self):
        p = Filters(custom="*.com.tr\n*.example.com\nexample.com\n*.gov.tr")
        for name in filters.CRITICAL:
            self.assertTrue(filters.protected("API." + name))
            self.assertFalse(p.blocked(name))
            self.assertFalse(p.blocked("api." + name))
        self.assertTrue(p.blocked("unprotected.com.tr"))

    def test_invalid(self):
        for text in ("*.org", "*.private.local", "site.arpa", "192.168.0.1", "a.invalid",
                     "*.a..com", "example.*.com", "https://site.net", "domain.com..",
                     "x.org\nallow X.org", "allow *.x.org\nblock *.x.org", "# empty",
                     "direct a/b", "direct *", "direct ..", "direct --help", "direct a b",
                     "direct x\0", "block site.net extra", "127.0.0.2 site.net", "a.üç"):
            with self.assertRaises(ValueError, msg=text):
                Filters(custom=text)
        for value in (1, "False", None, [], {}):
            with self.assertRaises(ValueError):
                Filters(value)
        with patch.object(filters, "MAX_TEXT", 8), self.assertRaises(ValueError):
            Filters(custom="a.org#💡")
        with patch.object(filters, "MAX_RULES", 2), self.assertRaises(ValueError):
            Filters(custom="direct app\nx.org\n*.x.org")
