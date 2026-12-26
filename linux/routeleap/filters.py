# SPDX-License-Identifier: AGPL-3.0-only
"""Plain text policy compatible with RouteLeap's Windows DNS lists."""
import re

MAX_TEXT = 4 * 1024 * 1024
MAX_RULES = 100_000
ADS = frozenset(("doubleclick.net", "googlesyndication.com", "googleadservices.com",
                 "adnxs.com", "adsrvr.org"))
TRACKERS = frozenset(("google-analytics.com", "hotjar.com", "clarity.ms",
                      "api.mixpanel.com", "pixel.quantserve.com"))
# Keep aligned with src/routing.rs, including subdomains.
CRITICAL = frozenset((
    "gov.tr", "bank.tr", "isbank.com.tr", "ziraatbank.com.tr", "garantibbva.com.tr",
    "akbank.com", "yapikredi.com.tr", "halkbank.com.tr", "vakifbank.com.tr", "teb.com.tr",
    "denizbank.com", "qnb.com.tr", "ing.com.tr", "kuveytturk.com.tr", "albaraka.com.tr",
    "ziraatkatilim.com.tr", "vakifkatilim.com.tr", "turkiyefinans.com.tr", "enpara.com",
    "example.com",
))
_LOCAL = frozenset(("localhost", "local", "localdomain", "intranet", "lan", "internal",
                    "home", "corp", "arpa", "alt", "example", "onion", "test", "invalid"))
_LABEL = re.compile("[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?")


def public_name(name):
    """Only canonical lower-case ASCII DNS hostnames can be learned or filtered."""
    if not isinstance(name, str) or not 4 <= len(name) <= 253:
        return False
    parts = name.split(".")
    return (len(parts) > 1 and parts[-1] not in _LOCAL
            and all(_LABEL.fullmatch(p) for p in parts)
            and (parts[-1].startswith("xn--") or
                 (len(parts[-1]) >= 2 and parts[-1].isalpha())))


def protected(name):
    name = name.lower().removesuffix(".")
    return name in CRITICAL or any(name.endswith("." + s) for s in CRITICAL)


class Filters:
    def __init__(self, ads=False, trackers=False, custom=""):
        if type(ads) is not bool or type(trackers) is not bool:
            raise ValueError("Invalid DNS filter switches.")
        if (not isinstance(custom, str) or len(custom) > MAX_TEXT
                or len(custom.encode("utf-8")) > MAX_TEXT or "\0" in custom):
            raise ValueError("Use a UTF-8 text list of at most 4 MiB.")
        self.builtins = (ADS if ads else frozenset()) | (TRACKERS if trackers else frozenset())
        self.exact, self.children = {}, {}
        direct = set()
        for line, value in enumerate(custom.lstrip("\ufeff").splitlines(), 1):
            words = value.partition("#")[0].split()
            if not words:
                continue
            error = f"Invalid or conflicting filter at line {line}."
            if len(words) == 1:
                words.insert(0, "block")
            if len(words) != 2:
                raise ValueError(error)
            action, raw = words
            if action == "direct":
                # Executable basenames are case-sensitive on Linux. Never accept paths.
                if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.+-]{0,254}", raw):
                    raise ValueError(error)
                direct.add(raw)
            else:
                if action not in ("allow", "block", "0.0.0.0", "127.0.0.1", "::") or not raw.isascii():
                    raise ValueError(error)
                rules = self.children if raw.startswith("*.") else self.exact
                name = raw.removeprefix("*.").removesuffix(".").lower()
                if not public_name(name):
                    raise ValueError(error)
                block = action != "allow"
                if rules.setdefault(name, block) != block:
                    raise ValueError(error)
            if len(self.exact) + len(self.children) + len(direct) > MAX_RULES:
                raise ValueError("Use at most 100,000 filter entries.")
        self.direct_apps = frozenset(direct)
        self.entries = len(self.exact) + len(self.children) + len(direct)
        if custom and not self.entries:
            raise ValueError("The filter list has no entries.")

    def blocked(self, name):
        if not name.isascii():
            return False
        name = name.lower().removesuffix(".")
        if not public_name(name) or protected(name):
            return False
        if name in self.exact:
            return self.exact[name]
        builtin = name in self.builtins
        while "." in name:
            name = name.split(".", 1)[1]
            if name in self.children:
                return self.children[name]
            builtin |= name in self.builtins
        return builtin
