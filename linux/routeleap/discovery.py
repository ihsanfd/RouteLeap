# SPDX-License-Identifier: AGPL-3.0-only
"""Bounded, session-local DNS observations. Never store captured addresses."""
import concurrent.futures
import functools
import ipaddress
from pathlib import Path
import threading
import time
from . import engine
from .filters import public_name, protected

CAPACITY = 128
SHARED = frozenset("""gov govt gob gouv chase hsbc citi wellsfargo cloudfront akamai akamaiedge
akamaized azureedge fastly cloudflare amazonaws googleusercontent cloudflarecdn jsdelivr
edgekey edgesuite cdn77 cdn b-cdn""".split())


@functools.lru_cache(maxsize=1)
def _suffixes():
    path = Path(__file__).with_name("public-suffixes.txt")
    if not path.is_file():
        path = Path(__file__).resolve().parents[2] / "src/public-suffixes.txt"
    return frozenset(x.strip().lstrip("!*.") for x in path.read_text().splitlines()
                     if "." in x and not x.startswith("//"))


def safe_scope(name):
    if not public_name(name) or protected(name):
        return False
    parts = name.split(".")
    if parts[-1] not in ("com", "net", "org", "info", "biz"):
        return False
    if any(label.startswith("xn--") or "bank" in label or label in SHARED for label in parts):
        return False
    return not any(".".join(parts[i:]) in _suffixes() for i in range(len(parts)-1))


def valid_scopes(scopes, rules):
    targets = {v["target"] for v in rules if v["mode"] == "tunnel"}
    if (not isinstance(scopes, list) or len(scopes) > 64 or
            any(not safe_scope(host) or host not in targets for host in scopes)):
        raise ValueError("Include subdomains only on eligible explicit tunnel sites.")
    return set(scopes)


class Discovery:
    def __init__(self, decisions, filters):
        self.decisions = decisions
        self.filters = filters
        self.pool = concurrent.futures.ThreadPoolExecutor(max_workers=4)
        self.cancel = threading.Event()
        self.pending = {}
        self.records = {}
        self.scopes = set()
        self.names = {}
        self.enabled = self.dirty = False
        self.held = 0
        self.last_apply = 0

    def configure(self, rules, scopes, enabled, reset=False):
        self.scopes = valid_scopes(scopes, rules)
        if type(enabled) is not bool:
            raise ValueError("Invalid learning setting.")
        self.names = {r["target"]: r["mode"] for r in rules}
        self.enabled = enabled
        self.cancel.set()
        self.cancel = threading.Event()
        for *_, future in self.pending.values():
            future.cancel()
        self.pending.clear()
        # Invalidate candidates on policy change. A manual scope is not a learned rule.
        self.records = {h: r for h, r in self.records.items()
                        if h not in self.names and r[0] == "tunnel" and self.covered(h)}
        self.dirty = True
        if reset:
            self.held = 0

    def covered(self, host):
        return any(host.endswith("." + parent) for parent in self.scopes)

    def queue(self, host, ips, ttl, cached=False):
        if (not public_name(host) or protected(host) or host in self.names or self.filters.blocked(host)
                or not 0 < ttl or host in self.pending):
            return
        covered = self.covered(host)
        if not (covered or self.enabled or cached):
            return
        now = time.monotonic()
        old = self.records.get(host)
        if old and old[2] > now and (not ips or set(old[1]) == set(ips)):
            return
        if old:
            self.records.pop(host)
            self.dirty = True
        if (len(self.pending) >= 16 or len(self.records) + len(self.pending) >= CAPACITY):
            self.held += 1
            return
        if not cached and not 1 <= len(ips) <= 16:
            return
        mode = "tunnel" if covered else "auto"
        rule = dict(target=host, mode=mode)
        net = self.decisions.net
        task = self.pool.submit(engine.observe, rule, net.profile, net.endpoint, self.cancel)
        self.pending[host] = mode, set(ips), now + min(ttl, 60), task

    def tick(self, events=()):
        now = time.monotonic()
        for host, (_, _, expiry) in list(self.records.items()):
            if expiry <= now:
                del self.records[host]
                self.dirty = True
        for host, ips, ttl in events:
            self.queue(host, ips, ttl)
        for host, (mode, expected, expiry, task) in list(self.pending.items()):
            if not task.done():
                continue
            del self.pending[host]
            try:
                result = task.result()
            except (OSError, ValueError, TimeoutError):
                continue
            # Require independent current address agreement, including after DNS rotation.
            if not result or expiry <= now or (expected and set(result) != expected):
                continue
            self.records[host] = mode, result, expiry
            self.dirty = True
        if not self.dirty or now - self.last_apply < .25:
            return False
        self.last_apply = now
        self.dirty = False
        self.decisions.extra = [(dict(target=h, mode=mode), values)
                                for h, (mode, values, _) in self.records.items()]
        if not self.decisions.pending:
            self.decisions.publish()
            return True
        return False

    def close(self):
        self.cancel.set()
        self.pool.shutdown(wait=False, cancel_futures=True)
