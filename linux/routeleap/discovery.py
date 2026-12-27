# SPDX-License-Identifier: AGPL-3.0-only
"""Bounded, session-local DNS observations. Never store captured addresses."""
import concurrent.futures
import functools
from collections import deque
from pathlib import Path
import threading
from typing import NamedTuple
from . import engine, resolver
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


class Lease(NamedTuple):
    mode: str
    values: dict
    expires: float
    dns_until: float


class Probe(NamedTuple):
    mode: str
    expected: frozenset
    dns_until: float
    deadline: float
    cancel: threading.Event
    task: concurrent.futures.Future


class Discovery:
    def __init__(self, decisions, filters):
        self.decisions = decisions
        self.filters = filters
        self.pool = concurrent.futures.ThreadPoolExecutor(max_workers=4)
        self.pending = {}
        self.records = {}
        self.scopes = set()
        self.names = {}
        self.known = {}
        self.seeds = []
        self.seed_until = 0
        self.starts = deque()
        self.enabled = self.dirty = False
        self.held = 0
        self.last_apply = 0

    def _eligible(self, host):
        return (public_name(host) and not protected(host) and not engine.resolver.local_name(host)
                and host not in self.names
                and not self.filters.blocked(host))

    def restore(self, cached):
        if (not isinstance(cached, list) or len(cached) > CAPACITY
                or any(not public_name(h) for h in cached)):
            raise ValueError("Invalid saved sites.")
        self.known = dict.fromkeys(h for h in cached if self._eligible(h))
        # Like Windows, only warm the most recent 16 names in a short window.
        # Others wait for a real user lookup and do not consume probe slots.
        self.seeds = list(self.known)[-16:]
        self.seed_until = engine.lease_time() + 2

    def _cancel(self, host):
        job = self.pending.pop(host, None)
        if job:
            job.cancel.set()
            job.task.cancel()

    def _drop(self, host):
        if self.records.pop(host, None) is not None:
            resolver.clear_winner(host)
            self.dirty = True
            self.last_apply = 0

    def forget(self, host):
        self._cancel(host)
        self._drop(host)
        self.known.pop(host, None)
        self.dirty = True
        self.last_apply = 0

    def configure(self, rules, scopes, enabled, reset=False):
        self.scopes = valid_scopes(scopes, rules)
        if type(enabled) is not bool:
            raise ValueError("Invalid learning setting.")
        self.names = {r["target"]: r["mode"] for r in rules}
        self.enabled = enabled
        for host in list(self.pending):
            self._cancel(host)
        # Pausing stops discovery of *new* names. Existing decisions still
        # expire, and must pass shared-IP policy again after every edit.
        self.known = {h: None for h in self.known if not reset and self._eligible(h)}
        self.records = {h: r for h, r in self.records.items() if self._eligible(h)
                        and ((r.mode == "tunnel" and self.covered(h)) or
                             (r.mode == "auto" and not reset and not self.covered(h)))}
        self.dirty = True
        self.last_apply = 0
        if reset:
            self.seeds.clear()
            self.held = 0

    def covered(self, host):
        return any(host.endswith("." + parent) for parent in self.scopes)

    def queue(self, host, ips, ttl, cached=False):
        if not self._eligible(host):
            return
        covered = self.covered(host)
        if not (covered or self.enabled or cached or host in self.known):
            return
        if ttl <= 0 or (not cached and (not ips or len(ips) > 32 or
                        max(sum(":" in a for a in ips), sum(":" not in a for a in ips)) > 16)):
            self._cancel(host)
            self._drop(host)
            return
        now = engine.lease_time()
        expected = frozenset(ips)
        until = now + min(ttl, 300)
        job = self.pending.get(host)
        old = self.records.get(host)
        # A and AAAA can complete in different ticks. Retain only the other
        # family, without extending its DNS lifetime or accepting a stale task.
        families = {":" in a for a in expected}
        if len(families) == 1 and getattr(self.decisions.net.profile, "address6", None):
            if job and job.dns_until > now:
                previous, expiry = job.expected, job.dns_until
            elif old and old.expires > now:
                previous, expiry = old.values, old.dns_until
            else:
                previous, expiry = (), now
            other = {a for a in previous if (":" in a) not in families}
            if other:
                expected = expected.union(other)
                until = min(until, expiry)
        if job:
            if not expected or job.expected == expected:
                self.pending[host] = job._replace(dns_until=min(job.dns_until, until))
                return
            # A late result can never replace a newer DNS answer.
            self._cancel(host)
        old = self.records.get(host)
        if old and old.expires > now and (not ips or set(old.values) == expected):
            self.records[host] = old._replace(expires=min(old.expires, until), dns_until=until)
            if until < old.expires:
                self.dirty = True
            return
        self._drop(host)
        mode = "tunnel" if covered else "auto"
        self._submit(host, mode, expected, until, now)

    def _submit(self, host, mode, expected, until, now):
        while self.starts and self.starts[0] <= now - 1:
            self.starts.popleft()
        if (len(self.pending) >= 16 or len(self.starts) >= 16 or
                len(set(self.records) | set(self.pending) | {host}) > CAPACITY):
            self.held += 1
            return
        self.starts.append(now)
        net = self.decisions.net
        cancel = threading.Event()
        deadline = min(until, now + 12)
        task = self.pool.submit(engine.observe, dict(target=host, mode=mode),
                                net.profile, self.decisions.endpoints, cancel, expected=expected, deadline=deadline)
        self.pending[host] = Probe(mode, expected, until, deadline, cancel, task)

    def _warm(self, now):
        if len(self.pending) >= 2:
            return
        if now < self.seed_until:
            while self.seeds:
                host = self.seeds.pop()
                if host in self.known and host not in self.pending and host not in self.records:
                    self.queue(host, (), 60, cached=True)
                    return
        # Refresh only verified or explicitly scoped candidates with time
        # remaining on the original DNS answer. Do not poll healthy sites.
        for host, row in self.records.items():
            if (row.expires - now <= 8 and row.dns_until > row.expires
                    and host not in self.pending and (row.mode == "tunnel" or host in self.known)):
                self._submit(host, row.mode, frozenset(row.values), row.dns_until, now)
                # At most one renewal attempt per DNS sample.
                self.records[host] = row._replace(dns_until=row.expires)
                return

    def tick(self, events=()):
        now = engine.lease_time()
        for host, row in list(self.records.items()):
            if row.expires <= now:
                self._drop(host)
        for host, job in list(self.pending.items()):
            if min(job.deadline, job.dns_until) <= now:
                self._cancel(host)
        for host, ips, ttl in events:
            self.queue(host, ips, ttl)
        for host, job in list(self.pending.items()):
            if not job.task.done():
                continue
            del self.pending[host]
            try:
                result = job.task.result()
            except (OSError, ValueError, TimeoutError, concurrent.futures.CancelledError):
                continue
            if (not result or min(job.deadline, job.dns_until) <= engine.lease_time()
                    or (job.expected and set(result) != job.expected)):
                continue
            self.records[host] = Lease(job.mode, result, min(job.dns_until, now + 60), job.dns_until)
            resolver.remember_winner(host, result, self.records[host].expires)
            self.dirty = True
        self._warm(now)
        changed = False
        if self.dirty and (not self.last_apply or now - self.last_apply >= .25):
            self.last_apply = now
            self.dirty = False
            self.decisions.extra = [(dict(target=h, mode=r.mode, expires=r.expires), r.values)
                                    for h, r in self.records.items()]
            if self.decisions.pending:
                self.decisions.withdraw_expired()
            else:
                self.decisions.publish()
                changed = True
        for item in self.decisions.items:
            host = item["target"]
            if (item.get("source") == "learned" and item["result"] == "tunnel"
                    and host in self.records and host not in self.known):
                if len(self.known) >= CAPACITY:
                    self.known.pop(next(iter(self.known)))
                self.known[host] = None
        return changed

    def close(self):
        for host in list(self.pending):
            self._cancel(host)
        self.pool.shutdown(wait=False, cancel_futures=True)
