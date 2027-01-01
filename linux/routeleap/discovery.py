# SPDX-License-Identifier: AGPL-3.0-only
"""Bounded, session-local DNS observations. Never store captured addresses."""
import concurrent.futures
import functools
from collections import deque
from pathlib import Path
import subprocess
import threading
from typing import NamedTuple
from . import engine, resolver
from .filters import public_name, protected

CAPACITY = 128
# Avoid polling a user's whole saved history. Only an actual desktop DNS
# observation starts this window, and background checks never extend it.
ACTIVE_WINDOW = 15 * 60
RENEW_AHEAD = 12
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
        # Browsing many new sites must not starve a previously verified one.
        self.saved_pool = concurrent.futures.ThreadPoolExecutor(max_workers=2)
        self.saved_starts = deque()
        self.active_until = {}
        self.next_probe = {}
        self.deferred = {}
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
                and not any(mode == "direct" and host.endswith("." + name)
                            for name, mode in self.names.items())
                and not self.filters.blocked(host))

    def restore(self, cached):
        if (not isinstance(cached, list) or len(cached) > CAPACITY
                or any(not public_name(h) for h in cached)):
            raise ValueError("Invalid saved sites.")
        # Called for a fresh session or a new network, even if the list of
        # saved names did not change. No old proof crosses that boundary.
        for host in list(self.pending):
            self._cancel(host)
        self.active_until.clear()
        self.next_probe.clear()
        self.deferred.clear()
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
        self.next_probe.pop(host, None)
        if self.records.pop(host, None) is not None:
            resolver.clear_winner(host)
            self.dirty = True
            self.last_apply = 0

    def forget(self, host):
        self._cancel(host)
        self._drop(host)
        self.known.pop(host, None)
        self.active_until.pop(host, None)
        self.deferred.pop(host, None)
        self.dirty = True
        self.last_apply = 0

    def configure(self, rules, scopes, enabled, reset=False):
        self.scopes = valid_scopes(scopes, rules)
        if type(enabled) is not bool:
            raise ValueError("Invalid learning setting.")
        self.names = {r["target"]: r["mode"] for r in rules}
        keep_work = not reset and enabled == self.enabled
        self.enabled = enabled

        # Only an exact in-flight RRset can survive an unrelated rule edit.
        # Preserve the original deadline. Policy and shared-address conflicts
        # are re-evaluated against the entire new batch before publication.
        def current(host, mode):
            return (keep_work and self._eligible(host)
                    and self.covered(host) == (mode == "tunnel")
                    and (mode == "tunnel" or enabled or host in self.known))

        for host, job in list(self.pending.items()):
            if not job.expected or not current(host, job.mode):
                self._cancel(host)
        # Pausing stops discovery of *new* names. Existing decisions still
        # expire, and must pass shared-IP policy again after every edit.
        self.known = {h: None for h in self.known if not reset and self._eligible(h)}
        self.deferred = {h: row for h, row in self.deferred.items()
                         if row[1] and current(h, row[0])}
        self.next_probe = {h: t for h, t in self.next_probe.items()
                           if keep_work and self._eligible(h) and (h in self.known or self.covered(h))}
        self.active_until = {h: t for h, t in self.active_until.items()
                             if h in self.known or (self._eligible(h) and self.covered(h))}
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
        self.deferred.pop(host, None)
        if ttl <= 0 or (not cached and (not ips or len(ips) > 32 or
                        max(sum(":" in a for a in ips), sum(":" not in a for a in ips)) > 16)):
            self._cancel(host)
            self._drop(host)
            self.active_until.pop(host, None)
            return
        now = engine.lease_time()
        if not cached and host in self.known:
            self.active_until[host] = now + ACTIVE_WINDOW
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
        if not self._submit(host, mode, expected, until, now) and (
                covered or host in self.known) and len(self.deferred) < CAPACITY:
            self.deferred[host] = mode, expected, until

    def _submit(self, host, mode, expected, until, now):
        priority = bool(expected) and (host in self.known or mode == "tunnel")
        starts = self.saved_starts if priority else self.starts
        while starts and starts[0] <= now - 1:
            starts.popleft()
        if (len(self.pending) >= (20 if priority else 16) or len(starts) >= (8 if priority else 16)
                or len(set(self.records) | set(self.pending) | {host}) > CAPACITY):
            if host not in self.deferred and host not in self.records:
                self.held += 1
            return False
        starts.append(now)
        net = self.decisions.net
        cancel = threading.Event()
        deadline = min(until, now + 12)
        # The extra lane is used only when ordinary workers can be saturated.
        pool = self.saved_pool if priority and len(self.pending) >= 4 else self.pool
        task = pool.submit(engine.observe, dict(target=host, mode=mode),
                           net.profile, self.decisions.endpoints, cancel, expected=expected, deadline=deadline)
        self.pending[host] = Probe(mode, expected, until, deadline, cancel, task)
        return True

    def recheck_reset(self, host):
        """A reset only requests verification. It is not evidence for a route."""
        if self.names.get(host) in ("auto", "tunnel"):
            return self.decisions.recheck_name(host)
        if (host not in self.known or not self._eligible(host) or self.covered(host)
                or host in self.pending or host in self.deferred):
            return False
        now = engine.lease_time()
        if self.next_probe.get(host, 0) > now:
            return False
        current = self.records.get(host)
        expected = frozenset(current.values) if current and current.expires > now else frozenset()
        if not self._submit(host, "auto", expected, now + 60, now):
            return False
        self.next_probe[host] = now + 4
        return True

    def _warm(self, now):
        for host, (mode, expected, until) in list(self.deferred.items()):
            if until <= now or host in self.pending or not self._eligible(host):
                self.deferred.pop(host)
            elif self._submit(host, mode, expected, until, now):
                self.deferred.pop(host)
                break
            else:
                break
        # Do not extend an old answer by sleeping longer. A renewal has to
        # resolve the exact same RRset and pass the path policy again.
        for host, row in sorted(self.records.items(), key=lambda item: item[1].expires):
            if (row.expires - now > RENEW_AHEAD or host in self.pending
                    or self.next_probe.get(host, 0) > now
                    or not (row.mode == "tunnel" or host in self.known)):
                continue
            if self.active_until.get(host, 0) > now:
                until = now + 60
            elif row.dns_until > row.expires:
                until = row.dns_until
            else:
                continue
            if self._submit(host, row.mode, frozenset(row.values), until, now):
                self.next_probe[host] = now + 4
            break
        if len(self.pending) < 2 and now < self.seed_until:
            while self.seeds:
                host = self.seeds.pop()
                if (host in self.known and host not in self.pending
                        and host not in self.records and host not in self.deferred):
                    self.queue(host, (), 60, cached=True)
                    return

    def saved_view(self):
        """Expose only current, installed results to DNS workers, never queued hints."""
        known = set(self.known)
        live = {}
        if not self.dirty:
            for host, row in self.records.items():
                if host not in known:
                    continue
                addresses = frozenset(row.values)
                # Already installed, unchanged leases do not have to wait
                # behind an unrelated manual lookup. A direct veto can
                # withdraw an IP before the next batch is ready to publish.
                if ((addresses == self.decisions.dynamic.get(host)
                     and addresses <= self.decisions.net.routes)
                        or (not self.decisions.pending and "direct" in row.values.values())):
                    live[host] = addresses, row.expires
        return known, live

    def tick(self, events=()):
        now = engine.lease_time()
        for host in list(self.active_until):
            if self.active_until[host] <= now:
                self.active_until.pop(host)
        for host, job in list(self.pending.items()):
            if min(job.deadline, job.dns_until) <= now:
                self._cancel(host)
        for host, row in list(self.records.items()):
            if row.expires <= now:
                self._drop(host)
                # A DoH cache entry may have stayed valid until this very
                # tick. Drop it from the kernel, then allow one new probe
                # against a fresh answer. Never authorize a rotated address.
                if (host in self.active_until and host in self.known and host not in self.pending
                        and len(self.deferred) < CAPACITY):
                    self.deferred[host] = row.mode, frozenset(row.values), now + 60
        for host, ips, ttl in sorted(events, key=lambda row: row[0] not in self.known):
            self.queue(host, ips, ttl)
        for host, job in list(self.pending.items()):
            if not job.task.done():
                continue
            del self.pending[host]
            try:
                result = job.task.result()
            except (OSError, ValueError, subprocess.TimeoutExpired, concurrent.futures.CancelledError):
                continue
            if (not result or min(job.deadline, job.dns_until) <= engine.lease_time()
                    or (job.expected and set(result) != job.expected)):
                continue
            until = min(job.dns_until, resolver.expires(host) or job.dns_until)
            if until <= engine.lease_time():
                continue
            self.records[host] = Lease(job.mode, result, min(until, now + 60), until)
            resolver.remember_winner(host, result, self.records[host].expires)
            self.dirty = True
        self._warm(now)
        changed = False
        if self.dirty and (not self.last_apply or now - self.last_apply >= .25):
            self.last_apply = now
            self.dirty = False
            self.decisions.extra = [(dict(target=h, mode=r.mode, expires=r.expires,
                                          saved=h in self.known), r.values)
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
                    evicted = next(iter(self.known))
                    self.known.pop(evicted)
                    self.active_until.pop(evicted, None)
                    self.next_probe.pop(evicted, None)
                    self.deferred.pop(evicted, None)
                self.known[host] = None
                self.active_until[host] = now + ACTIVE_WINDOW
        return changed

    def close(self):
        for host in list(self.pending):
            self._cancel(host)
        self.pool.shutdown(wait=False, cancel_futures=True)
        self.saved_pool.shutdown(wait=False, cancel_futures=True)
