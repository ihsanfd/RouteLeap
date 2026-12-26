# SPDX-License-Identifier: AGPL-3.0-only
"""Resolver and path observations, with decisions delegated to the shared Rust policy."""
import concurrent.futures as futures
import functools
import ipaddress
import re
import socket
import ssl
import subprocess
import time
import threading

from .network import DIRECT_MARK, TUNNEL_MARK, NetworkError, IFACE
from . import resolver

POLICY = "/usr/lib/routeleap/policy"
MAX_RULES = 64
REFRESH = 60


def lease_time():
    # Include time suspended. A laptop may resume on a different network.
    return time.clock_gettime(time.CLOCK_BOOTTIME)


@functools.lru_cache(maxsize=1)
def _tls_context():
    # The helper lives for one connection. Never mutate this shared context.
    return ssl.create_default_context()


def verdicts(rows):
    text = "".join(" ".join([rule["mode"], rule["target"], *(
        f"{a}={state}" for a, state in values.items())]) + "\n" for rule, values in rows)
    p = subprocess.run([POLICY], input=text, text=True, capture_output=True, timeout=3)
    verdict = p.stdout.splitlines()
    if p.returncode or len(verdict) != len(rows):
        raise ValueError("Expected unique public IPv4 addresses or valid site names. Auto requires a site.")
    return verdict


def validate(rules):
    if not isinstance(rules, list) or len(rules) > MAX_RULES:
        raise ValueError("At most 64 rules are supported.")
    for row in rules:
        if (not isinstance(row, dict) or set(row) != {"target", "mode"}
                or row["mode"] not in ("direct", "tunnel", "auto")
                or not isinstance(row["target"], str)
                or not re.fullmatch("[a-z0-9.-]{1,253}", row["target"])):
            raise ValueError("Invalid site, address or rule type.")
    verdicts([(r, {}) for r in rules])
    return rules


def addresses(target, *, system_only=False):
    try:
        return [str(ipaddress.IPv4Address(target))]
    except ValueError:
        pass
    # Use the system resolver. A stuck DNS backend cannot block disconnect.
    if not re.fullmatch("[a-zA-Z0-9][a-zA-Z0-9.-]{0,252}", target):
        return []
    selected = None if system_only else resolver.lookup(target)
    if selected:
        return list(selected[0])
    try:
        p = subprocess.run(["/usr/bin/getent", "ahostsv4", target],
                           capture_output=True, timeout=3, text=True)
        if p.returncode:
            return resolver.recover_addresses(target, []) if not system_only and p.returncode == 2 else []
        results = list(dict.fromkeys(str(ipaddress.IPv4Address(line.split()[0]))
                                     for line in p.stdout.splitlines() if line.strip()))
        if system_only:
            return results
        return resolver.recover_addresses(target, results) if 1 <= len(results) <= 16 else []
    except (OSError, subprocess.TimeoutExpired, ValueError):
        return []


def peer_candidates(profile):
    """Keep a literal fixed. Hostnames may supply at most four public peers."""
    host = profile.endpoint_host
    try:
        literal = str(ipaddress.IPv4Address(host))
    except ValueError:
        literal = None
    if literal is not None:
        return (literal,) if literal != profile.address else ()
    result = []
    for address in addresses(host, system_only=True):
        ip = ipaddress.IPv4Address(address)
        if (not ip.is_global or ip.is_multicast or ip.is_reserved
                or address.startswith(("192.0.0.", "192.88.99."))
                or address in (profile.address, resolver.BLOCK_PAGE) or address in result):
            continue
        result.append(address)
        if len(result) == 4:
            break
    return tuple(result)


def tls_ok(host, addr, mark, context, deadline):
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.settimeout(max(.01, min(2.0, deadline - lease_time())))
        # Failure to select the test path is a local error, not a direct-path failure.
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_MARK, mark)
        if mark == TUNNEL_MARK:
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, IFACE.encode() + b"\x00")
        try:
            sock.connect((addr, 443))
            if lease_time() >= deadline:
                return False
            sock.settimeout(max(.01, min(2.0, deadline - lease_time())))
            with context.wrap_socket(sock, server_hostname=host) as tls:
                return bool(tls.version())
        except OSError:
            return False


def observe(rule, profile, endpoint, cancelled, skip_auto=False, *, expected=(), deadline=None):
    target, mode = rule["target"], rule["mode"]
    if deadline is None:
        deadline = lease_time() + 15

    def stale():
        return cancelled.is_set() or lease_time() >= deadline

    if stale():
        return {}
    ips = addresses(target)
    expiry = resolver.expires(target)
    if expiry is not None:
        deadline = min(deadline, expiry)
    if stale() or (expected and set(ips) != expected):
        return {}
    endpoints = endpoint if isinstance(endpoint, frozenset) else frozenset((endpoint,))
    if not ips or any(not ipaddress.IPv4Address(a).is_global
                      or ipaddress.IPv4Address(a).is_multicast
                      or a in endpoints or a in (profile.address, resolver.BLOCK_PAGE) for a in ips):
        return {}
    # Recheck before making connections. Ignore any non-public or ambiguous answer.
    try:
        verdicts([(rule, {a: "manual" for a in ips})])
    except ValueError:
        return {}
    if mode != "direct" and not all(any(ipaddress.IPv4Address(a) in net
                                          for net in profile.allowed) for a in ips):
        return {a: "failed" for a in ips} if mode == "auto" else {}
    if mode != "auto":
        return {a: "manual" for a in ips}
    if skip_auto:
        return {a: "failed" for a in ips}
    ctx = _tls_context()
    seen = {}
    for a in ips:
        if stale():
            return {}
        if tls_ok(target, a, DIRECT_MARK, ctx, deadline):
            seen[a] = "direct"
        elif not stale() and tls_ok(target, a, TUNNEL_MARK, ctx, deadline):
            seen[a] = "verified"
        else:
            seen[a] = "failed"
    return {} if stale() else seen


class Decisions:
    """Resolve a generation off the control thread, publish its decisions together."""
    def __init__(self, net, endpoints=()):
        self.net = net
        self.endpoints = frozenset(endpoints) | {net.endpoint}
        self.rules = []
        self.rows = []
        self.extra = []
        self.dynamic = {}
        self.base_routes = set()
        self.reset = False
        self.items = []
        self.learned = 0
        self.next_refresh = 0
        self.jobs = []
        self.pool = futures.ThreadPoolExecutor(max_workers=8)
        self.cancel = None
        self.pending = False

    def begin(self, rules, reset=False, refresh=False):
        validate(rules)
        self.abort()
        self.cancel = threading.Event()
        if not refresh:
            # Keep the old generation in place until a new one has resolved.
            # A reset only removes automatic routes and preserves explicit rules.
            if reset:
                self.net.apply(self.net.routes - getattr(self, "auto_only", set()),
                               getattr(self, "exceptions", set()))
            self.items = [{"target": r["target"], "result": "pending"} for r in rules]
            self.learned = 0
        self.rules = rules
        self.reset = reset
        self.deadline = time.monotonic() + 15
        # Always resolve manual exclusions ahead of any potentially slow TLS job.
        self.jobs = [None] * len(rules)
        for i in sorted(range(len(rules)), key=lambda j: ("direct", "tunnel", "auto").index(rules[j]["mode"])):
            r = rules[i]
            if re.fullmatch("[0-9.]+", r["target"]):
                addr = r["target"]
                ok = addr not in self.endpoints and addr != self.net.profile.address
                if r["mode"] != "direct":
                    ok &= any(ipaddress.IPv4Address(addr) in n for n in self.net.profile.allowed)
                future = futures.Future()
                future.set_result({addr: "manual"} if ok else {})
                self.jobs[i] = future
            else:
                self.jobs[i] = self.pool.submit(observe, r, self.net.profile, self.endpoints,
                                                self.cancel, reset)
        self.pending = True

    def finish(self):
        if not self.pending:
            return False
        if not all(job.done() for job in self.jobs) and time.monotonic() < self.deadline:
            return False
        rows = []
        for rule, job in zip(self.rules, self.jobs):
            try:
                observed = job.result() if job.done() else {}
            except (OSError, ValueError, subprocess.TimeoutExpired):
                observed = {}
            if rule["mode"] == "direct" and not observed:
                raise NetworkError("Direct exception unavailable. Session stopped to preserve your exclusions.")
            rows.append((rule, observed))
        self.abort()
        self.next_refresh = time.monotonic() + REFRESH
        # Refresh selected names just before their HTTPS answers expire.
        # Never postpone a direct exception's ordinary refresh.
        for rule, values in rows:
            expiry = resolver.expires(rule["target"])
            if expiry is not None:
                if expiry <= lease_time():
                    values.clear()
                self.next_refresh = min(self.next_refresh,
                                        time.monotonic() + max(1, expiry - lease_time() - .5))
        self.rows = rows
        self.publish()
        return True

    def withdraw_expired(self):
        """A slow manual generation must not extend a previous address lease."""
        if not self.dynamic:
            return
        live = {r["target"]: set(values) for r, values in self.extra
                if r["expires"] > lease_time()}
        retained = {h: addrs for h, addrs in self.dynamic.items() if live.get(h) == addrs}
        if retained != self.dynamic:
            keep = self.base_routes.union(*retained.values())
            self.net.apply(self.net.routes & keep, self.exceptions)
            self.dynamic = retained

    def publish(self):
        now = lease_time()
        self.extra = [(r, ips) for r, ips in self.extra if r["expires"] > now]
        rows = self.rows + self.extra
        results = verdicts(rows)
        manual, auto, exceptions = set(), set(), set()
        learned = 0
        items = []
        dynamic_routes, base_routes = {}, set()
        for idx, ((rule, observations), result) in enumerate(zip(rows, results)):
            dynamic = idx >= len(self.rows)
            if result == "tunnel":
                if dynamic:
                    dynamic_routes[rule["target"]] = set(observations)
                else:
                    base_routes.update(observations)
                if rule["mode"] == "auto":
                    auto.update(observations)
                    learned += 1
                else:
                    manual.update(observations)
            elif not dynamic:
                exceptions.update(observations)
            if dynamic:
                if result in ("tunnel", "conflict"):
                    items.append(dict(target=rule["target"], result=result,
                                      source="learned" if rule["mode"] == "auto" else "scope"))
                continue
            if self.reset and rule["mode"] == "auto":
                result = "pending"
            items.append({"target": rule["target"], "result": result})
        self.net.apply(manual | auto, exceptions)
        self.dynamic, self.base_routes = dynamic_routes, base_routes
        self.exceptions, self.auto_only = exceptions, auto - manual
        self.learned, self.items = learned, items
        return True

    def abort(self):
        if self.cancel is not None:
            self.cancel.set()
        for job in self.jobs:
            job.cancel()
        self.jobs.clear()
        self.pending = False

    def close(self):
        self.abort()
        self.pool.shutdown(wait=False, cancel_futures=True)
