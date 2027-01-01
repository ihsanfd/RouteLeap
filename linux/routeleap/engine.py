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


class DirectUnavailable(NetworkError):
    """A required direct exclusion could not be verified on this network."""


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
        raise ValueError("Expected unique public IP addresses or valid site names. Auto requires a site.")
    return verdict


def validate(rules):
    if not isinstance(rules, list) or len(rules) > MAX_RULES:
        raise ValueError("At most 64 rules are supported.")
    for row in rules:
        if (not isinstance(row, dict) or set(row) != {"target", "mode"}
                or row["mode"] not in ("direct", "tunnel", "auto")
                or not isinstance(row["target"], str)
                or not re.fullmatch("[a-z0-9.:-]{1,253}", row["target"])):
            raise ValueError("Invalid site, address or rule type.")
        if ":" in row["target"] and str(ipaddress.IPv6Address(row["target"])) != row["target"]:
            raise ValueError("Invalid site, address or rule type.")
    verdicts([(r, {}) for r in rules])
    return rules


def addresses(target, *, system_only=False, ipv6=False):
    if ":" in target:
        return [str(ipaddress.IPv6Address(target))] if ipv6 and not system_only else []
    result = _addresses4(target, system_only=system_only)
    if (not ipv6 or system_only or re.fullmatch("[0-9.]+", target)
            or not re.fullmatch("[a-zA-Z0-9][a-zA-Z0-9.-]{0,252}", target)):
        return result
    from .ipv6 import addresses as lookup6
    return result + list(lookup6(target))


def _addresses4(target, *, system_only=False):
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
    remaining = deadline - lease_time()
    if remaining <= 0:
        return False
    family = socket.AF_INET6 if ":" in addr else socket.AF_INET
    with socket.socket(family, socket.SOCK_STREAM) as sock:
        sock.settimeout(min(2.0, remaining))
        # Failure to select the test path is a local error, not a direct-path failure.
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_MARK, mark)
        if mark == TUNNEL_MARK:
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, IFACE.encode() + b"\x00")
        try:
            sock.connect((addr, 443))
            remaining = deadline - lease_time()
            if remaining <= 0:
                return False
            sock.settimeout(min(2.0, remaining))
            with context.wrap_socket(sock, server_hostname=host) as tls:
                return bool(tls.version()) and lease_time() < deadline
        except OSError:
            return False


def candidates(target, profile, endpoints, *, expected=(), direct=False):
    """Require exact observations and recheck both address families before TLS."""
    local6 = getattr(profile, "address6", None)
    want6 = isinstance(local6, str) and (direct or not resolver.prefers_ipv4(target))
    if expected and not any(":" in a for a in expected):
        want6 = False
    ips = addresses(target, ipv6=True) if want6 else addresses(target)
    if expected:
        families = {":" in a for a in expected}
        ips = [a for a in ips if (":" in a) in families]
        if set(ips) != expected:
            return []
    if not ips or len(ips) > 32:
        return []
    for a in ips:
        if a in endpoints or a in (profile.address, local6, resolver.BLOCK_PAGE):
            return []
        if ":" in a:
            from . import ipv6
            if not want6 or not ipv6.public(a):
                return []
        else:
            ip = ipaddress.IPv4Address(a)
            if (not ip.is_global or ip.is_multicast or ip.is_reserved or
                    a.startswith(("192.0.0.", "192.88.99."))):
                return []
    return ips


def allowed_target(address, profile):
    if ":" in address:
        return isinstance(getattr(profile, "address6", None), str)
    return any(ipaddress.IPv4Address(address) in net for net in profile.allowed)


def observe(rule, profile, endpoint, cancelled, skip_auto=False, *, expected=(), deadline=None):
    from . import race
    target, mode = rule["target"], rule["mode"]
    if deadline is None:
        deadline = lease_time() + 15

    def stale():
        return cancelled.is_set() or lease_time() >= deadline

    if stale() or (mode == "auto" and resolver.local_name(target)):
        return {}
    endpoints = endpoint if isinstance(endpoint, frozenset) else frozenset((endpoint,))
    ips = candidates(target, profile, endpoints, expected=expected, direct=mode == "direct")
    expiry = resolver.expires(target)
    if expiry is not None:
        deadline = min(deadline, expiry)
    if stale() or not ips:
        return {}
    try:
        verdicts([(rule, {a: "manual" for a in ips})])
    except ValueError:
        return {}
    if mode != "direct" and not all(allowed_target(a, profile) for a in ips):
        return {a: "failed" for a in ips} if mode == "auto" else {}
    if mode != "auto":
        return {a: "manual" for a in ips}
    if skip_auto:
        return {a: "failed" for a in ips}
    ctx = _tls_context()
    if stale():
        return {}
    now = lease_time()
    direct_until = now + (deadline - now) / 2
    if len(ips) == 1:
        winner = ips[0] if tls_ok(target, ips[0], DIRECT_MARK, ctx, direct_until) else None
    else:
        winner = race.first(target, ips, ctx, DIRECT_MARK, direct_until, cancelled, lease_time)
    if stale():
        return {}
    if winner is not None:
        # A single verified direct path vetoes tunnelling the whole name.
        # Never infer TLS success for any of its other addresses.
        return {a: "direct" if a == winner else "untested" for a in ips}
    # Linux routes by destination. Never promote a name by extrapolating
    # one good tunnel handshake to unverified neighbours on its DNS answer.
    seen = {}
    for a in race.order(ips):
        if stale():
            return {}
        now = lease_time()
        until = now + (deadline - now) / (len(ips) - len(seen))
        seen[a] = "verified" if tls_ok(target, a, TUNNEL_MARK, ctx, until) else "failed"
    return {} if stale() else seen


def separate_conflicts(rows):
    """Only remove blocked peers from an otherwise fully eligible set.

    The Rust engine still verifies every resulting row. A direct or uncertain
    host keeps all its addresses. No new evidence or destination is created.
    """
    def eligible(rule, values):
        return bool(values) and (rule["mode"] == "tunnel" or
            (rule["mode"] == "auto" and all(v == "verified" for v in values.values())))

    reserved = {ip for rule, values in rows if not eligible(rule, values) for ip in values}
    kept, partial = [], set()
    for rule, values in rows:
        if eligible(rule, values) and reserved.intersection(values):
            usable = {ip: state for ip, state in values.items() if ip not in reserved}
            if usable:
                partial.add(rule["target"])
                values = usable
        kept.append((rule, values))
    return kept, partial


class Decisions:
    """Resolve a generation off the control thread, publish its decisions together."""
    def __init__(self, net, endpoints=()):
        self.net = net
        self.endpoints = frozenset(endpoints) | {net.endpoint}
        self.rules = []
        self.rows = []
        self.extra = []
        self.dynamic = {}
        self.dynamic_answers = {}
        self.base_routes = set()
        self.exceptions = set()
        self.reset = False
        self.items = []
        self.learned = 0
        self.next_refresh = 0
        self.jobs = []
        self.pool = futures.ThreadPoolExecutor(max_workers=8)
        self.cancel = None
        self.pending = False
        self.rechecks = {}

    def begin(self, rules, reset=False, refresh=False):
        validate(rules)
        self.abort()
        self.cancel = threading.Event()
        if not refresh:
            # A new direct choice vetoes any *known* matching destination
            # immediately, even when an unrelated TLS job will take seconds.
            # This stage may only withdraw. Grants require the full new batch.
            direct = {r["target"] for r in rules if r["mode"] == "direct"}
            veto = direct.intersection(self.net.routes) if self.rows or self.extra else set()
            for rule, values in self.rows + self.extra:
                name = rule["target"]
                if name in direct or ("expires" in rule and
                                      any(name.endswith("." + parent) for parent in direct)):
                    veto.update(values)
            if reset or veto:
                self.exceptions = self.exceptions | veto
                remove = veto | (getattr(self, "auto_only", set()) if reset else set())
                self.net.apply(self.net.routes - remove, self.exceptions)
            self.items = [{"target": r["target"], "result": "pending"} for r in rules]
            self.learned = 0
        self.rules = rules
        self.reset = reset
        self.deadline = time.monotonic() + 15
        # Always resolve manual exclusions ahead of any potentially slow TLS job.
        self.jobs = [None] * len(rules)
        for i in sorted(range(len(rules)), key=lambda j: ("direct", "tunnel", "auto").index(rules[j]["mode"])):
            r = rules[i]
            if ":" in r["target"] or re.fullmatch("[0-9.]+", r["target"]):
                addr = r["target"]
                ok = addr not in self.endpoints and addr != self.net.profile.address
                if ":" in addr:
                    local6 = getattr(self.net.profile, "address6", None)
                    ok = addr != local6 and (r["mode"] == "direct" or bool(local6))
                elif r["mode"] != "direct":
                    ok &= any(ipaddress.IPv4Address(addr) in n for n in self.net.profile.allowed)
                future = futures.Future()
                future.set_result({addr: "manual"} if ok else {})
                self.jobs[i] = future
            else:
                self.jobs[i] = self.pool.submit(observe, r, self.net.profile, self.endpoints,
                                                self.cancel, reset)
        self.pending = True

    def recheck_name(self, host):
        """A direct reset may ask for a fresh check of one selected site only."""
        if self.pending or self.reset or host in self.rechecks or len(self.rechecks) >= 4:
            return False
        for index, (rule, _) in enumerate(self.rows):
            if rule["target"] != host:
                continue
            if (rule["mode"] == "direct" or resolver.local_name(host)
                    or ":" in host or re.fullmatch("[0-9.]+", host)):
                return False
            cancel = threading.Event()
            end = lease_time() + 12
            task = self.pool.submit(observe, rule, self.net.profile, self.endpoints,
                                    cancel, deadline=end)
            self.rechecks[host] = index, task, cancel, end
            return True
        return False

    def _finish_rechecks(self):
        changed = False
        for host, (index, task, cancel, end) in list(self.rechecks.items()):
            if not task.done() and lease_time() < end:
                continue
            del self.rechecks[host]
            if not task.done() or lease_time() >= end:
                cancel.set()
                task.cancel()
                continue
            try:
                values = task.result()
            except (OSError, ValueError, subprocess.TimeoutExpired, futures.CancelledError):
                continue
            rule, _ = self.rows[index]
            expires = resolver.expires(host)
            if not values or (expires is not None and expires <= lease_time()):
                continue
            self.rows[index] = (rule, values)
            if expires is not None:
                self.next_refresh = min(self.next_refresh,
                                        time.monotonic() + max(1, expires - lease_time() - .5))
            if rule["mode"] == "auto":
                now = lease_time()
                resolver.remember_winner(host, values, min(expires or now + REFRESH, now + REFRESH))
            changed = True
        return changed and self.publish()

    def finish(self):
        if not self.pending:
            return self._finish_rechecks()
        if not all(job.done() for job in self.jobs) and time.monotonic() < self.deadline:
            return False
        rows = []
        for rule, job in zip(self.rules, self.jobs):
            try:
                observed = job.result() if job.done() else {}
            except (OSError, ValueError, subprocess.TimeoutExpired):
                observed = {}
            if rule["mode"] == "direct" and not observed:
                raise DirectUnavailable("Direct exception unavailable. Session stopped to preserve your exclusions.")
            rows.append((rule, observed))
        self.abort()
        self.next_refresh = time.monotonic() + REFRESH
        # Refresh selected names just before their HTTPS answers expire.
        # Never postpone a direct exception's ordinary refresh.
        for rule, values in rows:
            expiry = resolver.expires(rule["target"])
            if expiry is not None:
                if expiry <= lease_time():
                    if rule["mode"] == "direct":
                        raise DirectUnavailable("Direct exception unavailable. Session stopped to preserve your exclusions.")
                    values.clear()
                self.next_refresh = min(self.next_refresh,
                                        time.monotonic() + max(1, expiry - lease_time() - .5))
        self.rows = rows
        self.publish()
        now = lease_time()
        for rule, observations in rows:
            if rule["mode"] == "auto":
                expiry = resolver.expires(rule["target"])
                resolver.remember_winner(rule["target"], observations, min(expiry or now + REFRESH, now + REFRESH))
        return True

    def invalidate_network(self):
        # A new gateway is a new trust context. Do not preserve stale DNS
        # mappings for the duration of the next (possibly slow) generation.
        self.abort()
        literals = {rule["target"] for rule in self.rules
                    if rule["mode"] == "tunnel" and (
                        ":" in rule["target"] or re.fullmatch("[0-9.]+", rule["target"]))}
        self.net.apply(self.net.routes & literals, getattr(self, "exceptions", set()))
        self.rows.clear()
        self.extra.clear()
        self.dynamic.clear()
        self.dynamic_answers.clear()
        self.base_routes.clear()
        self.auto_only = set()
        self.learned = 0
        self.items.clear()
        self.net.next_check = 0

    def withdraw_expired(self):
        """A slow manual generation must not extend a previous address lease."""
        if not self.dynamic and not self.base_routes:
            return
        # A fresh direct or failed observation is a veto, even when the
        # RRset is byte-for-byte identical to a previous verified response.
        now = lease_time()
        live, veto = {}, set()
        for rule, values in self.extra:
            if rule["expires"] <= now:
                continue
            if rule["mode"] == "tunnel" or all(s == "verified" for s in values.values()):
                live[rule["target"]] = set(values)
            else:
                veto.update(values)
        retained = {h: addrs - veto for h, addrs in self.dynamic.items()
                    if live.get(h) == self.dynamic_answers.get(h, addrs) and addrs - veto}
        if retained != self.dynamic or veto.intersection(self.net.routes):
            keep = self.base_routes.union(*retained.values()) - veto
            self.net.apply(self.net.routes & keep, self.exceptions)
            self.dynamic = retained

    def publish(self):
        now = lease_time()
        self.extra = [(r, ips) for r, ips in self.extra if r["expires"] > now]
        rows, partial = separate_conflicts(self.rows + self.extra)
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
                if result in ("tunnel", "conflict") or rule.get("saved"):
                    items.append(dict(target=rule["target"], result=result,
                                      source="learned" if rule["mode"] == "auto" else "scope"))
                continue
            if self.reset and rule["mode"] == "auto":
                result = "pending"
            items.append({"target": rule["target"], "result": result})
        for item in items:
            if item["result"] == "tunnel" and item["target"] in partial:
                item["partial"] = True
        self.net.apply(manual | auto, exceptions)
        self.dynamic_answers = {r["target"]: set(values) for r, values in self.extra
                                if r["target"] in dynamic_routes}
        self.dynamic, self.base_routes = dynamic_routes, base_routes
        self.exceptions, self.auto_only = exceptions, auto - manual
        self.learned, self.items = learned, items
        return True

    def abort(self):
        for _, task, cancel, _ in self.rechecks.values():
            cancel.set()
            task.cancel()
        self.rechecks.clear()
        if self.cancel is not None:
            self.cancel.set()
        for job in self.jobs:
            if job is not None:
                job.cancel()
        self.jobs.clear()
        self.pending = False

    def close(self):
        self.abort()
        self.pool.shutdown(wait=False, cancel_futures=True)
