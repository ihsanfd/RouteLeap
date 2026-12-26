# SPDX-License-Identifier: AGPL-3.0-only
"""Resolver and path observations, with decisions delegated to the shared Rust policy."""
import concurrent.futures as futures
import ipaddress
import re
import socket
import ssl
import subprocess
import time
import threading

from .network import DIRECT_MARK, TUNNEL_MARK, NetworkError, IFACE

POLICY = "/usr/lib/routeleap/policy"
MAX_RULES = 64
REFRESH = 60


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


def addresses(target):
    try:
        return [str(ipaddress.IPv4Address(target))]
    except ValueError:
        pass
    # Use the system resolver. A stuck DNS backend cannot block disconnect.
    if not re.fullmatch("[a-zA-Z0-9][a-zA-Z0-9.-]{0,252}", target):
        return []
    try:
        p = subprocess.run(["/usr/bin/getent", "ahostsv4", target],
                           capture_output=True, timeout=3, text=True)
        if p.returncode:
            return []
        results = list(dict.fromkeys(str(ipaddress.IPv4Address(line.split()[0]))
                                     for line in p.stdout.splitlines() if line.strip()))
        return results if len(results) <= 16 else []
    except (OSError, subprocess.TimeoutExpired, ValueError):
        return []


def tls_ok(host, addr, mark, context):
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.settimeout(2.0)
        # Failure to select the test path is a local error, not a direct-path failure.
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_MARK, mark)
        if mark == TUNNEL_MARK:
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, IFACE.encode() + b"\x00")
        try:
            sock.connect((addr, 443))
            with context.wrap_socket(sock, server_hostname=host) as tls:
                return bool(tls.version())
        except OSError:
            return False


def observe(rule, profile, endpoint, cancelled, skip_auto=False):
    target, mode = rule["target"], rule["mode"]
    if cancelled.is_set():
        return {}
    ips = addresses(target)
    if not ips or any(not ipaddress.IPv4Address(a).is_global
                      or ipaddress.IPv4Address(a).is_multicast
                      or a in (profile.address, endpoint) for a in ips):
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
    ctx = ssl.create_default_context()
    seen = {}
    for a in ips:
        if cancelled.is_set():
            return {}
        if tls_ok(target, a, DIRECT_MARK, ctx):
            seen[a] = "direct"
        elif not cancelled.is_set() and tls_ok(target, a, TUNNEL_MARK, ctx):
            seen[a] = "verified"
        else:
            seen[a] = "failed"
    return seen


class Decisions:
    """Resolve a generation off the control thread, publish its decisions together."""
    def __init__(self, net):
        self.net = net
        self.rules = []
        self.rows = []
        self.extra = []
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
                ok = addr not in (self.net.endpoint, self.net.profile.address)
                if r["mode"] != "direct":
                    ok &= any(ipaddress.IPv4Address(addr) in n for n in self.net.profile.allowed)
                future = futures.Future()
                future.set_result({addr: "manual"} if ok else {})
                self.jobs[i] = future
            else:
                self.jobs[i] = self.pool.submit(observe, r, self.net.profile, self.net.endpoint,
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
        self.rows = rows
        self.publish()
        return True

    def publish(self):
        rows = self.rows + self.extra
        results = verdicts(rows)
        manual, auto, exceptions = set(), set(), set()
        learned = 0
        items = []
        for idx, ((rule, observations), result) in enumerate(zip(rows, results)):
            dynamic = idx >= len(self.rows)
            if result == "tunnel":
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
