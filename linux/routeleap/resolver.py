# SPDX-License-Identifier: AGPL-3.0-only
"""Opt-in DNS-over-HTTPS for selected public IPv4 questions only.

One process per session. The proxy and the policy worker share the same validated
answer for its short lifetime. All errors fall back to the existing resolver.
"""
from collections import OrderedDict, deque
import functools
import http.client
import ipaddress
import socket
import ssl
import threading
import time
from typing import NamedTuple

import dns.exception
import dns.flags
import dns.message
import dns.rcode
import dns.rdataclass
import dns.rdatatype

from .filters import protected, public_name

IPS = ("1.1.1.1", "1.0.0.1")
HOST = "cloudflare-dns.com"
PATH = "/dns-query"
PORT = 443
TIMEOUT = 2.0
_MIME = "application/dns-message"
_lock = threading.Lock()
_cache = OrderedDict()
_pending = {}
_evidence = OrderedDict()
_winners = OrderedDict()
_retries = deque()
# src/automatic.rs::known_block_page. Never reinterpret private DNS or ad sinkholes.
BLOCK_PAGE = "195.175.254.2"


class _Policy(NamedTuple):
    exact: frozenset = frozenset()
    direct: frozenset = frozenset()
    children: frozenset = frozenset()
    known: frozenset = frozenset()
    doh: bool = False
    recover: bool = False
    prefer_ipv4: bool = False
    filters: object = None
    local_suffixes: tuple = ()


_policy = _Policy()


def _now():
    return time.clock_gettime(time.CLOCK_BOOTTIME)


def configure(enabled, rules, scopes, *, recover=False, prefer_ipv4=False, filters=None, known=()):
    global _policy
    if any(type(value) is not bool for value in (enabled, recover, prefer_ipv4)):
        raise ValueError("Invalid encrypted DNS option.")
    exact, direct, children = set(), set(), set()
    if enabled or recover or prefer_ipv4:
        for rule in rules:
            name = rule["target"]
            if public_name(name) and not protected(name):
                if rule["mode"] in ("auto", "tunnel"):
                    exact.add(name)
                elif rule["mode"] == "direct":
                    direct.add(name)
        if scopes:
            from .discovery import valid_scopes
            children = valid_scopes(scopes, rules) & exact
    from .monitor import resolver_scope
    suffixes = resolver_scope()[1]
    with _lock:
        _policy = _Policy(frozenset(exact), frozenset(direct), frozenset(children),
                          frozenset(known), enabled, recover, prefer_ipv4, filters, suffixes)
        _cache.clear()
        _evidence.clear()
        _winners.clear()
        _retries.clear()
        for wait in _pending.values():
            wait.set()
        _pending.clear()


def forget(host):
    global _policy
    with _lock:
        _cache.pop(host, None)
        _winners.pop(host, None)
        _evidence.pop(host, None)
        if host in _policy.known:
            _policy = _policy._replace(known=_policy.known - {host})
            for wait in _pending.values():
                wait.set()
            _pending.clear()


def remember_winner(host, values, until):
    """Only the accepted generation can publish a validated direct TLS peer."""
    winners = [a for a, state in values.items() if state == "direct"]
    with _lock:
        _winners.pop(host, None)
        if (len(winners) != 1 or not all(v in ("direct", "untested") for v in values.values())
                or until <= _now() or host in _policy.direct):
            return
        winner = winners[0]
        # A and AAAA answers are delivered independently. Preference is local
        # to the exact RRset that contains the winner, never cross-family.
        addresses = frozenset(a for a in values if (":" in a) == (":" in winner))
        if len(addresses) > 1:
            _winners[host] = (winner, addresses, min(until, _now() + 60))
            if len(_winners) > 192:
                _winners.popitem(last=False)


def preferred(host, addresses):
    with _lock:
        row = _winners.get(host)
        if row is None:
            return None
        winner, expected, until = row
        if addresses and (":" in winner) != (":" in addresses[0]):
            return None
        if until <= _now() or frozenset(addresses) != expected:
            del _winners[host]
            return None
        return winner


def clear_winner(host):
    with _lock:
        _winners.pop(host, None)


def local_name(host, policy=None):
    policy = policy or _policy
    return (host == "wpad" or host.startswith("wpad.") or
            any(not suffix or host == suffix or host.endswith("." + suffix)
                for suffix in policy.local_suffixes))


def _selected(host, policy):
    if not public_name(host) or protected(host) or local_name(host, policy):
        return False
    if policy.filters and policy.filters.blocked(host):
        return False
    if host in policy.direct or any(host.endswith("." + parent) for parent in policy.direct):
        return False
    return host in policy.exact or any(host.endswith("." + parent) for parent in policy.children)


def note_ipv4(host, ttl):
    """Only observed public A answers justify hiding a dual-stack alternative."""
    policy = _policy
    if not policy.prefer_ipv4 or not _selected(host, policy):
        return
    with _lock:
        if policy is _policy:
            if ttl <= 0:
                _evidence.pop(host, None)
            else:
                _evidence[host] = _now() + min(60, ttl)
                _evidence.move_to_end(host)
                if len(_evidence) > 256:
                    _evidence.popitem(last=False)


def prefers_ipv4(host):
    policy = _policy
    if not policy.prefer_ipv4 or not _selected(host, policy):
        return False
    with _lock:
        addresses, until = _cache.get(host, (None, 0))
        return policy is _policy and bool(_evidence.get(host, 0) > _now() or
                                          (addresses and until > _now()))


def observation(question, reply):
    """Follow only the queried name's answer chain, never authority/additional glue."""
    if (reply.rcode() != dns.rcode.NOERROR or reply.flags & dns.flags.TC
            or question.rdtype != dns.rdatatype.A or question.rdclass != dns.rdataclass.IN):
        return None
    name = question.name
    original = name.to_text(omit_final_dot=True).lower()
    ttl = 300
    for _ in range(9):
        label = name.to_text(omit_final_dot=True).lower()
        if not public_name(label) or protected(label):
            return None
        rrsets = [s for s in reply.answer if s.name == name and s.rdclass == dns.rdataclass.IN
                  and s.rdtype in (dns.rdatatype.A, dns.rdatatype.CNAME)]
        if len(rrsets) != 1:
            return None
        records = rrsets[0]
        ttl = min(ttl, records.ttl)
        if ttl <= 0 or not 1 <= len(records) <= 16:
            return None
        if records.rdtype == dns.rdatatype.CNAME:
            name = records[0].target
            continue
        addresses = tuple(record.address for record in records)
        for address in addresses:
            ip = ipaddress.IPv4Address(address)
            if (address == BLOCK_PAGE or not ip.is_global or ip.is_multicast or ip.is_reserved
                    or address.startswith(("192.0.0.", "192.88.99."))):
                return None
        return original, addresses, ttl
    return None


@functools.lru_cache(maxsize=1)
def _context():
    return ssl.create_default_context()


def _remaining(deadline):
    left = deadline - _now()
    if left <= 0:
        raise TimeoutError()
    return left


def _post(address, wire, deadline):
    """Connect by literal only. Never auto-open another socket, follow redirects or use a proxy."""
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.settimeout(_remaining(deadline))
        sock.connect((address, PORT))
        sock.settimeout(_remaining(deadline))
        with _context().wrap_socket(sock, server_hostname=HOST) as tls:
            conn = http.client.HTTPConnection(HOST, PORT)
            conn.auto_open = False
            conn.sock = tls
            tls.settimeout(_remaining(deadline))
            conn.request("POST", PATH, body=wire, headers={
                "Content-Type": _MIME, "Accept": _MIME, "Connection": "close",
            })
            tls.settimeout(_remaining(deadline))
            with conn.getresponse() as reply:
                if (reply.status != 200 or reply.getheader("Content-Type", "").lower().strip() != _MIME
                        or reply.getheader("Content-Encoding", "identity") != "identity"):
                    raise ValueError("Unexpected DNS response")
                age = int(reply.getheader("Age", "0"))
                if age < 0:
                    raise ValueError("Invalid DNS age")
                data = bytearray()
                while len(data) < 65536:
                    _remaining(deadline)
                    chunk = reply.read1(65536 - len(data))
                    if not chunk:
                        break
                    data.extend(chunk)
                if not 12 <= len(data) <= 65535:
                    raise ValueError("Invalid DNS body")
                return bytes(data), age


def _fetch(host, deadline, policy):
    # Rebuild from the name alone. No original ID, EDNS client subnet, flags,
    # cookies or other client options are passed to the HTTPS endpoint.
    question = dns.message.make_query(host, dns.rdatatype.A, use_edns=False)
    for i, address in enumerate(IPS):
        now = _now()
        if now >= deadline or policy is not _policy:
            break
        try:
            data, age = _post(address, question.to_wire(), now + (deadline - now) / (len(IPS) - i))
            reply = dns.message.from_wire(data)
            if not question.is_response(reply):
                continue
            valid = observation(question.question[0], reply)
            if valid and valid[2] > age and _now() < deadline:
                return valid[1], min(60, valid[2] - age)
        except (OSError, EOFError, ValueError, dns.exception.DNSException, http.client.HTTPException):
            continue
    return None


def _cached(host):
    addresses, until = _cache.get(host, (None, 0))
    ttl = int(until - _now())
    if ttl > 0:
        return (addresses, ttl) if addresses else None
    _cache.pop(host, None)
    return False


def expires(host):
    """An absolute deadline for the policy worker, including suspend time."""
    with _lock:
        addresses, until = _cache.get(host, (None, 0))
        return until if addresses else None


def lookup(host):
    """Return (public IPv4 tuple, seconds remaining) or None for local resolution."""
    policy = _policy
    if not policy.doh or not _selected(host, policy):
        return None
    return _resolve(host, policy)


def recovery(host, addresses):
    """Only selected exact names or previously verified hints may leave the stub.

    A scope is not blanket permission to disclose nonexistent subdomains. Never
    substitute for a local/private address, a mixed response or an ad sinkhole.
    """
    policy = _policy
    if not policy.recover or (addresses and set(addresses) != {BLOCK_PAGE}):
        return None
    if host not in policy.exact and host not in policy.known:
        return None
    if not _selected(host, policy._replace(exact=policy.exact | policy.known)):
        return None
    return _resolve(host, policy, retry=True)


def recover_addresses(host, addresses):
    result = recovery(host, addresses)
    return list(result[0]) if result else addresses


def _resolve(host, policy, retry=False):
    with _lock:
        if policy is not _policy:
            return None
        cached = _cached(host)
        if cached is not False:
            return cached
        wait = _pending.get(host)
        if wait is None:
            if len(_pending) >= 8:
                return None
            if retry:
                now = _now()
                while _retries and _retries[0] <= now - 1:
                    _retries.popleft()
                if len(_retries) >= 4 or len(_pending) >= 2:
                    return None
                _retries.append(now)
            _pending[host] = ready = threading.Event()
    if wait is not None:
        wait.wait(TIMEOUT)
        with _lock:
            return (_cached(host) or None) if policy is _policy else None
    result = None
    try:
        result = _fetch(host, _now() + TIMEOUT, policy)
    finally:
        with _lock:
            if policy is _policy:
                # A short failure interval prevents retries per packet and keeps
                # the policy worker on the same fallback as the application.
                addresses, ttl = result or (None, 15 if retry else 3)
                _cache[host] = addresses, _now() + ttl
                if len(_cache) > 256:
                    _cache.popitem(last=False)
                _pending.pop(host, None)
            ready.set()
    return result if policy is _policy else None
