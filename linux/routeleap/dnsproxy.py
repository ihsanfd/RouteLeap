# SPDX-License-Identifier: AGPL-3.0-only
"""Optional per-user DNS view of the systemd-resolved IPv4 stubs.

No changes to resolver settings. Loopback ports are translated statelessly in
OUTPUT: a cached UDP tuple must not continue pointing at a dead proxy after a
crash. A short nft element lease expires even if this process is stopped.
"""
from collections import OrderedDict
from concurrent.futures import ThreadPoolExecutor
import ipaddress
import math
import os
from pathlib import Path
import pwd
import secrets
import selectors
import socket
import subprocess
import sys
import threading
import time

import dns.exception
import dns.flags
import dns.message
import dns.name
import dns.opcode
import dns.rcode
import dns.rdataclass
import dns.rdatatype
import dns.rrset

from .filters import Filters
from . import resolver

_STUBS = ("127.0.0.53", "127.0.0.54")
_LEASE = 9
_WORKERS = 16  # UDP retains its full budget, even with a busy TCP listener.
_TCP_WORKERS = 8
_TCP_CLIENTS = 64
_FRAME_LIMIT = 8
_FRAME_TIMEOUT = 3
_MAX_OBS = 256
_SAVED_WAIT = 2.5
_STUB_BUDGET = 3.0
_MAX_CHANGES = 512


class StubPending(RuntimeError):
    """The configured systemd stub is still waiting for its listeners."""


def _stubs(uid):
    """Don't install a redirect without a trusted, separate upstream on both transports."""
    trusted = {0}
    try:
        trusted.add(pwd.getpwnam("systemd-resolve").pw_uid)
    except KeyError:
        pass
    addresses = set(_STUBS)
    for proto, state in (("tcp", "0A"), ("udp", "07")):
        found = set()
        with Path("/proc/net/" + proto).open("r", encoding="ascii") as table:
            next(table)
            for line in table:
                row = line.split()
                addr, port = row[1].split(":")
                if port != "0035" or row[3] != state:
                    continue
                address = socket.inet_ntoa(int(addr, 16).to_bytes(4, sys.byteorder))
                if address in _STUBS:
                    if int(row[7]) not in trusted or int(row[7]) == uid:
                        raise RuntimeError("The DNS stub must run separately from the desktop user.")
                    found.add(address)
        addresses.intersection_update(found)
    if not addresses:
        # An explicitly configured local resolver may be starting late at
        # sign-in. An unsupported configuration or wrong owner is not transient.
        with Path("/etc/resolv.conf").open("rb") as conf:
            raw = conf.read(65537)
        if len(raw) <= 65536 and any(line.split()[:2] == [b"nameserver", stub.encode()]
                                       for line in raw.splitlines() for stub in _STUBS):
            raise StubPending("Waiting for the local DNS service to start.")
        raise RuntimeError("DNS filtering needs a local systemd-resolved IPv4 stub on UDP and TCP.")
    return sorted(addresses)


def _nft(script):
    try:
        subprocess.run(["/usr/sbin/nft", "-f", "-"], input=script, text=True, check=True,
                       capture_output=True, timeout=2, env={"PATH": "/usr/sbin:/usr/bin", "LC_ALL": "C"})
    except (OSError, subprocess.SubprocessError):
        raise RuntimeError("Cannot manage RouteLeap's temporary DNS rules.") from None


def _redirect(table, uid, port):
    rules = [
        f"create table {table}",
        f"add set {table} online {{ type ipv4_addr; flags timeout; timeout {_LEASE}s; }}",
        f"add chain {table} local_out {{ type filter hook output priority raw; policy accept; }}",
        f"add chain {table} local_in {{ type filter hook input priority filter; policy accept; }}",
    ]
    for proto in ("udp", "tcp"):
        # Refuse direct access to the listener before mapping the selected UID.
        # Rewrite only loopback traffic. Root's forwarded queries bypass this hook.
        rules += [
            f'add rule {table} local_in iifname != "lo" ip daddr @online {proto} dport {port} drop',
            f"add rule {table} local_out ip daddr @online {proto} dport {port} drop",
            f"add rule {table} local_out ip saddr @online ip daddr 127.0.0.0/8 "
            f"{proto} sport {port} {proto} sport set 53 return",
            f"add rule {table} local_out meta skuid {uid} ip saddr 127.0.0.0/8 "
            f"ip daddr @online {proto} dport 53 {proto} dport set {port}",
        ]
    return "\n".join(rules) + "\n"


def _answer(question, code):
    reply = dns.message.make_response(question)
    reply.flags |= dns.flags.RA
    reply.set_rcode(code)
    return reply.to_wire()


def _wire(request, reply, tcp):
    size = 65535 if tcp else max(512, min(4096, request.payload))
    return reply.to_wire(max_size=size, prefer_truncation=True)


def _order_answer(request, reply, raw, tcp):
    """Prefer a proven direct peer without creating, dropping or pinning any IP."""
    q = request.question[0]
    if (q.rdclass != dns.rdataclass.IN or q.rdtype not in (dns.rdatatype.A, dns.rdatatype.AAAA)
            or reply.rcode() != dns.rcode.NOERROR or reply.flags & (dns.flags.AD | dns.flags.TC)
            or request.ednsflags & dns.flags.DO or request.flags & dns.flags.CD
            or len(reply.answer) != 1 or reply.authority or reply.additional):
        return raw
    records = reply.answer[0]
    if (records.name != q.name or records.rdtype != q.rdtype or records.rdclass != q.rdclass
            or not records.ttl):
        return raw
    addresses = tuple(r.address for r in records)
    host = q.name.to_text(omit_final_dot=True).lower()
    if q.rdtype == dns.rdatatype.AAAA and resolver.prefers_ipv4(host):
        return raw
    winner = resolver.preferred(host, addresses)
    if not winner or addresses[0] == winner:
        return raw
    # dnspython shuffles RRsets on serialization unless explicitly disabled.
    ordered = [winner, *(a for a in addresses if a != winner)]
    reply.answer[0] = dns.rrset.from_text(q.name, records.ttl, q.rdclass, q.rdtype, *ordered)
    size = 65535 if tcp else max(512, min(4096, request.payload))
    try:
        return reply.to_wire(max_size=size, want_shuffle=False)
    except dns.exception.DNSException:
        return raw


def _local_answer(request, reply, raw, tcp):
    """Handle only simple unsigned answers. Preserve signed and aliased data."""
    q = request.question[0]
    if (q.rdclass != dns.rdataclass.IN or reply.flags & (dns.flags.AD | dns.flags.TC)
            or request.ednsflags & dns.flags.DO or request.flags & dns.flags.CD
            or len(reply.answer) > 1 or any(s.rdtype == dns.rdatatype.RRSIG
                                            for s in reply.authority + reply.additional)):
        return raw, None
    host = q.name.to_text(omit_final_dot=True).lower()
    if reply.rcode() == dns.rcode.NXDOMAIN and not reply.answer and q.rdtype == dns.rdatatype.A:
        return raw, resolver.recovery(host, [])
    if reply.rcode() != dns.rcode.NOERROR or not reply.answer:
        return raw, None
    records = reply.answer[0]
    if records.name != q.name or records.rdtype != q.rdtype or records.rdclass != q.rdclass:
        return raw, None
    if q.rdtype == dns.rdatatype.A:
        if len(records) == 1 and records[0].address == resolver.BLOCK_PAGE:
            return raw, resolver.recovery(host, [resolver.BLOCK_PAGE])
        return raw, None
    if not resolver.prefers_ipv4(host):
        return raw, None
    if q.rdtype == dns.rdatatype.AAAA:
        # NODATA rather than NXDOMAIN: IPv4 questions remain valid.
        if all(ip.is_global and not ip.is_multicast for ip in
               (ipaddress.IPv6Address(row.address) for row in records)):
            return _answer(request, dns.rcode.NOERROR), None
    if q.rdtype in (dns.rdatatype.HTTPS, dns.rdatatype.SVCB):
        # Modify only the optional ipv6hint on the same service. Mandatory
        # hints, alias targets, ECH, ALPN, IPv4 hints and ports are preserved.
        changed = []
        for row in records:
            if (6 in row.params and row.priority and row.target in (dns.name.root, q.name)
                    and not (0 in row.params and 6 in row.params[0].keys)):
                changed.append((row, row.replace(params={k: v for k, v in row.params.items() if k != 6})))
        if changed:
            for old, new in changed:
                records.remove(old)
                records.add(new)
            return _wire(request, reply, tcp), None
    return raw, None


def _read(sock, n, deadline):
    buf = bytearray()
    while len(buf) < n:
        left = deadline - time.monotonic()
        if left <= 0:
            raise TimeoutError()
        sock.settimeout(left)
        piece = sock.recv(n - len(buf))
        if not piece:
            raise EOFError()
        buf += piece
    return bytes(buf)


def _frame(sock, deadline=None):
    if deadline is None:
        deadline = time.monotonic() + _STUB_BUDGET
    return _read(sock, int.from_bytes(_read(sock, 2, deadline), "big"), deadline)


def _timeout(sock, deadline):
    left = deadline - time.monotonic()
    if left <= 0:
        raise TimeoutError()
    sock.settimeout(left)


def _upstream(stub, data, tcp, *, deadline=None):
    # systemd-resolved owns DNS server order, split DNS, IPv6 link-local
    # scopes and DNSSEC. The two loopback stubs are NOT interchangeable.
    if deadline is None:
        deadline = time.monotonic() + _STUB_BUDGET * 2 / 3
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM if tcp else socket.SOCK_DGRAM) as sock:
        _timeout(sock, deadline)
        sock.connect((stub, 53))
        _timeout(sock, deadline)
        if tcp:
            sock.sendall(len(data).to_bytes(2, "big") + data)
            return _frame(sock, deadline)
        sock.send(data)
        _timeout(sock, deadline)
        return sock.recv(65535)


def _local_query(stub, data, tcp, request, current):
    """Retry a transient stub failure once, within the original total budget."""
    end = time.monotonic() + _STUB_BUDGET
    for attempt in range(2):
        if not current() or time.monotonic() >= end:
            raise TimeoutError()
        try:
            raw = (_upstream(stub, data, tcp) if not attempt else
                   _upstream(stub, data, True, deadline=end))
        except (TimeoutError, ConnectionError, EOFError):
            if attempt:
                raise
            continue
        reply = dns.message.from_wire(raw)
        if not request.is_response(reply) or not current() or time.monotonic() >= end:
            raise ValueError("Stale DNS response")
        # Forward truncated UDP unchanged so the caller can use TCP with its
        # own EDNS size limit. Never turn a refusal or negative into a retry.
        if attempt or reply.flags & dns.flags.TC or reply.rcode() != dns.rcode.SERVFAIL:
            if attempt and not tcp and len(raw) > max(512, min(4096, request.payload)):
                # A stream retry may exceed the original datagram budget.
                # Return a small TC reply, never a partial RRset or observation.
                truncated = dns.message.make_response(request)
                truncated.flags |= dns.flags.RA | dns.flags.TC
                return truncated.to_wire(), truncated
            return raw, reply
    raise TimeoutError()


class _Stream:
    """A bounded length-prefixed DNS stream owned by the selector thread."""
    def __init__(self, epoch, now):
        self.epoch = epoch
        self.label = []
        self.left = _FRAME_LIMIT
        self.deadline = now + _FRAME_TIMEOUT
        self.frame = bytearray()
        self.size = 2
        self.task = self.reply = None

    def receive(self, sock):
        # Read exactly one frame. Pipelined bytes remain in the kernel until
        # this answer is sent, preserving order without a per-client queue.
        chunk = sock.recv(self.size - len(self.frame))
        if not chunk:
            raise EOFError()
        self.frame.extend(chunk)
        if len(self.frame) < self.size:
            return None
        if self.size == 2:
            length = int.from_bytes(self.frame, "big")
            if length < 12:
                raise ValueError("Short DNS message")
            self.size += length
            return None
        data = bytes(self.frame[2:])
        self.frame.clear()
        self.size = 2
        return data


class DNSProxy:
    def __init__(self, uid, ads=False, trackers=False, custom=""):
        if type(uid) is not int or not 0 < uid < 4294967295:
            raise ValueError("DNS filtering requires a desktop user.")
        self.uid = uid
        self.filters = Filters(ads, trackers, custom)
        self.table = f"ip rldns_{uid}_{secrets.token_hex(6)}"
        self._stop = threading.Event()
        self._lock = threading.RLock()
        self._pending = OrderedDict()
        self._applied = threading.Condition(self._lock)
        self._waiting = threading.BoundedSemaphore(_WORKERS // 4)
        self._saved = set()
        self._live = {}
        self.dual_stack = False
        self._epoch = self._floor = 0
        self._changed = {}
        self._rules = {}
        self._learning = None
        self._blocked = self._seen = 0
        self._slots = threading.BoundedSemaphore(_WORKERS)
        self._tcp_slots = threading.BoundedSemaphore(_TCP_WORKERS)
        self._clients = {}
        self._wake_read = self._wake_write = None
        self._sockets = []
        self._thread = self._pool = self._selector = None
        self._installed = False
        self._expires = 0

    def update(self, ads, trackers, custom):
        policy = Filters(ads, trackers, custom)
        with self._lock:
            self.filters = policy
            self._invalidate_locked()

    def invalidate(self):
        # The worker pool can still be resolving answers from an old uplink.
        with self._lock:
            self._invalidate_locked()

    def reconfigure(self, rules, scopes, learning, reset=False):
        """Cancel a name and its descendants only when their rule changed."""
        new = {r["target"]: (r["mode"], r["target"] in scopes) for r in rules}
        with self._lock:
            changed = {h for h in self._rules.keys() | new.keys()
                       if self._rules.get(h) != new.get(h)}
            broad = reset or learning != self._learning
            self._learning, self._rules = learning, new
            if broad or len(self._changed.keys() | changed) > _MAX_CHANGES:
                self._invalidate_locked()
            elif changed:
                prior = self._epoch
                self._changed.update(dict.fromkeys(changed, prior + 1))
                self._epoch += 1
                for host in list(self._pending):
                    if not self._current(host, prior):
                        del self._pending[host]
                for host in list(self._saved):
                    if not self._current(host, prior):
                        self._saved.discard(host)
                        self._live.pop(host, None)
                self._applied.notify_all()

    def _current(self, host, epoch):
        with self._lock:
            if self._stop.is_set() or epoch < self._floor:
                return False
            if epoch == self._epoch:
                return True
            while host:
                if self._changed.get(host, 0) > epoch:
                    return False
                host = host.partition(".")[2]
            return True

    def _invalidate_locked(self):
        self._epoch += 1
        self._floor = self._epoch
        self._changed.clear()
        self._pending.clear()
        self._saved.clear()
        self._live.clear()
        self._applied.notify_all()

    def watch_saved(self, saved, live):
        """Publish a snapshot from the helper after committing kernel routes."""
        with self._applied:
            if self._saved != saved or self._live != live:
                self._saved, self._live = set(saved), dict(live)
                self._applied.notify_all()

    def _wait_for_saved(self, host, addresses, ttl, epoch):
        # This is a best-effort head start only for a saved name and a new
        # RRset. Keep at least three quarters of the DNS workers independent.
        # Never hold the helper thread or extend the upstream DNS lifetime.
        def ready():
            if not self._current(host, epoch) or host not in self._saved:
                return True
            active, until = self._live.get(host, ((), 0))
            ipv6 = ":" in addresses[0]
            return (until > resolver._now() and
                    {a for a in active if (":" in a) == ipv6} == set(addresses))

        with self._applied:
            if ttl > 1 and not ready() and self._waiting.acquire(False):
                try:
                    self._applied.wait_for(ready, timeout=min(_SAVED_WAIT, ttl - 1))
                finally:
                    self._waiting.release()
            return self._current(host, epoch)

    def drain(self):
        now = time.monotonic()
        with self._lock:
            batch = [(name, ips, math.ceil(until - now))
                     for name, (ips, until) in self._pending.items() if until > now]
            self._pending.clear()
        return batch

    def status(self):
        with self._lock:
            return {"active": self._active(),
                    "seen": self._seen, "blocked": self._blocked}

    def _active(self):
        return not self._stop.is_set() and time.monotonic() < self._expires

    def _resolve(self, stub, data, tcp, expected_epoch=None, label=None):
        request = dns.message.from_wire(data)
        if request.flags & dns.flags.QR or request.opcode() != dns.opcode.QUERY or len(request.question) != 1:
            return None
        question = request.question[0]
        name = question.name.to_text(omit_final_dot=True)
        host = name.lower()
        if label is not None:
            label.append(host)
        with self._lock:
            policy = self.filters
            epoch = self._epoch if expected_epoch is None else expected_epoch
            if not self._current(host, epoch):
                return None
            self._seen += 1
            blocked = question.rdclass == dns.rdataclass.IN and policy.blocked(name)
            if blocked:
                self._blocked += 1
        if blocked:
            return _answer(request, dns.rcode.NXDOMAIN)
        try:
            is_a = question.rdclass == dns.rdataclass.IN and question.rdtype == dns.rdatatype.A
            selected = resolver.lookup(name.lower()) if is_a else None
            if not selected:
                raw, reply = _local_query(stub, data, tcp, request, lambda: self._current(host, epoch))
                upstream = raw
                raw, selected = _local_answer(request, reply, raw, tcp)
                if raw is not upstream:
                    # Only addresses actually returned to the client may seed routes.
                    reply = dns.message.from_wire(raw)
            if selected:
                addresses, ttl = selected
                # A synthesized A RRset is never DNSSEC-authenticated. Keep the
                # client transaction ID and original question, not upstream glue.
                answer = dns.message.make_response(request)
                answer.flags = (answer.flags | dns.flags.RA) & ~dns.flags.AD
                answer.answer.append(dns.rrset.from_text(question.name, ttl, "IN", "A", *addresses))
                raw = _wire(request, answer, tcp)
                reply = dns.message.from_wire(raw)
            if self.dual_stack and question.rdtype == dns.rdatatype.AAAA:
                from .ipv6 import observation as observe6
                observation = observe6(question, reply)
            else:
                observation = resolver.observation(question, reply)
            with self._lock:
                if not self._current(host, epoch):
                    return _answer(request, dns.rcode.SERVFAIL)
                if is_a:
                    resolver.note_ipv4(name.lower(), observation[2] if observation else 0)
            if observation:
                host, addresses, ttl = observation
                with self._lock:
                    if self._current(host, epoch) and self.filters is policy:
                        now = time.monotonic()
                        until = now + ttl
                        if self.dual_stack and host in self._pending:
                            old, expires = self._pending[host]
                            if expires > now:
                                # An A reply retains a live AAAA set and vice versa.
                                others = tuple(a for a in old if (":" in a) == is_a)
                                if others:
                                    addresses = tuple(addresses) + others
                                    until = min(until, expires)
                        self._pending[host] = addresses, until
                        self._pending.move_to_end(host)
                        if len(self._pending) > _MAX_OBS:
                            self._pending.popitem(last=False)
                if not self._wait_for_saved(*observation, epoch):
                    return _answer(request, dns.rcode.SERVFAIL)
            return _order_answer(request, reply, raw, tcp)
        except (OSError, EOFError, ValueError, dns.exception.DNSException):
            return _answer(request, dns.rcode.SERVFAIL)

    def _udp(self, sock, peer, data, epoch):
        try:
            if peer[0].startswith("127.") and self._active():
                label = []
                raw = self._resolve(sock.getsockname()[0], data, False, epoch, label)
                if raw is not None and label and self._current(label[0], epoch) and self._active():
                    sock.sendto(raw, peer)
        except (OSError, EOFError, ValueError, dns.exception.DNSException):
            pass
        finally:
            self._slots.release()

    def _drop(self, sock):
        client = self._clients.pop(sock, None)
        if client is None:
            return
        if client.task is not None:
            client.task.cancel()
        try:
            self._selector.unregister(sock)
        except KeyError:
            pass  # Not registered while waiting for an upstream response.
        sock.close()

    def _accept(self, listener):
        sock, peer = listener.accept()
        if not peer[0].startswith("127.") or len(self._clients) >= _TCP_CLIENTS:
            sock.close()
            return
        sock.setblocking(False)
        client = _Stream(self._epoch, time.monotonic())
        self._clients[sock] = client
        try:
            self._selector.register(sock, selectors.EVENT_READ, client)
        except OSError:
            self._drop(sock)

    def _complete(self, task):
        self._tcp_slots.release()
        # Only the selector owns the client and its descriptor. A coalesced
        # wakeup lets it process completed replies without a polling delay.
        with self._lock:
            if self._wake_write is not None:
                try:
                    os.write(self._wake_write, b"x")
                except BlockingIOError:
                    pass

    def _stream_valid(self, client, now):
        return (now < client.deadline and self._active() and
                self._current(client.label[0] if client.label else "", client.epoch))

    def _stream(self, sock, client):
        if self._clients.get(sock) is not client:
            return
        now = time.monotonic()
        if not self._stream_valid(client, now):
            self._drop(sock)
            return
        try:
            if client.reply is not None:
                sent = sock.send(client.reply)
                if not sent:
                    raise EOFError()
                client.reply = client.reply[sent:]
                if not client.reply:
                    client.left -= 1
                    if not client.left:
                        self._drop(sock)
                        return
                    client.reply = None
                    client.label.clear()
                    client.epoch = self._epoch
                    client.deadline = now + _FRAME_TIMEOUT
                    self._selector.modify(sock, selectors.EVENT_READ, client)
                return
            if not client.frame and client.size == 2:
                client.epoch = self._epoch
            data = client.receive(sock)
            if data is None:
                return
            stub = sock.getsockname()[0]
            if not self._tcp_slots.acquire(False):
                self._drop(sock)
                return
            try:
                self._selector.unregister(sock)
                client.deadline = now + 15
                client.task = self._pool.submit(self._resolve, stub, data, True, client.epoch, client.label)
            except Exception:
                self._tcp_slots.release()
                raise
            client.task.add_done_callback(self._complete)
        except BlockingIOError:
            pass
        except (OSError, EOFError, ValueError):
            self._drop(sock)

    def _sweep(self, now):
        for sock, client in list(self._clients.items()):
            if not self._stream_valid(client, now):
                self._drop(sock)
                continue
            if client.task is None or not client.task.done():
                continue
            try:
                raw = client.task.result()
                if not raw or len(raw) > 65535:
                    self._drop(sock)
                    continue
                client.task = None
                client.reply = memoryview(len(raw).to_bytes(2, "big") + raw)
                client.deadline = now + 1
                self._selector.register(sock, selectors.EVENT_WRITE, client)
            except Exception:
                # A malformed response or failed lookup only closes its owner.
                self._drop(sock)

    def _run(self):
        try:
            sweep = 0
            while not self._stop.is_set():
                now = time.monotonic()
                if now >= self._expires:
                    break
                if now + 6 >= self._expires:
                    _nft(self._renew)
                    self._expires = now + _LEASE
                if now >= sweep:
                    self._sweep(now)
                    sweep = now + .25
                for key, _ in self._selector.select(0.25):
                    sock = key.fileobj
                    try:
                        if sock == self._wake_read:
                            os.read(sock, 4096)
                            self._sweep(time.monotonic())
                        elif key.data is not None:
                            self._stream(sock, key.data)
                        elif sock.type == socket.SOCK_STREAM:
                            self._accept(sock)
                        else:
                            data, peer = sock.recvfrom(65535)
                            if self._slots.acquire(False):
                                self._pool.submit(self._udp, sock, peer, data, self._epoch)
                    except (BlockingIOError, ConnectionAbortedError):
                        continue
        finally:
            self._stop.set()
            for sock in list(self._clients):
                self._drop(sock)

    def start(self):
        if os.geteuid() != 0 or self._selector is not None or self._stop.is_set():
            raise RuntimeError("Cannot start a DNS session.")
        stubs = _stubs(self.uid)
        self._selector = selectors.DefaultSelector()
        try:
            self._wake_read, self._wake_write = os.pipe2(os.O_NONBLOCK | os.O_CLOEXEC)
            self._selector.register(self._wake_read, selectors.EVENT_READ)
            self.port = 0
            for address in stubs:
                for kind in (socket.SOCK_STREAM, socket.SOCK_DGRAM):
                    sock = socket.socket(socket.AF_INET, kind)
                    self._sockets.append(sock)
                    sock.bind((address, self.port))
                    self.port = sock.getsockname()[1]
                    if self.port < 1024:
                        raise RuntimeError("No private DNS port available.")
                    sock.setblocking(False)
                    if kind == socket.SOCK_STREAM:
                        sock.listen(_TCP_CLIENTS)
                    self._selector.register(sock, selectors.EVENT_READ)
            self._pool = ThreadPoolExecutor(max_workers=_WORKERS + _TCP_WORKERS)
            self._renew = (f"flush set {self.table} online\n"
                           f"add element {self.table} online {{ {', '.join(stubs)} }}\n")
            self._expires = time.monotonic() + _LEASE
            _nft(_redirect(self.table, self.uid, self.port) + self._renew)
            self._installed = True
            self._thread = threading.Thread(target=self._run, daemon=True)
            self._thread.start()
        except Exception:
            self.close()
            raise RuntimeError("Could not enable per-user DNS filtering.") from None

    def close(self):
        self._stop.set()
        self.invalidate()
        if self._thread and self._thread.ident is not None:
            self._thread.join()
        try:
            if self._installed:
                _nft(f"delete table {self.table}\n")
                self._installed = False
        finally:
            if self._selector:
                self._selector.close()
            for sock in self._sockets:
                sock.close()
            if self._pool:
                self._pool.shutdown(wait=False)
            with self._lock:
                if self._wake_write is not None:
                    os.close(self._wake_write)
                    os.close(self._wake_read)
                    self._wake_read = self._wake_write = None
                self._pending.clear()
