# SPDX-License-Identifier: AGPL-3.0-only
"""Nonblocking DNS stream dispatch on local socket pairs, without nft or IP setup."""
from concurrent.futures import ThreadPoolExecutor
import os
import selectors
import socket
import threading
import time
import unittest
from unittest.mock import Mock, patch

import dns.message
import dns.rrset

from routeleap import dnsproxy as d


class StreamSocket(socket.socket):
    def getsockname(self):
        return ("127.0.0.53", 35000)


def packet(number):
    raw = dns.message.make_query("doubleclick.net", "A", id=number).to_wire()
    return len(raw).to_bytes(2, "big") + raw


class Streams(unittest.TestCase):
    def setUp(self):
        self.server = p = d.DNSProxy(1000, ads=True)
        p._expires = time.monotonic() + 100
        p._pool = ThreadPoolExecutor(max_workers=d._WORKERS + d._TCP_WORKERS)
        p._selector = selectors.DefaultSelector()
        p._wake_read, p._wake_write = os.pipe2(os.O_NONBLOCK | os.O_CLOEXEC)
        p._selector.register(p._wake_read, selectors.EVENT_READ)
        self.addCleanup(p.close)

    def attach(self):
        left, client = socket.socketpair()
        server = StreamSocket(fileno=left.detach())
        client.settimeout(2)
        self.addCleanup(client.close)
        self.addCleanup(server.close)
        listener = Mock()
        listener.accept.return_value = server, ("127.0.0.1", 50000)
        self.server._accept(listener)
        return server, client

    def start(self):
        p = self.server
        p._thread = threading.Thread(target=p._run, daemon=True)
        p._thread.start()

    def test_slow_clients_cost_no_worker_and_complete_requests_remain_ordered(self):
        for i in range(24):
            _, client = self.attach()
            client.sendall(packet(i)[:1 if i % 2 else 11])
        _, fast = self.attach()
        self.start()
        fast.sendall(b"".join(packet(n) for n in range(d._FRAME_LIMIT)))
        for n in range(d._FRAME_LIMIT):
            result = dns.message.from_wire(d._frame(fast))
            self.assertEqual((result.id, result.rcode()), (n, dns.rcode.NXDOMAIN))
        self.assertEqual(fast.recv(1), b"")
        self.assertEqual(self.server.status()["seen"], d._FRAME_LIMIT)
        self.server.close()
        self.assertFalse(self.server._clients)
        self.assertIsNone(self.server._wake_write)

    def test_partial_prefix_has_an_absolute_deadline(self):
        p = self.server
        server, slow = self.attach()
        state = p._clients[server]
        deadline = state.deadline
        for part in (b"\x00", b"\x50", b"some"):
            slow.sendall(part)
            p._stream(server, state)
            self.assertEqual(state.deadline, deadline)
        p._sweep(deadline)
        self.assertNotIn(server, p._clients)
        self.assertFalse(p.status()["seen"])

    def test_invalid_length_and_client_limit(self):
        p = self.server
        with patch.object(d, "_TCP_CLIENTS", 1):
            first, client = self.attach()
            overflow, _ = self.attach()
            self.assertEqual(overflow.fileno(), -1)
            client.sendall(b"\x00\x0b")
            p._stream(first, p._clients[first])
            self.assertEqual(first.fileno(), -1)
            self.assertFalse(p._clients)

    def test_failure_is_local_and_stale_work_is_discarded(self):
        p = self.server
        _, bad = self.attach()
        _, good = self.attach()
        self.start()
        bad.sendall(b"\x00\x0c" + bytes(12))
        self.assertEqual(bad.recv(1), b"")
        good.sendall(packet(42))
        self.assertEqual(dns.message.from_wire(d._frame(good)).id, 42)
        epoch = p._epoch
        p.invalidate()
        with patch.object(d, "_upstream") as request:
            self.assertIsNone(p._resolve("127.0.0.53", packet(6)[2:], False, epoch))
            request.assert_not_called()
        self.assertEqual(good.recv(1), b"")

    def test_udp_has_capacity_while_all_tcp_workers_are_busy(self):
        p = self.server
        peers = [self.attach()[1] for _ in range(d._TCP_WORKERS)]
        gate = threading.Event()
        all_busy = threading.Barrier(d._TCP_WORKERS+1)
        q = dns.message.make_query("cdn.shop.org", "A")
        r = dns.message.make_response(q)
        r.answer.append(dns.rrset.from_text("cdn.shop.org.", 40, "IN", "A", "93.184.216.34"))
        wire = q.to_wire()
        def hold(stub, data, tcp):
            all_busy.wait(3)
            gate.wait(4)
            return r.to_wire()
        with patch.object(d, "_upstream", side_effect=hold):
            try:
                self.start()
                for client in peers:
                    client.sendall(len(wire).to_bytes(2, "big") + wire)
                all_busy.wait(3)
                self.assertFalse(p._tcp_slots.acquire(False))
                sock = Mock()
                sock.getsockname.return_value = ("127.0.0.53", 35000)
                self.assertTrue(p._slots.acquire(False))
                p._pool.submit(p._udp, sock, ("127.0.0.1", 43001), packet(99)[2:], p._epoch).result(2)
                self.assertEqual(dns.message.from_wire(sock.sendto.call_args.args[0]).id, 99)
                p.invalidate()
            finally:
                gate.set()
            for client in peers:
                self.assertEqual(client.recv(1), b"")
            self.assertEqual(p.drain(), [])
