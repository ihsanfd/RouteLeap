# SPDX-License-Identifier: AGPL-3.0-only
"""Installed proxy and nft test. Requires an otherwise empty network namespace."""
from contextlib import contextmanager, ExitStack
import json
import os
import socketserver
import subprocess
import sys
import threading
import time

import dns.message
import dns.rrset

sys.dont_write_bytecode = True
sys.path.insert(0, "/usr/lib/routeleap")
from routeleap.dnsproxy import DNSProxy
from routeleap import resolver

USER = 65534
STUBS = ("127.0.0.53", "127.0.0.54")


def require(ok, note):
    if not ok:
        raise AssertionError(note)


def run(*args):
    return subprocess.check_output(args, text=True, timeout=4).strip()


def guard():
    require(os.geteuid() == 0 and not os.path.samefile("/proc/self/ns/net", "/proc/1/ns/net"),
            "must use sudo unshare --net")
    require([d["ifname"] for d in json.loads(run("ip", "-j", "link"))] == ["lo"],
            "requires only loopback")
    for flag in ("-4", "-6"):
        require(not run("ip", flag, "route", "show", "default"), "unexpected route")


@contextmanager
def stubs(answers=None):
    seen = []

    class Handler(socketserver.StreamRequestHandler):
        def handle(self):
            # UDPServer itself inherits TCPServer.
            stream = not isinstance(self.server, socketserver.UDPServer)
            raw = self.rfile.read(int.from_bytes(self.rfile.read(2), "big")) if stream else self.rfile.read()
            query = dns.message.from_wire(raw)
            host = query.question[0].name.to_text(omit_final_dot=True)
            address = self.server.server_address[0]
            seen.append((host, address, stream))
            ip = answers.get(host) if answers is not None else (
                "93.184.216.34" if address == STUBS[0] else "93.184.216.35")
            reply = dns.message.make_response(query)
            if ip == "NXDOMAIN":
                reply.set_rcode(dns.rcode.NXDOMAIN)
            elif ip and query.question[0].rdtype == dns.rdatatype.AAAA:
                reply.answer.append(dns.rrset.from_text(host + ".", 90, "IN", "AAAA", "2606:4700:4700::1111"))
            elif ip:
                reply.answer.append(dns.rrset.from_text(host + ".", 90, "IN", "A", ip))
            data = reply.to_wire()
            if stream:
                self.wfile.write(len(data).to_bytes(2, "big"))
            self.wfile.write(data)

    class UDP(socketserver.DatagramRequestHandler):
        handle = Handler.handle

    with ExitStack() as stack:
        for address in STUBS:
            for cls, handler in ((socketserver.TCPServer, Handler), (socketserver.UDPServer, UDP)):
                server = stack.enter_context(cls((address, 53), handler))
                threading.Thread(target=server.serve_forever, args=(0.05,), daemon=True).start()
                stack.callback(server.shutdown)
        yield seen


def ask(name, address=STUBS[0], tcp=False, uid=USER, port=53, typ="A"):
    code = """
import sys, dns.query, dns.message, dns.rcode
name, address, tcp, port, typ = sys.argv[1:]
fn = dns.query.tcp if tcp == "1" else dns.query.udp
try:
    r = fn(dns.message.make_query(name, typ), address, port=int(port), timeout=1.5)
    print(r.answer[0][0].address if r.answer else dns.rcode.to_text(r.rcode()))
except (dns.exception.Timeout, OSError):
    print("unreachable")
"""
    return subprocess.check_output(
        [sys.executable, "-IB", "-c", code, name, address, str(int(tcp)), str(port), typ],
        cwd="/", user=uid, group=uid, extra_groups=(), text=True, timeout=5).strip()


def parallel_clients(seen):
    """Exercise both transports for the selected user behind real stub rules."""
    code = """
from contextlib import ExitStack
import socket, select, time
import dns.query, dns.message, dns.rcode
with ExitStack() as stack:
    partial = []
    stubs = ("127.0.0.53", "127.0.0.54")
    for i in range(24):
        sock = stack.enter_context(socket.create_connection((stubs[i%2], 53), timeout=2))
        # Split both length prefixes and bodies, never submit a complete message.
        sock.sendall(bytes([0]) if i % 2 else bytes([0, 96, 0, 1]))
        partial.append(sock)
    time.sleep(.1)
    for i, stub in enumerate(stubs):
        for query in (dns.query.udp, dns.query.tcp):
            response = query(dns.message.make_query("parallel.routeleap.net", "A"),
                             stub, timeout=1.5)
            if response.answer[0][0].address != "93.184.216." + str(34+i):
                raise AssertionError("independent DNS answer lost")
            blocked = query(dns.message.make_query("hotjar.com", "A"), stub, timeout=1.5)
            if blocked.rcode() != dns.rcode.NXDOMAIN:
                raise AssertionError("filter inactive during concurrent queries")
    if select.select(partial, [], [], 0)[0]:
        raise AssertionError("the slow peers must still be open at the end of the check")
"""
    count = len(seen)
    subprocess.run([sys.executable, "-IB", "-c", code], check=True, timeout=8, user=USER,
                   group=USER, extra_groups=(), cwd="/")
    require(seen[count:] == [("parallel.routeleap.net", stub, tcp)
                            for stub in STUBS for tcp in (False, True)],
            "unexpected query from an incomplete or filtered request")
    print("PASS: 24 incomplete local TCP sessions with concurrent UDP/TCP DNS, both stubs and filters")


def expiry():
    # Keep the very same UDP source port before/after a hard kill. A NAT
    # conntrack entry for this tuple must not strand a long-lived client.
    helper = """
import sys
sys.path.insert(0, "/usr/lib/routeleap")
from routeleap.dnsproxy import DNSProxy
p = DNSProxy(65534, ads=True)
p.start()
print(p.table, flush=True)
sys.stdin.readline()
p.close()
"""
    client = """
import socket, sys, dns.message, dns.rcode
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.settimeout(2)
s.connect(("127.0.0.53", 53))
for line in sys.stdin:
    q = dns.message.make_query("doubleclick.net", "A")
    s.send(q.to_wire())
    r = dns.message.from_wire(s.recv(4096))
    if not q.is_response(r):
        raise AssertionError("bad reply")
    print(dns.rcode.to_text(r.rcode()), flush=True)
"""
    opts = dict(text=True, cwd="/", stdin=subprocess.PIPE, stdout=subprocess.PIPE)
    with subprocess.Popen([sys.executable, "-IB", "-c", helper], **opts) as service, \
            subprocess.Popen([sys.executable, "-IB", "-c", client], **opts,
                             user=USER, group=USER, extra_groups=()) as probe:
        table = service.stdout.readline().strip()
        require(table.startswith("ip rldns_65534_"), "proxy could not start")
        probe.stdin.write("test\n")
        probe.stdin.flush()
        require(probe.stdout.readline().strip() == "NXDOMAIN", "proxy was not active")
        service.kill()
        service.wait(timeout=3)
        time.sleep(10)
        probe.stdin.write("test\n")
        probe.stdin.flush()
        require(probe.stdout.readline().strip() == "NOERROR", "expired lease still redirected")
        run("nft", "delete", "table", *table.split())


def main():
    guard()
    run("ip", "link", "set", "lo", "up")
    run("nft", "add", "table", "ip", "untouched")
    before = run("nft", "list", "ruleset")
    with stubs() as seen:
        p = DNSProxy(USER, ads=True, trackers=True, custom="*.bad.org\nallow safe.bad.org")
        p.start()
        try:
            for i, stub in enumerate(STUBS):
                for tcp in (False, True):
                    host = f"stub{i}-{int(tcp)}.routeleap.net"
                    ip = "93.184.216." + str(34 + i)
                    require(ask(host, stub, tcp) == ip, "wrong DNS transport or server")
                    require(seen[-1] == (host, stub, tcp), "stub did not see the query")
                    batch = p.drain()
                    require(len(batch) == 1 and batch[0][:2] == (host, (ip,))
                            and 0 < batch[0][2] <= 90, "observation mismatch")
                    count = len(seen)
                    for blocked in ("ad.doubleclick.net", "hotjar.com", "ad.bad.org"):
                        require(ask(blocked, stub, tcp) == "NXDOMAIN", "blocked query leaked")
                    require(len(seen) == count, "upstream saw blocked DNS")
            require(p.status() == {"active": True, "seen": 16, "blocked": 12}, "wrong DNS counters")
            require(ask("safe.bad.org") == "93.184.216.34", "specific exception lost")
            require(ask("hotjar.com", uid=65533) == "93.184.216.34", "other UID affected")
            require(ask("hotjar.com", port=p.port) == "unreachable", "UDP high port exposed")
            require(ask("hotjar.com", uid=65533, tcp=True, port=p.port) == "unreachable", "TCP high port exposed")
            parallel_clients(seen)
            p.update(False, False, "")
            require(ask("hotjar.com") == "93.184.216.34", "live policy update failed")
            site, control = "chosen.routeleap.net", "untouched.routeleap.net"
            resolver.configure(False, [dict(target=site, mode="auto"), dict(target=control, mode="direct")],
                               [], prefer_ipv4=True)
            full = "2606:4700:4700::1111"
            require(ask(site, typ="AAAA") == full, "premature AAAA suppression")
            require(ask(site) == "93.184.216.34", "A confirmation missing")
            require(ask(site, tcp=True, typ="AAAA") == "NOERROR", "selected AAAA not NODATA")
            require(ask(site, uid=65533, typ="AAAA") == full, "unrelated user's AAAA affected")
            require(ask(control) == "93.184.216.34" and ask(control, typ="AAAA") == full,
                    "direct AAAA affected")
            resolver.configure(False, [], [])
            require(ask(site, typ="AAAA") == full, "AAAA not restored")
            print("PASS: opt-in AAAA preference after public A evidence, direct and UID exceptions, reset")
        finally:
            resolver.configure(False, [], [])
            p.close()
        p.close()
        require(ask("doubleclick.net") == "93.184.216.34", "DNS not restored")
        require(run("nft", "list", "ruleset") == before, "unrelated nft rules changed")
        expiry()
        require(run("nft", "list", "ruleset") == before, "unexpected nft residue")
    print("PASS: per-UID UDP/TCP DNS, both stubs, filters, observations, direct access denial, cleanup, SIGKILL lease")


if __name__ == "__main__":
    main()
