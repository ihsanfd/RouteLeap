# SPDX-License-Identifier: AGPL-3.0-only
"""Exercise the installed RouteLeap helper using two real, isolated Linux stacks.

Run on a disposable Linux runner with the package installed:
    sudo unshare --net /usr/bin/python3 -I tests/integration.py
Add --apps on a runner with a writable cgroup v2 hierarchy to exercise
application routing from a transient test cgroup too.
For domain and address conflicts, also isolate the mount namespace:
    sudo unshare --net --mount --propagation private /usr/bin/python3 -I tests/integration.py --domains --apps --auto --desktop

The client namespace must be empty. Its only path out is a veth terminating in
the peer namespace. Test destination addresses belong to the peer's loopback.
Neither namespace has an interface connected to the host or to the internet.
"""
from contextlib import contextmanager
import json
import os
from pathlib import Path
import runpy
import secrets
import selectors
import socket
import ssl
import struct
import subprocess
import sys
import tempfile
import time

# Including dynamically imported installed modules and application tests.
sys.dont_write_bytecode = True

HELPER = "/usr/lib/routeleap/helper"
CLIENT_IF, SERVER_IF = "rldirect", "rlpeer"
CLIENT_ADDR, SERVER_ADDR = "192.168.44.1", "192.168.44.2"
WG_CLIENT, WG_SERVER = "10.77.0.1", "10.77.0.2"
WG_IF, WG_PEER = "rlwg0", "rlwgpeer"
WG_CLIENT6, WG_SERVER6 = "fd84:77:88::1", "fd84:77:88::2"
CLIENT_ADDR6, SERVER_ADDR6 = "fd84:77:99::1", "fd84:77:99::2"
FIRST6, SECOND6 = "2606:4700:4700::1111", "2606:4700:4700::1112"
DUAL = "linux-dual.routeleap.net"
# Public-looking values exercise the ordinary client policy. These exact /32s
# are created in the peer before any route is configured on the client.
FIRST, SECOND, CONTROL = "93.184.216.34", "93.184.216.35", "93.184.216.36"
TARGETS = FIRST, SECOND, CONTROL
DOMAIN = "linux-probe.routeleap.net"
HEALTHY = "linux-control.routeleap.net"
UNLISTED = "linux-unlisted.routeleap.net"
PEER_NAME = "linux-peer.routeleap.net"
PEER_ADDRESSES = ("93.184.216.37", "93.184.216.38")
CAFILE = "/etc/ssl/certs/ca-certificates.crt"
TLS_CERT, TLS_KEY = "/dev/shm/leaf.crt", "/dev/shm/leaf.key"
UDP_INFO = getattr(socket, "IP_PKTINFO", 8)  # Linux uapi/linux/in.h
PORT = 13007


def require(condition, message):
    if not condition:
        raise AssertionError(message)


def run(*args, data=None):
    return subprocess.run(
        args, check=True, input=data, stdout=subprocess.PIPE, text=True, timeout=8
    ).stdout.strip()


def ip(*args):
    return run("ip", *args)


def guard_empty_netns():
    require(sys.platform == "linux" and os.geteuid() == 0, "requires Linux root in a fresh netns")
    require(not os.path.samefile("/proc/1/ns/net", "/proc/self/ns/net"), "refusing PID 1's netns")
    devices = json.loads(ip("-j", "link", "show"))
    require([d["ifname"] for d in devices] == ["lo"], "expected only loopback")
    for family in ("-4", "-6"):
        require(not ip(family, "route", "show", "default"), "unexpected default route")


@contextmanager
def private_tls(enabled):
    if not enabled:
        yield
        return
    require(run("findmnt", "-n", "-o", "PROPAGATION", "-T", CAFILE) == "private",
            "CA file must be inside the private mount namespace")
    os.environ.pop("SSL_CERT_FILE", None)
    os.environ.pop("SSL_CERT_DIR", None)
    verify_file = ssl.get_default_verify_paths().cafile
    require(verify_file and os.path.samefile(verify_file, CAFILE), "unsupported system trust path")
    # Only the private tmpfs created by private_hosts() receives files.
    ca_cert = "/dev/shm/test-ca.crt"
    ca_key = "/dev/shm/test-ca.key"
    params = ("-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes")
    run("openssl", "req", "-x509", "-days", "1", *params, "-subj", "/CN=RL Test CA",
        "-addext", "basicConstraints=critical,CA:TRUE", "-addext", "keyUsage=critical,keyCertSign",
        "-keyout", ca_key, "-out", ca_cert)
    run("openssl", "req", "-new", *params, "-subj", "/CN=" + DOMAIN, "-keyout", TLS_KEY,
        "-out", "/dev/shm/leaf.csr")
    with open("/dev/shm/leaf.ext", "x", encoding="ascii") as stream:
        stream.write("basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\n"
                     f"extendedKeyUsage=serverAuth\nsubjectAltName=DNS:{DOMAIN},DNS:{HEALTHY},DNS:{UNLISTED},DNS:cloudflare-dns.com\n")
    run("openssl", "x509", "-req", "-in", "/dev/shm/leaf.csr", "-days", "1",
        "-CA", ca_cert, "-CAkey", ca_key, "-set_serial", "1",
        "-extfile", "/dev/shm/leaf.ext", "-out", TLS_CERT)
    os.unlink(ca_key)
    run("mount", "-n", "--bind", ca_cert, CAFILE)
    try:
        require(os.path.samefile(verify_file, ca_cert), "test CA isolation failed")
        yield
    finally:
        run("umount", "-n", CAFILE)


@contextmanager
def private_hosts(enabled, auto=False):
    if not enabled:
        yield
        return
    require(not os.path.samefile("/proc/1/ns/mnt", "/proc/self/ns/mnt"),
            "--domains requires a private mount namespace")
    for path in ("/dev/shm", "/etc/hosts"):
        require(run("findmnt", "-n", "-o", "PROPAGATION", "-T", path) == "private",
                f"refusing nonprivate mount {path}")
        require(not Path(path).is_symlink(), f"unexpected symlink at {path}")
    # No write to any existing host file, even when setup fails. Mount over
    # shared memory first, then create a new file inside this private tmpfs.
    run("mount", "-n", "-t", "tmpfs", "-o", "size=1M,nodev,nosuid,noexec,mode=0700",
        "tmpfs", "/dev/shm")
    try:
        fixture = Path("/dev/shm/routeleap-hosts")
        with fixture.open("x", encoding="ascii") as stream:
            stream.write(f"127.0.0.1 localhost\n{FIRST} {DOMAIN}\n{SECOND} {HEALTHY}\n"
                         f"{CONTROL} {UNLISTED} routeleap.net\n"
                         f"{FIRST6} {DUAL}\n{FIRST} {DUAL}\n"
                         f"{PEER_ADDRESSES[0]} {PEER_NAME}\n{PEER_ADDRESSES[1]} {PEER_NAME}\n")
        run("mount", "-n", "--bind", str(fixture), "/etc/hosts")
        try:
            require(os.path.samefile(fixture, "/etc/hosts"), "failed to isolate /etc/hosts")
            require(socket.gethostbyname(DOMAIN) == FIRST, "test name did not resolve locally")
            with private_tls(auto):
                yield
        finally:
            run("umount", "-n", "/etc/hosts")
    finally:
        run("umount", "-n", "/dev/shm")


def send(pipe, obj):
    pipe.write(json.dumps(obj, separators=(",", ":")).encode() + b"\n")
    pipe.flush()


class Events:
    """Read timed records without losing lines to text buffering."""

    def __init__(self, pipe):
        self.pipe = pipe
        self.buffer = b""

    def read(self, deadline):
        with selectors.DefaultSelector() as selector:
            selector.register(self.pipe, selectors.EVENT_READ)
            while b"\n" not in self.buffer:
                left = deadline - time.monotonic()
                require(left > 0 and selector.select(left), "event timeout")
                chunk = os.read(self.pipe.fileno(), 65536)
                require(chunk, "unexpected subprocess EOF")
                self.buffer += chunk
                require(len(self.buffer) <= 262144, "oversized event")
        line, self.buffer = self.buffer.split(b"\n", 1)
        return json.loads(line)


def keypair():
    secret = run("wg", "genkey")
    return secret, run("wg", "pubkey", data=secret + "\n")


def tcp_line(connection):
    buf = b""
    while not buf.endswith(b"\n"):
        data = connection.recv(1024)
        require(data and len(buf) + len(data) <= 1024, "invalid TCP echo record")
        buf += data
    return buf


def encrypted_response(server):
    # Local endpoint reachable only in this experiment, with its own temporary CA.
    import dns.message
    import dns.rrset
    with server.makefile("rb") as incoming:
        require(incoming.readline(1024) == b"POST /dns-query HTTP/1.1\r\n", "wrong DoH verb")
        headers = {}
        for _ in range(24):
            line = incoming.readline(1024)
            if line == b"\r\n":
                break
            key, _, val = line.partition(b":")
            headers[key.lower()] = val.strip()
        require(headers[b"content-type"] == b"application/dns-message", "wrong DoH encoding")
        size = int(headers[b"content-length"])
        require(12 < size < 1024, "unexpected DNS body")
        query = dns.message.from_wire(incoming.read(size))
        host = query.question[0].name.to_text(omit_final_dot=True)
        require(host == DOMAIN, "unexpected resolver question")
        reply = dns.message.make_response(query)
        reply.answer.append(dns.rrset.from_text(host + ".", 50, "IN", "A", SECOND))
        body = reply.to_wire()
        server.sendall(b"HTTP/1.1 200 OK\r\nContent-Type: application/dns-message\r\n"
                       + b"Connection: close\r\nContent-Length: " + str(len(body)).encode() + b"\r\n\r\n" + body)


def peer():
    guard_empty_netns()
    send(sys.stdout.buffer, {"pid": os.getpid()})
    instruction = json.loads(sys.stdin.buffer.readline())
    ip("link", "set", "lo", "up")
    ip("addr", "add", SERVER_ADDR + "/30", "dev", SERVER_IF)
    ip("addr", "add", "192.168.45.2/30", "dev", SERVER_IF)
    ip("link", "set", SERVER_IF, "up")
    ip("-6", "addr", "add", SERVER_ADDR6 + "/64", "dev", SERVER_IF, "nodad")
    for addr in FIRST6, SECOND6:
        ip("-6", "addr", "add", addr + "/128", "dev", "lo", "nodad")
    for addr in TARGETS + PEER_ADDRESSES:
        ip("addr", "add", addr + "/32", "dev", "lo")
    secret, pub = keypair()
    ip("link", "add", WG_PEER, "type", "wireguard")
    run("wg", "set", WG_PEER, "listen-port", "51820", "private-key", "/dev/stdin",
        "peer", instruction["public"], "allowed-ips", WG_CLIENT + "/32," + WG_CLIENT6 + "/128",
        data=secret + "\n")
    ip("addr", "add", WG_SERVER + "/30", "dev", WG_PEER)
    ip("link", "set", WG_PEER, "up")
    ip("-6", "addr", "add", WG_SERVER6 + "/64", "dev", WG_PEER, "nodad")
    selector = selectors.DefaultSelector()
    selector.register(sys.stdin.buffer, selectors.EVENT_READ, "stop")
    for addr in (*TARGETS, FIRST6, SECOND6):
        for kind in (socket.SOCK_DGRAM, socket.SOCK_STREAM):
            listener = socket.socket(socket.AF_INET6 if ":" in addr else socket.AF_INET, kind)
            listener.bind((addr, PORT))
            if kind == socket.SOCK_DGRAM:
                if listener.family == socket.AF_INET6:
                    listener.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_RECVPKTINFO, 1)
                else:
                    listener.setsockopt(socket.IPPROTO_IP, UDP_INFO, 1)
            else:
                listener.listen()
            selector.register(listener, selectors.EVENT_READ, kind)
    if instruction.get("tls"):
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(TLS_CERT, TLS_KEY)
        ip("addr", "add", "1.1.1.1/32", "dev", "lo")
        encrypted = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        encrypted.bind(("1.1.1.1", 443))
        encrypted.listen()
        selector.register(encrypted, selectors.EVENT_READ, "doh")
        # A distinct private peer alias accepts TCP but never sends TLS bytes.
        # This one-connection fixture must not occupy the peer event loop.
        silent = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        silent.bind((PEER_ADDRESSES[0], 443))
        silent.listen(2)
        for addr in TARGETS:
            udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            udp.bind((addr, 443))
            udp.setsockopt(socket.IPPROTO_IP, UDP_INFO, 1)
            selector.register(udp, selectors.EVENT_READ, socket.SOCK_DGRAM)
            listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            if addr == FIRST:
                listener.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE,
                                    WG_PEER.encode() + bytes(1))
            listener.bind((addr, 443))
            listener.listen()
            selector.register(listener, selectors.EVENT_READ, "tls")
    send(sys.stdout.buffer, {"public": pub})
    while True:
        for key, _ in selector.select():
            listener = key.fileobj
            if key.data == "stop":
                return
            if key.data in ("tls", "doh"):
                connection, _ = listener.accept()
                with connection:
                    connection.settimeout(3)
                    # The client may terminate a probe as soon as TLS is ready.
                    try:
                        with context.wrap_socket(connection, server_side=True) as server:
                            if key.data == "doh":
                                encrypted_response(server)
                            elif server.recv(1024):
                                server.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n"
                                               b"Connection: close\r\n\r\nOK")
                    except (OSError, TimeoutError):
                        pass
                continue
            if key.data == socket.SOCK_DGRAM:
                data, control, _, source = listener.recvmsg(1024, socket.CMSG_SPACE(20))
                if listener.family == socket.AF_INET6:
                    index = next(struct.unpack_from("=I", c, 16)[0] for level, opt, c in control
                                 if level == socket.IPPROTO_IPV6 and opt == socket.IPV6_PKTINFO)
                else:
                    index = next(struct.unpack_from("=I", c)[0] for level, opt, c in control
                                 if level == socket.IPPROTO_IP and opt == UDP_INFO)
                observed = [source[0], socket.if_indextoname(index), data.decode()]
                listener.sendto(json.dumps(observed).encode(), source)
            else:
                connection, source = listener.accept()
                with connection:
                    connection.settimeout(4)
                    observed = [source[0], tcp_line(connection).decode()]
                    connection.sendall(json.dumps(observed).encode() + b"\n")


def udp_echo(addr, port, source, ingress):
    packet = secrets.token_hex(12) + "\n"
    with socket.socket(socket.AF_INET6 if ":" in addr else socket.AF_INET, socket.SOCK_DGRAM) as udp:
        udp.settimeout(5)
        udp.connect((addr, port))
        udp.send(packet.encode())
        observed = json.loads(udp.recv(1024))
        require(observed == [source, ingress, packet], f"{addr} UDP/{port} path")


def paths(label, tunnel=None):
    for addr in TARGETS:
        source = WG_CLIENT if addr == tunnel else CLIENT_ADDR
        ingress = WG_PEER if addr == tunnel else SERVER_IF
        expected = WG_IF if addr == tunnel else CLIENT_IF
        route = json.loads(ip("-j", "-4", "route", "get", addr))[0]
        require(route["dev"] == expected, f"{label} {addr} unexpected route via {route['dev']}")
        packet = secrets.token_hex(12) + "\n"
        with socket.create_connection((addr, PORT), timeout=5) as stream:
            stream.sendall(packet.encode())
            require(json.loads(tcp_line(stream)) == [source, packet], f"{label} {addr} TCP path")
        udp_echo(addr, PORT, source, ingress)
    print(f"{label}: 3 TCP + 3 UDP replies, peer sources and UDP ingress verified, "
          f"tunnel={tunnel or 'none'}", flush=True)


def snapshot():
    return {
        "links": sorted(d["ifname"] for d in json.loads(ip("-j", "link", "show"))),
        "routes": sorted(ip("-4", "route", "show", "table", "all").splitlines()),
        "rules": ip("-4", "rule", "show"),
        "tables": sorted(run("nft", "list", "tables").splitlines()),
        "wireguard": run("wg", "show", "interfaces"),
    }


def expect_ready(reader, target, check_handshake=False, expected=None):
    end = time.monotonic() + 20
    if expected is None:
        other = SECOND if target == FIRST else FIRST
        expected = {target: "tunnel", other: "direct"}
    items, handshake = {}, False
    while True:
        try:
            event = reader.read(end)
        except AssertionError as exc:
            raise AssertionError(
                f"{exc}. Expected {expected}, got {items}, handshake={handshake}"
            ) from None
        require(event["event"] != "error", "helper error: " + event.get("message", "")[:150])
        if event["event"] != "status" or event["state"] != "ready":
            continue
        items = {x["target"]: x["result"] for x in event["items"]}
        handshake = bool(event.get("handshake"))
        if expected.items() <= items.items():
            if not check_handshake or handshake:
                return event


def rules(tunnel, direct):
    return [{"target": tunnel, "mode": "tunnel"}, {"target": direct, "mode": "direct"}]


def terminate(child):
    if child.poll() is None:
        child.terminate()
        try:
            child.wait(timeout=4)
        except subprocess.TimeoutExpired:
            child.kill()
            child.wait()


def domain_checks(worker, reader):
    send(worker.stdin, {"op": "update", "rules": rules(DOMAIN, SECOND)})
    expect_ready(reader, None, expected={DOMAIN: "tunnel", SECOND: "direct"})
    paths("domain route", FIRST)
    send(worker.stdin, {"op": "update", "rules": rules(DOMAIN, FIRST)})
    expect_ready(reader, None, expected={DOMAIN: "conflict", FIRST: "direct"})
    paths("explicit address exclusion beats domain rule")


def verify_tls(addr, domain, source):
    context = ssl.create_default_context()
    with socket.create_connection((addr, 443), timeout=4) as sock:
        require(sock.getsockname()[0] == source, "TLS probe used unexpected source")
        with context.wrap_socket(sock, server_hostname=domain) as tls:
            tls.sendall(b"GET / HTTP/1.0\r\n\r\n")
            response = tls.makefile("rb").readline(128)
            require(response == b"HTTP/1.1 200 OK\r\n", "TLS endpoint readback failed")


def automatic_checks(worker, reader):
    # Prove the control's certificate and the direct-path failure independently
    # before allowing the client to learn the route.
    verify_tls(SECOND, HEALTHY, CLIENT_ADDR)
    try:
        with socket.create_connection((FIRST, 443), timeout=3):
            raise AssertionError("tunnel-only TLS endpoint accepted a direct connection")
    except ConnectionRefusedError:
        pass
    send(worker.stdin, {"op": "update", "rules": [
        {"target": DOMAIN, "mode": "auto"}, {"target": HEALTHY, "mode": "auto"}
    ]})
    learned = expect_ready(reader, None, expected={DOMAIN: "tunnel", HEALTHY: "direct"})
    require(learned["learned"] == 1 and learned["routes"] == 1, "unexpected learning state")
    paths("TLS learning with direct control", FIRST)
    verify_tls(FIRST, DOMAIN, WG_CLIENT)
    verify_tls(SECOND, HEALTHY, CLIENT_ADDR)
    send(worker.stdin, {"op": "reset"})
    cleared = expect_ready(reader, None, expected={DOMAIN: "pending", HEALTHY: "pending"})
    require(cleared["learned"] == 0 and cleared["routes"] == 0, "reset retained learned route")
    paths("learned route cleared")


def doctor_check(profile):
    """Check a real helper repair decision and its data path in the TLS fixtures."""
    before = snapshot()
    worker = subprocess.Popen([HELPER], stdin=subprocess.PIPE, stdout=subprocess.PIPE)
    reader = Events(worker.stdout)

    def report(host, direct, tunnel, proof, repaired):
        send(worker.stdin, {"op": "repair", "host": host})
        end = time.monotonic() + 25
        while True:
            result = reader.read(end)
            require(result["event"] != "error", "doctor error: " + result.get("message", "")[:150])
            if result["event"] == "report":
                break
        require(result["host"] == host and result["direct"] == direct
                and result["tunnel"] == tunnel and result["proof"] is proof
                and result["repaired"] is repaired, f"Unexpected doctor result for {host}")
        # Ask for a fresh status even if the helper already published one.
        send(worker.stdin, {"op": "status"})

    try:
        send(worker.stdin, {"op": "connect", "profile": profile, "rules": [], "apps": False})
        initial = expect_ready(reader, None, expected={})
        require(not initial["items"] and initial["routes"] == 0, "Doctor baseline has active rules")
        import threading
        sys.path.insert(0, "/usr/lib/routeleap")
        from routeleap import engine, race
        for first in (FIRST, PEER_ADDRESSES[0]):
            winner = race.first(HEALTHY, [first, SECOND], ssl.create_default_context(),
                                engine.DIRECT_MARK, engine.lease_time() + 3,
                                threading.Event(), engine.lease_time)
            require(winner == SECOND, "TLS fallback did not choose the trusted alternate")
        print("PASS: installed TLS scheduler bypasses refused and silent first peers", flush=True)
        verify_tls(SECOND, HEALTHY, CLIENT_ADDR)
        try:
            with socket.create_connection((FIRST, 443), timeout=3):
                raise AssertionError("Doctor fixture accepted direct TLS")
        except ConnectionRefusedError:
            pass
        report(HEALTHY, "ok", "ok", False, False)
        healthy = expect_ready(reader, None, expected={})
        require(not healthy["items"] and healthy["learned"] == 0 and healthy["routes"] == 0,
                "Healthy site must not trigger a repair")
        paths("doctor healthy control")
        report(DOMAIN, "no-return", "ok", True, True)
        current = expect_ready(reader, None, expected={DOMAIN: "tunnel"})
        require(current["items"] == [dict(target=DOMAIN, result="tunnel", source="learned")]
                and current["routes"] == 1 and current["learned"] == 1,
                "Doctor did not install exactly the verified learned route")
        verify_tls(FIRST, DOMAIN, WG_CLIENT)
        verify_tls(SECOND, HEALTHY, CLIENT_ADDR)
        paths("doctor verified repair", FIRST)
        send(worker.stdin, {"op": "reset"})
        end = time.monotonic() + 20
        while True:
            result = reader.read(end)
            require(result["event"] != "error", "Doctor reset failed")
            if result["event"] == "status" and not result["items"] and not result["routes"]:
                break
        send(worker.stdin, {"op": "update", "rules": [dict(target=DOMAIN, mode="direct")]})
        expect_ready(reader, None, expected={DOMAIN: "direct"})
        report(DOMAIN, "excluded", "skipped", False, False)
        veto = expect_ready(reader, None, expected={DOMAIN: "direct"})
        require(len(veto["items"]) == 1 and veto["learned"] == 0 and veto["routes"] == 0,
                "Doctor overrode the direct rule")
        paths("doctor direct exception")
        send(worker.stdin, {"op": "disconnect"})
        require(worker.wait(timeout=10) == 0, "Doctor disconnect failed")
        require(snapshot() == before, "Doctor session left network state behind")
        print("PASS: doctor healthy control, verified repair, reset and direct veto", flush=True)
    finally:
        terminate(worker)
        worker.stdin.close()
        worker.stdout.close()


def game_check(profile):
    """Reuse the TLS fixtures from --auto in a separate Game session."""
    before = snapshot()
    worker = subprocess.Popen([HELPER], stdin=subprocess.PIPE, stdout=subprocess.PIPE)
    try:
        reader = Events(worker.stdout)
        send(worker.stdin, {"op": "connect", "profile": profile, "game": True,
                            "rules": rules(FIRST, SECOND), "apps": False})
        expect_ready(reader, FIRST)
        paths("game non-443 TCP and UDP")
        for addr, host in zip(TARGETS, (DOMAIN, HEALTHY, UNLISTED)):
            for protocol in ("tcp", "udp"):
                for port in (443, PORT):
                    use_wg = addr == FIRST and protocol == "tcp" and port == 443
                    via = WG_IF if use_wg else CLIENT_IF
                    route = json.loads(ip("-j", "-4", "route", "get", addr,
                                          "ipproto", protocol, "dport", str(port)))[0]
                    require(route["dev"] == via, f"Game route mismatch: {addr} {protocol}/{port}")
            verify_tls(addr, host, WG_CLIENT if addr == FIRST else CLIENT_ADDR)
            udp_echo(addr, 443, CLIENT_ADDR, SERVER_IF)
        send(worker.stdin, {"op": "status"})
        expect_ready(reader, FIRST, check_handshake=True)
        send(worker.stdin, {"op": "disconnect"})
        require(worker.wait(timeout=10) == 0, "Game disconnect failed")
        require(snapshot() == before, "Game disconnect left network state behind")
        paths("game cleanup")
        print("PASS: Game mode, only selected TCP/443 tunneled, UDP/443 direct", flush=True)
    finally:
        terminate(worker)
        worker.stdin.close()
        worker.stdout.close()


def gateway_change(profile, user, before):
    worker = subprocess.Popen([HELPER], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                              env=dict(os.environ, PKEXEC_UID=str(user)))
    try:
        reader = Events(worker.stdout)
        require(reader.read(time.monotonic()+10)["event"] == "authorized", "missing authorization")
        send(worker.stdin, {"op":"connect", "profile":profile, "apps":False,
                            "rules":rules(DOMAIN, HEALTHY)})
        expected = {DOMAIN:"tunnel", HEALTHY:"direct"}
        expect_ready(reader, None, expected=expected)
        # Only the isolated client namespace, with both gateways on the same test peer.
        ip("route", "replace", "default", "via", "192.168.45.2", "dev", CLIENT_IF)
        end = time.monotonic() + 12
        while True:
            event = reader.read(end)
            require(event["event"] != "error", "session stopped on gateway change")
            if event.get("message", "").startswith("Network changed"):
                break
        expect_ready(reader, None, expected=expected)
        actual = json.loads(ip("-j", "-4", "route", "get", FIRST, "uid", str(user)))[0]
        require(actual["dev"] == WG_IF, "site route lost after gateway change")
        send(worker.stdin, {"op":"disconnect"})
        require(worker.wait(timeout=10) == 0, "gateway disconnect failed")
    finally:
        ip("route", "replace", "default", "via", SERVER_ADDR, "dev", CLIENT_IF)
        terminate(worker)
        worker.stdin.close()
        worker.stdout.close()
    require(snapshot() == before, "uplink test left network state behind")
    print("PASS: changed IPv4 gateway triggered fresh route checks and retained policy", flush=True)


def dual_failure(profile, user, query, before):
    import signal
    def recover(uid):
        return subprocess.run(["/usr/lib/routeleap/recover"], env=dict(os.environ, PKEXEC_UID=str(uid)),
                              timeout=10, stdin=subprocess.DEVNULL).returncode

    worker = subprocess.Popen([HELPER], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                              env=dict(os.environ, PKEXEC_UID=str(user)))
    try:
        reader = Events(worker.stdout)
        require(reader.read(time.monotonic()+10)["event"] == "authorized", "missing authorization")
        send(worker.stdin, {"op":"connect", "profile":profile, "apps":True,
                            "rules":rules(FIRST, SECOND), "options":{"ads":True}})
        expect_ready(reader, FIRST)
        require(recover(user) == 11, "live session cleanup must be denied")
        require(query("doubleclick.net") == "NXDOMAIN", "live tables changed")
        worker.send_signal(signal.SIGSTOP)
        children = Path(f"/proc/{worker.pid}/task/{worker.pid}/children").read_text().split()
        selected = []
        for pid in children:
            try:
                if b"from routeleap.guardian import child" in Path(f"/proc/{pid}/cmdline").read_bytes():
                    selected.append(int(pid))
            except FileNotFoundError:
                pass
        require(len(selected) == 1, "expected a single child watcher")
        pid = selected[0]
        fd = os.pidfd_open(pid)
        try:
            require(os.path.samefile(f"/proc/{pid}/ns/net", "/proc/self/ns/net") and
                    str(pid) in Path(f"/proc/{worker.pid}/task/{worker.pid}/children").read_text().split() and
                    b"from routeleap.guardian import child" in Path(f"/proc/{pid}/cmdline").read_bytes(),
                    "unexpected watcher identity")
            signal.pidfd_send_signal(fd, signal.SIGKILL)
        finally:
            os.close(fd)
        worker.kill()
        require(worker.wait(timeout=5) == -9, "helper not stopped")
        snapshot_after = snapshot()
        require(WG_IF in snapshot_after["links"], "missing orphan fixture")
        require(recover(user+1) == 12 and snapshot() == snapshot_after, "foreign user allowed")
        require(recover(user) == 0, "receipt cleanup failed")
        require(recover(user) == 10, "repeat cleanup was not empty")
        require(snapshot() == before and query("doubleclick.net") == CONTROL, "recovery incomplete")
        print("PASS: helper and watcher crash, ownership checks, offline cleanup and idempotency", flush=True)
    finally:
        if worker.poll() is None:
            worker.send_signal(signal.SIGCONT)
        terminate(worker)
        worker.stdin.close()
        worker.stdout.close()


def interrupted_session(profile):
    """Use a real systemd slice, temporary DNS stub and WireGuard in the private VM."""
    user = int(os.environ["SUDO_UID"])
    require(user > 0, "need a normal user")
    fixture = runpy.run_path(str(Path(__file__).with_name("dns_integration.py")))
    before = snapshot()
    require("table inet keep_this_table" in before["tables"], "unrelated rules missing")
    with fixture["stubs"]({DOMAIN: FIRST, "doubleclick.net": CONTROL, UNLISTED: CONTROL}):
        worker = subprocess.Popen([HELPER], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                  env=dict(os.environ, PKEXEC_UID=str(user)))
        try:
            reader = Events(worker.stdout)
            require(reader.read(time.monotonic() + 10)["event"] == "authorized", "missing handshake")
            send(worker.stdin, {"op":"connect", "profile":profile, "apps":True,
                                "rules":rules(DOMAIN, UNLISTED),
                                "options":{"ads":True, "doh":True}})
            ready = expect_ready(reader, None, expected={DOMAIN:"tunnel", UNLISTED:"direct"})
            require(ready["dns"]["active"] and ready["apps"], "missing crash controls")
            # The private TLS responder returns SECOND. Both hosts and the stub return FIRST.
            def query(name):
                return fixture["ask"](name, uid=user)
            require(query(DOMAIN) == SECOND and query(UNLISTED) == CONTROL, "resolver scope mismatch")
            require(query("doubleclick.net") == "NXDOMAIN", "filter not active")
            route = json.loads(ip("-j", "-4", "route", "get", SECOND, "uid", str(user)))[0]
            require(route["dev"] == WG_IF and ready["routes"] == 1, "DoH address was not routed")
            print("PASS: isolated DoH TLS, desktop and helper agree on selected site, direct site unchanged", flush=True)
            tables = snapshot()["tables"]
            require("table ip rla_" + str(user) in tables and any("rldns_" in t for t in tables),
                    "crash fixture did not own both nft tables")
            worker.kill()
            require(worker.wait(timeout=5) == -9, "unexpected stop")
            end = time.monotonic() + 15
            while snapshot() != before and time.monotonic() < end:
                time.sleep(.15)
            require(snapshot() == before, "orphaned interface, rule or table")
            require(query(DOMAIN) == FIRST and query("doubleclick.net") == CONTROL,
                    "DNS not back on its original path")
            paths("post-crash cleanup")
            print("PASS: SIGKILL removed WireGuard, app, DNS and site rules, unrelated table preserved", flush=True)
            dual_failure(profile, user, query, before)
            gateway_change(profile, user, before)
        finally:
            terminate(worker)
            worker.stdin.close()
            worker.stdout.close()


def learning_check(profile):
    """An ordinary user's real DNS queries feed the installed helper and Rust policy."""
    before = snapshot()
    fixture = runpy.run_path(str(Path(__file__).with_name("dns_integration.py")))
    ask, user = fixture["ask"], fixture["USER"]
    # Root verifies these names independently using the already private hosts file.
    # No resolv.conf change: the unprivileged client explicitly addresses each stub.
    hosts = Path("/dev/shm/routeleap-hosts")
    parent = "routeleap.net"
    require(os.path.samefile(hosts, "/etc/hosts") and not hosts.is_symlink()
            and socket.gethostbyname(parent) == CONTROL and hosts.stat().st_dev == hosts.parent.stat().st_dev,
            "missing private DNS fixture")

    def route(addr, iface):
        actual = json.loads(ip("-j", "-4", "route", "get", addr, "uid", str(user)))[0]
        require(actual["dev"] == iface, f"wrong desktop-user route for {addr}")

    with fixture["stubs"]({DOMAIN: FIRST, HEALTHY: SECOND, parent: CONTROL}):
        worker = subprocess.Popen([HELPER], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                  env=dict(os.environ, PKEXEC_UID=str(user)))
        try:
            reader = Events(worker.stdout)
            require(reader.read(time.monotonic() + 10)["event"] == "authorized", "missing handshake")
            send(worker.stdin, {"op": "connect", "profile": profile, "rules": [], "apps": False,
                                "options": {"learning": True}})
            ready = expect_ready(reader, None, expected={})
            require(ready["dns"]["active"] and not ready["routes"], "observer not ready")
            route(FIRST, CLIENT_IF)
            require(ask(HEALTHY) == SECOND and ask(DOMAIN, "127.0.0.54", tcp=True) == FIRST,
                    "synthetic DNS replies missing")
            learned = expect_ready(reader, None, expected={DOMAIN: "tunnel"})
            require(learned["learned"] == learned["routes"] == 1 and learned["dns"]["seen"] >= 2,
                    "unexpected DNS learning result")
            route(FIRST, WG_IF)
            route(SECOND, CLIENT_IF)
            # Open new sockets from the same desktop UID, with cached IPs.
            # The stub grants 90 s and the engine grants at most 60 s. Test
            # both boundaries without issuing another browser DNS query.
            code = """
import socket, ssl, sys
def require(value, message):
    if not value:
        raise RuntimeError(message)
""" + __import__("inspect").getsource(verify_tls) + """
verify_tls(*sys.argv[1:4])
verify_tls(*sys.argv[4:7])
"""
            started = time.monotonic()
            for seconds in (0, 59, 62, 95):
                while time.monotonic() - started < seconds:
                    event = reader.read(started + seconds + 12)
                    require(event["event"] != "error", "connection lost during cached test")
                subprocess.run([sys.executable, "-IB", "-c", code, FIRST, DOMAIN, WG_CLIENT,
                                SECOND, HEALTHY, CLIENT_ADDR],
                               user=user, group=user, extra_groups=(), cwd="/", check=True, timeout=14)
            print("PASS: new cached TLS/HTTP sockets across 60s and 90s with direct control", flush=True)
            # Root is not part of the selected UID.
            paths("DNS learning scoped to desktop UID")
            send(worker.stdin, {"op": "update", "rules": [], "learning": False})
            end = time.monotonic() + 10
            while True:
                event = reader.read(end)
                require(event["event"] != "error", "pause failed")
                if event["event"] == "status" and event["revision"] == 1 and not event["learning"]:
                    require(event["learned"] == event["routes"] == 1, "paused learning lost route")
                    break
            route(FIRST, WG_IF)
            send(worker.stdin, {"op": "reset"})
            end = time.monotonic() + 15
            while True:
                event = reader.read(end)
                require(event["event"] != "error", "learning reset failed")
                if event["event"] == "status" and not event["routes"] and not event["learned"]:
                    break
            route(FIRST, CLIENT_IF)
            send(worker.stdin, {"op": "update", "rules": [{"mode": "tunnel", "target": parent}],
                                "scopes": [parent], "learning": False})
            expect_ready(reader, None, expected={parent: "tunnel"})
            route(CONTROL, WG_IF)
            route(SECOND, CLIENT_IF)
            require(ask(HEALTHY) == SECOND, "missing scoped DNS answer")
            current = expect_ready(reader, None, expected={parent: "tunnel", HEALTHY: "tunnel"})
            require(current["routes"] == 2 and not current["learned"] and
                    dict(target=HEALTHY, result="tunnel", source="scope") in current["items"],
                    "explicit scope was treated as learned")
            route(SECOND, WG_IF)
            route(FIRST, CLIENT_IF)
            send(worker.stdin, {"op": "disconnect"})
            require(worker.wait(timeout=10) == 0, "learning disconnect failed")
            require(snapshot() == before, "observer left network state behind")
            route(SECOND, CLIENT_IF)
            print("PASS: DNS-driven TLS learning, pause, desktop UID, reset, manual subdomain and cleanup", flush=True)
        finally:
            terminate(worker)
            worker.stdin.close()
            worker.stdout.close()


def session(profile, abrupt_eof, apps=False, domains=False, auto=False):
    before = snapshot()
    worker = subprocess.Popen([HELPER], stdin=subprocess.PIPE, stdout=subprocess.PIPE)
    try:
        reader = Events(worker.stdout)
        send(worker.stdin, {"op": "connect", "profile": profile,
                            "rules": rules(FIRST, SECOND), "apps": False})
        expect_ready(reader, FIRST)
        paths("reconnect" if abrupt_eof else "connect", FIRST)
        send(worker.stdin, {"op": "status"})
        expect_ready(reader, FIRST, check_handshake=True)
        if not abrupt_eof:
            if apps:
                path = Path(__file__).resolve().with_name("apps_integration.py")
                probe_apps = runpy.run_path(str(path))["probe_apps"]
                probe_apps(endpoint=SERVER_ADDR, address=WG_CLIENT, direct=CLIENT_ADDR,
                           destination=CONTROL, port=PORT)
                paths("application cleanup", FIRST)
            send(worker.stdin, {"op": "update", "rules": rules(SECOND, FIRST)})
            expect_ready(reader, SECOND)
            paths("swap tunnel and exclusion", SECOND)
            send(worker.stdin, {"op": "reset"})
            expect_ready(reader, SECOND)
            paths("reset keeps manual rules", SECOND)
            if domains:
                domain_checks(worker, reader)
            if auto:
                automatic_checks(worker, reader)
            send(worker.stdin, {"op": "disconnect"})
            require(worker.wait(timeout=10) == 0, "disconnect failed")
        else:
            worker.stdin.close()
            require(worker.wait(timeout=10) == 0, "EOF cleanup failed")
        after = snapshot()
        changed = [k for k in before if after[k] != before[k]]
        require(not changed, f"cleanup changed {changed}")
        paths("EOF cleanup" if abrupt_eof else "disconnect cleanup")
    finally:
        terminate(worker)
        worker.stdin.close()
        worker.stdout.close()


def retry_recovery(profile):
    """One authorization, late peer DNS, repeat route loss, no profile substitutions."""
    before = snapshot()
    hosts = Path("/dev/shm/routeleap-hosts")
    require(hosts.samefile("/etc/hosts"), "not using isolated hosts")
    saved = hosts.read_text()
    alias = "late-peer.routeleap.net"
    profile = profile.replace(SERVER_ADDR + ":51820", alias + ":51820").replace(
        "PersistentKeepalive = 2", "PersistentKeepalive = 0")
    worker = subprocess.Popen([HELPER], stdin=subprocess.PIPE, stdout=subprocess.PIPE)
    reader = Events(worker.stdout)
    def retrying(reason):
        end = time.monotonic() + 15
        while True:
            event = reader.read(end)
            require(event["event"] != "error", "unexpected session error during recovery")
            if event.get("state") == "retrying":
                require(event.get("reason") == reason and 0 <= event["retry_in"] <= 60,
                        "incorrect recovery state")
                return
    try:
        hosts.write_text(saved + f"127.0.0.1 {alias}\n")
        send(worker.stdin, {"op":"connect", "profile":profile, "rules":rules(FIRST, SECOND), "apps":False})
        retrying("peer_dns")
        require(snapshot() == before, "failed DNS created routing state")
        send(worker.stdin, {"op":"try_now"})
        retrying("peer_dns")
        hosts.write_text(saved + f"{PEER_ADDRESSES[0]} {alias}\n")
        expect_ready(reader, FIRST, check_handshake=True)
        paths("automatic recovery after missing peer DNS", FIRST)
        keepalive = run("wg", "show", WG_IF, "persistent-keepalive").split()[-1]
        require(keepalive in ("off", "0"), "keepalive not restored")
        index = socket.if_nametoindex(WG_IF)
        for pause in (16, 0):
            ip("route", "add", "unreachable", PEER_ADDRESSES[0]+"/32")
            try:
                retrying("network")
                udp_echo(CONTROL, PORT, CLIENT_ADDR, SERVER_IF)
                time.sleep(pause)
            finally:
                ip("route", "del", "unreachable", PEER_ADDRESSES[0]+"/32")
            expect_ready(reader, FIRST)
            paths("recovered without restarting panel", FIRST)
            require(socket.if_nametoindex(WG_IF) == index, "unnecessary interface restart")
        send(worker.stdin, {"op":"disconnect"})
        require(worker.wait(timeout=10) == 0, "disconnect after retry failed")
    finally:
        hosts.write_text(saved)
        terminate(worker)
        worker.stdin.close()
        worker.stdout.close()
    require(snapshot() == before, "recovery left network state behind")
    print("PASS: peer DNS restored, two transport outages, direct control, same WireGuard link", flush=True)


def alternate_peer_check(profile):
    """Drop replies from just the initial synthetic address, regardless of libc order."""
    before = snapshot()
    records = run("getent", "ahostsv4", PEER_NAME).splitlines()
    choices = list(dict.fromkeys(row.split()[0] for row in records))
    require(sorted(choices) == sorted(PEER_ADDRESSES), "unexpected peer resolution")
    first, second = choices
    for addr in choices:
        route = json.loads(ip("-j", "-4", "route", "get", addr))[0]
        require(route["dev"] == CLIENT_IF and route.get("gateway") == SERVER_ADDR,
                "candidate is outside the isolated veth")
    profile = profile.replace(f"Endpoint = {SERVER_ADDR}:", f"Endpoint = {PEER_NAME}:")
    run("nft", "-f", "-", data=(
        "create table ip peer_loss\n"
        "add chain ip peer_loss local_in { type filter hook input priority filter; policy accept; }\n"
        f"add rule ip peer_loss local_in ip saddr {first} udp sport 51820 counter drop\n"))
    worker = subprocess.Popen([HELPER], stdin=subprocess.PIPE, stdout=subprocess.PIPE)
    try:
        reader = Events(worker.stdout)
        started = time.monotonic()
        send(worker.stdin, {"op": "connect", "profile": profile,
                            "rules": rules(FIRST, SECOND), "apps": False})
        initial = expect_ready(reader, FIRST)
        current = run("wg", "show", WG_IF, "endpoints").split()
        require(not initial["handshake"] and current[-1] == f"{first}:51820",
                "expected unavailable initial endpoint")
        end = started + 42
        while True:
            event = reader.read(end)
            require(event["event"] != "error", "peer retry failed")
            if event["event"] == "status" and event["handshake"]:
                break
        require(time.monotonic() - started >= 10, "premature retry")
        require(run("wg", "show", WG_IF, "endpoints").split() == [current[0], f"{second}:51820"],
                "peer identity, endpoint or port mismatch")
        require(json.loads(ip("-j", "link", "show", WG_IF))[0]["mtu"] == 1420, "MTU changed")
        drops = run("nft", "list", "chain", "ip", "peer_loss", "local_in")
        require("counter packets" in drops and "counter packets 0 " not in drops,
                "first endpoint failure was not exercised")
        paths("same peer after handshake timeout", FIRST)
        send(worker.stdin, {"op": "disconnect"})
        require(worker.wait(timeout=10) == 0, "peer fallback disconnect failed")
    finally:
        terminate(worker)
        worker.stdin.close()
        worker.stdout.close()
        run("nft", "delete", "table", "ip", "peer_loss")
    require(snapshot() == before, "peer fallback left network state behind")
    print("PASS: same-key alternate endpoint, real handshake, MTU, TCP+UDP, cleanup", flush=True)


def latency_check(profile):
    """Time only CONTROL, which is absent from both the tunnel and direct lists."""
    before = snapshot()
    require(WG_IF not in before["links"] and CLIENT_IF in before["links"],
            "expected a disconnected latency baseline")

    def verify(connected):
        # Check both destinations around every block. A nominally connected
        # session running entirely on the ordinary path would be misleading.
        for addr, device in ((CONTROL, CLIENT_IF), (FIRST, WG_IF if connected else CLIENT_IF)):
            route = json.loads(ip("-j", "-4", "route", "get", addr))[0]
            require(route["dev"] == device, f"unexpected latency path for {addr}")
        udp_echo(FIRST, PORT, WG_CLIENT if connected else CLIENT_ADDR,
                 WG_PEER if connected else SERVER_IF)

    @contextmanager
    def phase(connected):
        require(snapshot() == before, "latency block started with stale network state")
        if not connected:
            verify(False)
            yield
            verify(False)
            require(snapshot() == before, "disconnected latency baseline changed")
            return
        worker = subprocess.Popen([HELPER], stdin=subprocess.PIPE, stdout=subprocess.PIPE)
        try:
            reader = Events(worker.stdout)
            send(worker.stdin, {"op": "connect", "profile": profile,
                                "rules": rules(FIRST, SECOND), "apps": False})
            expect_ready(reader, FIRST)
            verify(True)
            send(worker.stdin, {"op": "status"})
            ready = expect_ready(reader, FIRST, check_handshake=True)
            require(ready["routes"] == 1 and ready["rx"] > 0 and ready["tx"] > 0,
                    "latency tunnel positive control failed")
            yield
            verify(True)
            send(worker.stdin, {"op": "disconnect"})
            require(worker.wait(timeout=10) == 0, "latency helper disconnect failed")
        finally:
            terminate(worker)
            worker.stdin.close()
            worker.stdout.close()
        require(snapshot() == before, "latency helper left network state behind")

    paired = runpy.run_path(str(Path(__file__).with_name("latency.py")))["paired"]
    paired(phase, (CONTROL, PORT), CLIENT_ADDR, SERVER_IF)


def panel_probe(profile, home):
    """Installed UI and real pkexec session, in this disposable root process only."""
    os.environ.clear()
    os.environ.update(
        PATH="/usr/sbin:/usr/bin:/sbin:/bin", LANG="C.UTF-8",
        HOME=home, TMPDIR=home, XDG_RUNTIME_DIR=home,
        XDG_CONFIG_HOME=home + "/config", XDG_CACHE_HOME=home + "/cache",
        XDG_DATA_HOME=home + "/data", QT_QPA_PLATFORM="offscreen",
    )
    sys.path.insert(0, "/usr/lib/routeleap")
    from routeleap import client, gui
    for module in (client, gui):
        require(Path(module.__file__).resolve().parent == Path("/usr/lib/routeleap/routeleap"),
                "desktop test must use the installed package")
    conf = Path(home) / "peer.conf"
    with conf.open("x", encoding="ascii") as stream:
        stream.write(profile)
    app = gui.W.QApplication(["routeleap"])
    app.setStyle("Fusion")
    session = client.Session()
    # Root fixture has no desktop session. The unprivileged package check
    # exercises real libsecret separately. Only keyring storage is substituted.
    ring = {}
    def backend(action, slot, value=None):
        if action == "store":
            ring[slot] = value
        return ring[slot]
    gui.vault._secret = backend
    panel = gui.Panel(session, enable_tray=False)
    process = None

    def wait_for(test, stage, limit=15):
        end = time.monotonic() + limit
        while True:
            app.processEvents()
            if test():
                return
            if process is not None and process.poll() is not None and not session.approved:
                raise RuntimeError(
                    f"UNVERIFIED: pkexec unavailable or unauthorized (exit {process.returncode}). "
                    "No Polkit settings were changed.")
            if time.monotonic() > end:
                detail = "authorized" if session.approved else "UNVERIFIED: pkexec authorization"
                raise RuntimeError(f"Desktop timeout: {stage} ({detail})")
            time.sleep(0.025)

    try:
        panel.show()
        app.processEvents()
        require(panel.isVisible() and panel.status["state"] == "offline", "panel did not open")
        require(panel.save(profile=str(conf), language="en"), "test profile selection failed")
        for rule in rules(FIRST, SECOND):
            panel.mode.setCurrentIndex(gui.MODES.index(rule["mode"]))
            panel.entry.setText(rule["target"])
            panel.add.click()
        require(panel.config["rules"] == rules(FIRST, SECOND), "panel did not save the rules")
        require(panel.connect_button.isEnabled(), "Connect control unavailable")
        panel.connect_button.click()
        process = session.child
        require(process is not None and list(process.args) ==
                ["/usr/bin/pkexec", "--disable-internal-agent", HELPER],
                "panel did not launch the installed helper via pkexec")
        wait_for(lambda: panel.status["state"] == "ready", "connect")
        require(session.approved, "missing authorization event")
        require(panel.status["routes"] == 1, "panel route count mismatch")
        require([panel.rules.item(i, 2).text() for i in (0, 1)] ==
                [panel.name("tunnel"), panel.name("direct")], "panel results mismatch")
        paths("desktop connect", FIRST)
        panel.diagnose.click()
        wait_for(lambda: panel.status.get("handshake") and panel.status.get("tx", 0) > 0
                 and panel.status.get("rx", 0) > 0, "WireGuard counters")
        panel.connect_button.click()
        wait_for(lambda: session.child is None and panel.status["state"] == "offline", "disconnect")
        require(process.returncode == 0, "pkexec helper did not exit cleanly")
        require(gui.read_config(gui.config_file())["rules"] == rules(FIRST, SECOND),
                "desktop preferences changed unexpectedly")
    finally:
        panel.quit()
        app.processEvents()
        if process is not None:
            try:
                process.wait(timeout=6)
            except subprocess.TimeoutExpired:
                terminate(process)
    require(panel.closed and not panel.isVisible(), "desktop window did not close")
    print("PASS: installed offscreen panel, real root pkexec pipe, rules, traffic and disconnect. "
          "No interactive user authorization tested.", flush=True)


def desktop_check(profile):
    # Keep Qt's process-global environment and caches out of the network harness.
    before = snapshot()
    with tempfile.TemporaryDirectory(prefix="routeleap-ui-", dir="/dev/shm") as directory:
        sys.stdout.flush()
        pid = os.fork()
        if pid == 0:
            try:
                os.umask(0o077)
                panel_probe(profile, directory)
            except BaseException:
                import traceback
                traceback.print_exc()
                sys.stderr.flush()
                os._exit(1)
            os._exit(0)
        _, status = os.waitpid(pid, 0)
        require(os.waitstatus_to_exitcode(status) == 0, "desktop integration incomplete")
    require(snapshot() == before, "desktop disconnect left network state behind")
    paths("desktop cleanup")


def dual_stack(profile, domains, apps):
    """Selected AAAA, /128 literals, application marks and cross-family cleanup."""
    ip("-6", "addr", "add", CLIENT_ADDR6 + "/64", "dev", CLIENT_IF, "nodad")
    for addr in FIRST6, SECOND6:
        ip("-6", "route", "add", addr + "/128", "via", SERVER_ADDR6,
           "dev", CLIENT_IF, "src", CLIENT_ADDR6)

    def check6(address, tunneled):
        expected = WG_CLIENT6 if tunneled else CLIENT_ADDR6
        iface = WG_IF if tunneled else CLIENT_IF
        require(json.loads(ip("-j", "-6", "route", "get", address))[0]["dev"] == iface,
                "unexpected IPv6 route")
        udp_echo(address, PORT, expected, WG_PEER if tunneled else SERVER_IF)
        token = secrets.token_hex(12) + "\n"
        with socket.create_connection((address, PORT), timeout=5) as tcp:
            tcp.sendall(token.encode())
            require(json.loads(tcp_line(tcp)) == [expected, token], "unexpected IPv6 TCP path")

    def state():
        return snapshot(), ip("-6", "rule", "show"), ip("-6", "route", "show", "table", "all")

    check6(FIRST6, False)
    check6(SECOND6, False)
    before = state()
    # With an IPv4-only peer, add and remove a v6 default on our veth.
    # No traffic can leave this private namespace pair. The /128 fixtures
    # remain reachable so loss of unrelated direct traffic is observable.
    worker = subprocess.Popen([HELPER], stdin=subprocess.PIPE, stdout=subprocess.PIPE)
    try:
        reader = Events(worker.stdout)
        send(worker.stdin, {"op": "connect", "apps": False, "profile": profile,
                            "rules": rules(FIRST, SECOND)})
        ready = expect_ready(reader, FIRST)
        require(not ready["ipv6_profile"], "expected IPv4-only peer")
        generation = ready["network_generation"]
        for verb in ("add", "del"):
            ip("-6", "route", verb, "default", "via", SERVER_ADDR6, "dev", CLIENT_IF)
            deadline = time.monotonic() + 20
            while True:
                event = reader.read(deadline)
                require(event["event"] != "error", "error during IPv6 default transition")
                if event["event"] != "status":
                    continue
                require(event["state"] == "ready", "v6 transition interrupted v4")
                udp_echo(CONTROL, PORT, CLIENT_ADDR, SERVER_IF)
                if (event["network_generation"] != generation and event["ipv6"] == (verb == "add")
                        and any(i["target"] == FIRST and i["result"] == "tunnel" for i in event["items"])):
                    generation = event["network_generation"]
                    break
            paths("IPv4 tunnel during IPv6 default " + verb, FIRST)
            check6(FIRST6, False)
            check6(SECOND6, False)
        worker.stdin.close()
        require(worker.wait(timeout=12) == 0, "v4 helper cleanup after v6 change")
        require(state() == before, "IPv6 default transition left session state")
    finally:
        if worker.poll() is None:
            worker.stdin.close()
            worker.wait(timeout=12)
    print("PASS: IPv6 default attached and removed with IPv4 WireGuard and direct TCP/UDP", flush=True)
    dual = profile.replace(f"{WG_CLIENT}/32", f"{WG_CLIENT}/32, {WG_CLIENT6}/128")
    dual = dual.replace("0.0.0.0/0", "0.0.0.0/0, ::/0")
    worker = subprocess.Popen([HELPER], stdin=subprocess.PIPE, stdout=subprocess.PIPE)
    try:
        reader = Events(worker.stdout)
        send(worker.stdin, {"op": "connect", "apps": False, "profile": dual,
                            "rules": rules(FIRST6, SECOND6)})
        expect_ready(reader, None, expected={FIRST6: "tunnel", SECOND6: "direct"})
        check6(FIRST6, True)
        check6(SECOND6, False)
        if apps:
            path = Path(__file__).resolve().with_name("apps_integration.py")
            runpy.run_path(str(path))["probe_apps"](
                endpoint=SERVER_ADDR, address=WG_CLIENT, direct=CLIENT_ADDR, destination=None,
                port=PORT, destination6=SECOND6, address6=WG_CLIENT6, direct6=CLIENT_ADDR6)
        if domains:
            send(worker.stdin, {"op": "update", "rules": rules(DUAL, SECOND6)})
            ready = expect_ready(reader, None, expected={DUAL: "tunnel", SECOND6: "direct"})
            require(ready["routes"] == 2, "A and AAAA routes not both present")
            paths("dual-stack domain", FIRST)
            check6(FIRST6, True)
            send(worker.stdin, {"op": "update", "rules": rules(DUAL, FIRST6)})
            ready = expect_ready(reader, None, expected={DUAL: "tunnel", FIRST6: "direct"})
            require(ready["routes"] == 1 and any(item["target"] == DUAL and item.get("partial")
                                                for item in ready["items"]), "missing partial route state")
            check6(FIRST6, False)
            paths("direct AAAA exclusion retains the independent A route", FIRST)
        worker.stdin.close()
        require(worker.wait(timeout=12) == 0, "dual-stack EOF cleanup failed")
        require(state() == before, "dual-stack cleanup changed network state")
        check6(FIRST6, False)
        print("PASS: selected IPv6 TCP/UDP, direct controls and dual-stack cleanup", flush=True)
    finally:
        terminate(worker)
        worker.stdin.close()
        worker.stdout.close()


def main(domains, auto):
    require(Path(HELPER).is_file(), "install the .deb first")
    parent_ns = os.stat("/proc/self/ns/net").st_ino
    remote = subprocess.Popen(
        ["unshare", "--net", sys.executable, "-I", str(Path(__file__).resolve()), "--peer"],
        stdin=subprocess.PIPE, stdout=subprocess.PIPE,
    )
    try:
        reader = Events(remote.stdout)
        pid = reader.read(time.monotonic() + 10)["pid"]
        require(pid == remote.pid, "unexpected peer process")
        peer_ns = os.stat(f"/proc/{pid}/ns/net").st_ino
        require(peer_ns != parent_ns, "peer shares client network")
        ip("link", "set", "lo", "up")
        ip("link", "add", CLIENT_IF, "type", "veth", "peer", "name", SERVER_IF)
        ip("link", "set", SERVER_IF, "netns", str(pid))
        client_secret, pub = keypair()
        send(remote.stdin, {"public": pub, "tls": auto})
        peer_public = reader.read(time.monotonic() + 15)["public"]
        ip("addr", "add", CLIENT_ADDR + "/30", "dev", CLIENT_IF)
        ip("addr", "add", "192.168.45.1/30", "dev", CLIENT_IF)
        ip("link", "set", CLIENT_IF, "up")
        ip("route", "add", "default", "via", SERVER_ADDR, "dev", CLIENT_IF)
        run("nft", "add", "table", "inet", "keep_this_table")
        profile = (
            "[Interface]\n"
            f"PrivateKey = {client_secret}\nAddress = {WG_CLIENT}/32\nMTU = 1420\n"
            "[Peer]\n"
            f"PublicKey = {peer_public}\nEndpoint = {SERVER_ADDR}:51820\n"
            "AllowedIPs = 0.0.0.0/0\nPersistentKeepalive = 2\n"
        )
        paths("initial direct paths")
        latency_check(profile)
        if auto and "--crash" in sys.argv:
            interrupted_session(profile)
        session(profile, abrupt_eof=False, apps="--apps" in sys.argv, domains=domains, auto=auto)
        session(profile, abrupt_eof=True)
        if auto:
            retry_recovery(profile)
            alternate_peer_check(profile)
            doctor_check(profile)
            game_check(profile)
            learning_check(profile)
        if "--desktop" in sys.argv:
            desktop_check(profile)
        dual_stack(profile, domains, "--apps" in sys.argv)
        remote.stdin.close()
        require(remote.wait(timeout=5) == 0, "peer failed")
        print("PASS: installed helper, real WireGuard, policy changes, reset, disconnect and EOF")
    finally:
        terminate(remote)
        remote.stdin.close()
        remote.stdout.close()


if __name__ == "__main__":
    if sys.argv[1:] == ["--peer"]:
        peer()
    elif set(sys.argv[1:]) <= {"--apps", "--domains", "--auto", "--desktop", "--crash"}:
        guard_empty_netns()
        auto_mode = "--auto" in sys.argv
        domains_mode = "--domains" in sys.argv or auto_mode
        with private_hosts(domains_mode, auto_mode):
            main(domains_mode, auto_mode)
    else:
        sys.exit("Usage: integration.py [--apps] [--domains] [--auto] [--desktop] [--crash]")
