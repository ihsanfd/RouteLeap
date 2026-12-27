# SPDX-License-Identifier: AGPL-3.0-only
"""Optional cgroup/nft test, called by integration.py inside its isolated client."""
from contextlib import contextmanager
import json
import os
from pathlib import Path
import secrets
import select
import shutil
import tempfile
import subprocess
import sys
import time
from concurrent.futures import ThreadPoolExecutor
from unittest.mock import patch


# All processes join the requested cgroup and drop credentials before opening sockets.
_CHILD = """
import json, os, socket, sys
scope, uid, dest, port, token = sys.argv[1:]
if scope:
    with open(scope + "/cgroup.procs", "w") as stream:
        stream.write(str(os.getpid()))
os.setgroups([])
os.setgid(int(uid))
os.setuid(int(uid))
port = int(port)
payload = token.encode() + b"\\n"
with socket.create_connection((dest, port), timeout=4) as tcp:
    tcp.sendall(payload)
    with tcp.makefile("rb") as reader:
        a = json.loads(reader.readline(1024))
with socket.socket(socket.AF_INET6 if ":" in dest else socket.AF_INET, socket.SOCK_DGRAM) as udp:
    udp.settimeout(4)
    udp.connect((dest, port))
    udp.send(payload)
    b = json.loads(udp.recv(1024))
print(json.dumps([a, b]))
"""


def probe_apps(*, endpoint, address, direct, destination, port,
               address6=None, direct6=None, destination6=None):
    if os.geteuid() != 0 or os.path.samefile("/proc/self/ns/net", "/proc/1/ns/net"):
        raise RuntimeError("Only run the app probe in the integration network namespace")
    base = Path("/usr/lib/routeleap")
    sys.path.insert(0, str(base))
    try:
        from routeleap import apps
    finally:
        sys.path.pop(0)
    uid = 65534
    wg_port = int(subprocess.check_output(["wg", "show", "rlwg0", "listen-port"], timeout=5))
    routes = apps.AppRoutes(uid, endpoint, address, wg_port, address6=address6)
    if address6:
        address, direct, destination = address6, direct6, destination6
    group = "routeleap-test-" + secrets.token_hex(10) + ".slice"
    home = Path("/sys/fs/cgroup") / group
    parent = home / "routeleap.slice"
    direct_parent = home / "routeleapdirect.slice"
    apps_parent = home / "app.slice"
    direct_child = direct_parent / ("rldirect-" + secrets.token_hex(16) + ".scope")
    selected, other = (apps_parent / ("app-" + name + ".scope") for name in ("first", "second"))
    scope = parent / ("rlapp-" + secrets.token_hex(16) + ".scope")
    sibling = parent / ("rlapp-" + secrets.token_hex(16) + ".scope")

    def check(label, where, user, via):
        token = secrets.token_hex(12)
        data = subprocess.check_output(
            [sys.executable, "-I", "-c", _CHILD, str(where) if where else "",
             str(user), destination, str(port), token],
            timeout=11, cwd="/", text=True,
        )
        message = token + "\n"
        ip, interface = (address, "rlwgpeer") if via else (direct, "rlpeer")
        if json.loads(data) != [[ip, message], [ip, interface, message]]:
            raise AssertionError(f"Wrong application path: {label}")

    def objects():
        # Stateless output ignores normal packet counter increments but includes
        # the actual tables, chains, rules, named counters and other objects.
        return subprocess.check_output(
            ["/usr/sbin/nft", "-s", "-n", "list", "ruleset"], timeout=5)

    install = apps._nft

    def checked_nft(script):
        try:
            install(script)
        except RuntimeError:
            # Only this isolated fixture can print parser diagnostics. Keep
            # the installed helper's error redaction and transaction intact.
            subprocess.run(["/usr/sbin/nft", "--check", "-f", "-"], text=True,
                           input=script, timeout=5, check=False)
            raise

    def counters(active):
        status = routes.read_observation()
        if (not status or status["finished"] is not False
                or not 0 < status["remaining"] <= 60):
            raise AssertionError("Expected an active 60-second observation")
        for field in ("tcp_tx", "tcp_rx", "udp_tx", "udp_rx"):
            count = status[field]
            if type(count) is not int or count < 0 or (count > 0) != active:
                raise AssertionError(f"Unexpected {field} for observed app: {count}")
        return status

    def observe():
        initial = objects()
        routes.observe(scope.name)
        started = time.monotonic()
        counters(False)
        check("outside", None, uid, False)
        check("sibling in routed slice", sibling, uid, True)
        counters(False)
        check("selected without sibling", scope, uid, True)
        isolated = counters(True)
        print("Individual application packets:", isolated, flush=True)
        if isolated["udp_tx"] != 1 or isolated["udp_rx"] != 1:
            raise AssertionError("Unexpected number of packets in the single-app control")
        with ThreadPoolExecutor(max_workers=2) as pool:
            simultaneous = pool.submit(check, "sibling during observation", sibling, uid, True)
            check("selected", scope, uid, True)
            simultaneous.result()
        measured = counters(True)
        print("Cumulative packets after concurrent launches:", measured, flush=True)
        if measured["udp_tx"] != 2 or measured["udp_rx"] != 2:
            raise AssertionError("Unexpected UDP packet count during concurrent launches")
        # Leave the observer unpolled for a full minute. Check the kernel
        # expiry independently before the helper gets a chance to clean up.
        time.sleep(max(0, started + 61.5 - time.monotonic()))
        frozen = apps._meter_counts(routes.table)
        check("kernel expiry without polling", scope, uid, True)
        if apps._meter_counts(routes.table) != frozen:
            raise AssertionError("Kernel counters continued past the observation window")
        expired = routes.read_observation()
        if not expired or expired["finished"] is not True or expired["remaining"] != 0:
            raise AssertionError("Observation did not expire")
        for field in ("tcp_tx", "tcp_rx", "udp_tx", "udp_rx"):
            if expired[field] < measured[field]:
                raise AssertionError("Observation lost live packet counts")
        if objects() != initial:
            raise AssertionError("Expired observation left nft objects behind")
        check("routing after expiry", scope, uid, True)
        if routes.read_observation() != expired:
            raise AssertionError("Expired counters changed")
        routes.observe(sibling.name)
        counters(False)
        routes.stop_observation()
        if routes.read_observation() is not None or objects() != initial:
            raise AssertionError("Cancellation did not clean up the observation")
        print("PASS: real TCP/UDP TX and RX, outside and sibling isolation, "
              "real 60s kernel expiry without polling and cancellation", flush=True)

    baseline = objects()
    home.mkdir()
    try:
        for folder in (parent, direct_parent, apps_parent, scope, sibling, direct_child, selected, other):
            folder.mkdir()
        with patch.object(apps, "_cgroup", return_value=group + "/routeleap.slice"), \
             patch.object(apps, "_nft", checked_nft):
            try:
                routes.start()
                check("wrong uid", scope, uid - 1, False)
                routes.exclude({destination})
                check("exclusion", scope, uid, False)
                routes.exclude(set())
                check("restored", scope, uid, True)
                if address6:
                    _test_dual(routes, selected, destination, port, direct, address)
                else:
                    observe()
                    _test_auto(routes, selected, other, destination, port, direct, address, check, direct_child)
                routes.observe(scope.name)  # Closing while observing must clean up too.
            finally:
                routes.close()
            check("cleaned", scope, uid, False)
            if objects() != baseline:
                raise AssertionError("App cleanup changed the original nft ruleset")
    finally:
        for directory in (other, selected, direct_child, sibling, scope,
                          apps_parent, direct_parent, parent, home):
            if directory.exists():
                directory.rmdir()
    print("PASS: TCP/UDP app cgroup, UID, exclusions, restore and cleanup", flush=True)


# Two private executable copies allow testing same-name/different-path processes
# without relying on any real installed desktop application. They run the same
# isolated TCP/UDP client as above under the unprivileged test account.
_WATCH = """
import json, socket, sys, select, time
dest, port = sys.argv[1:]
print("ready", flush=True)
for line in sys.stdin:
    token = line.strip()
    if token.startswith("hold "):
        # The isolated peer consumes one TCP line before returning to UDP.
        # Hold both replies there while the controller changes the app set.
        _, mode, msg = token.split()
        payload = msg.encode()
        with socket.create_connection((dest, int(port)), timeout=4) as tcp:
            tcp.sendall(payload)
            time.sleep(0.08)
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as udp:
                udp.settimeout(4)
                udp.connect((dest, int(port)))
                udp.send(payload)
                if select.select([udp, tcp], [], [], 0.06)[0]:
                    raise AssertionError("Echo peer did not hold both requests")
                source = udp.getsockname()
                if mode == "rebind":
                    udp.close()
                print(json.dumps(source), flush=True)
                assert sys.stdin.readline().strip() == "resume"
                tcp.sendall(b"\\n")
                tcp.shutdown(socket.SHUT_WR)
                with tcp.makefile("rb") as reader:
                    a = json.loads(reader.readline(1024))
                    assert not reader.read(1)
                b = None if mode == "rebind" else json.loads(udp.recv(1024))
                print(json.dumps([a, b]), flush=True)
        continue
    if token.startswith("bind "):
        _, local, source_port = token.split()
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as udp:
            udp.bind((local, int(source_port)))
            udp.connect((dest, int(port)))
            print("bound", flush=True)
            print("stale" if select.select([udp], [], [], 0.5)[0] else "empty", flush=True)
        continue
""" + "\n".join("    " + line for line in _CHILD[_CHILD.index("port = int"):].splitlines())


@contextmanager
def _fixture(exe, scope, uid, destination, port):
    def prepare():
        # This is the fixture launcher, not the app discovery implementation.
        (scope / "cgroup.procs").write_text(str(os.getpid()))
        os.setgroups([])
        os.setgid(uid)
        os.setuid(uid)

    with subprocess.Popen([exe, "-I", "-u", "-c", _WATCH, destination, str(port)],
                          preexec_fn=prepare, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                          cwd="/", text=True) as child:
        try:
            def read():
                if not select.select([child.stdout], [], [], 11)[0]:
                    raise AssertionError("Application traffic timed out")
                return child.stdout.readline().rstrip()

            if read() != "ready":
                raise AssertionError("Could not start test application")

            def check(ip, interface):
                message = secrets.token_hex(12) + "\n"
                child.stdin.write(message)
                child.stdin.flush()
                if json.loads(read()) != [[ip, message], [ip, interface, message]]:
                    raise AssertionError("Unexpected automatic application route")
                if (scope / "cgroup.procs").read_text().split().count(str(child.pid)) != 1:
                    raise AssertionError("App was moved out of its original scope")

            def command(text):
                child.stdin.write(text + "\n")
                child.stdin.flush()
                return read()

            check.command = command
            check.read = read
            yield check
        finally:
            child.stdin.close()
            if child.poll() is None:
                child.terminate()
            try:
                child.wait(timeout=3)
            except subprocess.TimeoutExpired:
                child.kill()


def _test_dual(routes, selected, destination, port, direct, address):
    with tempfile.TemporaryDirectory() as td:
        root = Path(td)
        root.chmod(0o711)
        exe = root / ("rlfixture-" + secrets.token_hex(8))
        shutil.copyfile(sys.executable, exe)
        exe.chmod(0o755)
        with _fixture(exe, selected, routes.uid, destination, port) as check:
            check(direct, "rlpeer")
            status = routes.set_rules([dict(path=str(exe), match="path", mode="tunnel")])
            if not status[0]["socket_match"]:
                raise AssertionError("Missing dual-stack socket policy")
            routes.observe(status[0]["scope"])
            check(address, "rlwgpeer")
            counts = routes.read_observation()
            if counts["udp_tx"] != 1 or counts["udp_rx"] != 1 or not counts["tcp_rx"]:
                raise AssertionError("IPv6 packet counters did not match")
            routes.stop_observation()
            routes.exclude({destination, "8.8.8.8"})
            check(direct, "rlpeer")
            routes.set_rules([])
            routes.exclude(set())
            check(direct, "rlpeer")
    print("PASS: IPv6 app ownership, TCP/UDP routes, observation, exceptions and removal", flush=True)


def _delayed(routes, first, other, path, second, address):
    def stale():
        raw = subprocess.check_output(["/usr/sbin/nft", "-j", "list", "counter",
                                       *routes.table.split(), "udp_stale"], timeout=5)
        return next(row["counter"]["packets"] for row in json.loads(raw)["nftables"]
                    if "counter" in row)
    before = stale()
    for mode in ("hold", "rebind"):
        msg = secrets.token_hex(12)
        local, source_port = json.loads(first.command(f"hold {mode} {msg}"))
        if mode == "hold":
            routes.set_rules([dict(path, path=str(second)), path])
        elif other.command(f"bind {local} {source_port}") != "bound":
            raise AssertionError("Could not reproduce UDP port reuse")
        replies = json.loads(first.command("resume"))
        expected = [address, "rlwgpeer", msg] if mode == "hold" else None
        if replies != [[address, msg + "\n"], expected]:
            raise AssertionError("Lost a delayed reply after a rule change or half close")
        if mode == "hold":
            routes.set_rules([path])
        elif other.read() != "empty" or stale() != before + 1:
            raise AssertionError("Late reply delivered to a different owner or drop unconfirmed")
    print("PASS: delayed TCP half-close, UDP continuity and rejected late reply after port reuse",
          flush=True)


def _test_auto(routes, selected, other, destination, port, direct, address, check, direct_child):
    uid = routes.uid

    def expect(rows, count, state="matched"):
        if len(rows) != 1 or rows[0]["state"] != state or rows[0]["count"] != count:
            raise AssertionError("Unexpected discovery state: " + repr(rows))
        return rows[0]["scope"]

    with tempfile.TemporaryDirectory() as td:
        root = Path(td)
        root.chmod(0o711)
        name = "rlfixture-" + secrets.token_hex(8)
        first, second = root / name, root / "second" / name
        second.parent.mkdir(mode=0o755)
        second.parent.chmod(0o711)
        for exe in (first, second):
            shutil.copyfile(sys.executable, exe)
            exe.chmod(0o755)
        path = dict(path=str(first), match="path", mode="tunnel")
        by_name = dict(path, match="name")
        bypass = dict(path, mode="direct")
        with _fixture(first, selected, uid, destination, port) as one:
            one(direct, "rlpeer")
            token = expect(routes.set_rules([path]), 1)
            routes.observe(token)
            one(address, "rlwgpeer")
            with _fixture(second, other, uid, destination, port) as two:
                expect(routes.refresh(), 1)
                two(direct, "rlpeer")
                report = routes.read_observation()
                if report["udp_rx"] != 1 or report["udp_tx"] != 1:
                    raise AssertionError("Discovery observation included a non-selected executable")
                routes.stop_observation()
                expect(routes.set_rules([by_name]), 2)
                two(address, "rlwgpeer")
                # Direct beats a conflicting all-name rule for the selected path only.
                a, b = routes.set_rules([by_name, bypass])
                if a["state"] != "conflict" or a["count"] != 1 or b["count"] != 1:
                    raise AssertionError("Direct app exception lost priority")
                one(direct, "rlpeer")
                two(address, "rlwgpeer")
                # Give this synthetic user the same site-routing policy as the
                # active helper, below the helper's two existing fwmark rules.
                rule = ["pref", "16574", "to", destination + "/32", "uidrange",
                        f"{uid}-{uid}", "lookup", "48932"]

                def policy(op):
                    subprocess.run(["/usr/sbin/ip", "-4", "rule", op, *rule],
                                   check=True, timeout=5)

                policy("add")
                try:
                    expect(routes.set_rules([bypass]), 1)
                    two(address, "rlwgpeer")
                    one(direct, "rlpeer")
                    check("direct panel versus site", direct_child, uid, False)
                    routes.set_rules([])
                    one(address, "rlwgpeer")
                finally:
                    policy("del")
            expect(routes.set_rules([path]), 1)
            if not routes.sockets.rules:
                raise AssertionError("Socket identity not attached on the reference kernel")
            with _fixture(second, selected, uid, destination, port) as unrelated:
                token = expect(routes.refresh(), 1)
                if not routes.app_status[0]["socket_match"]:
                    raise AssertionError("Missing shared-group executable indicator")
                routes.observe(token)
                one(address, "rlwgpeer")
                unrelated(direct, "rlpeer")
                if routes.read_observation()["udp_tx"] != 1:
                    raise AssertionError("Shared group contained unrelated packets")
                routes.stop_observation()
                _delayed(routes, one, unrelated, path, second, address)
                routes.set_rules([by_name, bypass])
                one(direct, "rlpeer")
                unrelated(address, "rlwgpeer")
                routes.exclude({destination})
                unrelated(direct, "rlpeer")
                routes.exclude(set())
                routes.set_rules([path])
                first_mark = routes.sockets.rules[0].mark
                routes.set_rules([path, dict(path, path=str(second))])
                if routes.sockets.rules[0].mark != first_mark:
                    raise AssertionError("Adding a second application changed the first socket policy")
                unrelated(address, "rlwgpeer")
                routes.set_rules([path])
                print("PASS: socket identity, shared group, counters, exception and bypass", flush=True)
            expect(routes.refresh(), 1)
            one(address, "rlwgpeer")
        expect(routes.refresh(), 0, "waiting")
        with _fixture(first, other, uid, destination, port) as new:
            new(address, "rlwgpeer")  # First connection, before any process poll.
            expect(routes.refresh(), 1)
            new(address, "rlwgpeer")
            routes.set_rules([])
            if routes.sockets.fd is not None:
                raise AssertionError("Empty socket policy retained a link")
            new(direct, "rlpeer")
            # Simulate an older kernel without changing any host BPF setting.
            with patch.object(routes.sockets, "start"):
                expect(routes.set_rules([path]), 1)
                new(address, "rlwgpeer")
                with _fixture(second, other, uid, destination, port) as unrelated:
                    expect(routes.refresh(), 0, "shared")
                    unrelated(direct, "rlpeer")
                    new(direct, "rlpeer")
                routes.set_rules([])
            print("PASS: unavailable socket hook falls back to verified dedicated scopes", flush=True)
    print("PASS: existing and new app paths, same-name executables, direct over site, "
          "shared-scope isolation, selected counters, unchanged cgroups", flush=True)
