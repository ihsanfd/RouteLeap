# SPDX-License-Identifier: AGPL-3.0-only
"""Optional cgroup/nft test, called by integration.py inside its isolated client."""
import importlib.util
import json
import os
from pathlib import Path
import secrets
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
with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as udp:
    udp.settimeout(4)
    udp.connect((dest, port))
    udp.send(payload)
    b = json.loads(udp.recv(1024))
print(json.dumps([a, b]))
"""


def probe_apps(*, endpoint, address, direct, destination, port):
    if os.geteuid() != 0 or os.path.samefile("/proc/self/ns/net", "/proc/1/ns/net"):
        raise RuntimeError("Only run the app probe in the integration network namespace")
    base = Path("/usr/lib/routeleap")
    module = base / "routeleap/apps.py"
    if not module.is_file():
        module = base / "apps.py"
    spec = importlib.util.spec_from_file_location("installed_rl_apps", module)
    apps = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(apps)
    uid = 65534
    routes = apps.AppRoutes(uid, endpoint, address)
    group = "routeleap-test-" + secrets.token_hex(10) + ".slice"
    parent = Path("/sys/fs/cgroup") / group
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
            # Synthetic namespaces only. Classify additional packets by port
            # and interface, without recording any payload.
            group_id = group + "/" + scope.name
            for hook, test in (("tx", "udp dport"), ("rx", "udp sport")):
                for test_port in (port, 51820):
                    apps._nft(f'add rule {routes.table} rlobs_{hook} {test} {test_port} '
                              f'socket cgroupv2 level 2 "{group_id}" counter\n')
            check("selected control", scope, uid, True)
            for hook in ("tx","rx"):
                print(apps._run(["/usr/sbin/nft", "-n", "list", "chain",
                                 *routes.table.split(), "rlobs_" + hook]), flush=True)
            print("Control application packets:", counters(True), flush=True)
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
    parent.mkdir()
    try:
        scope.mkdir()
        sibling.mkdir()
        with patch.object(apps, "_cgroup", return_value=group):
            try:
                routes.start()
                observe()
                check("wrong uid", scope, uid - 1, False)
                routes.exclude({destination})
                check("exclusion", scope, uid, False)
                routes.exclude(set())
                check("restored", scope, uid, True)
                routes.observe(scope.name)  # Closing while observing must clean up too.
            finally:
                routes.close()
            check("cleaned", scope, uid, False)
            if objects() != baseline:
                raise AssertionError("App cleanup changed the original nft ruleset")
    finally:
        for directory in (sibling, scope, parent):
            if directory.exists():
                directory.rmdir()
    print("PASS: TCP/UDP app cgroup, UID, exclusions, restore and cleanup", flush=True)
