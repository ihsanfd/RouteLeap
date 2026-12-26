# SPDX-License-Identifier: AGPL-3.0-only
"""Optional cgroup/nft test, called by integration.py inside its isolated client."""
import importlib.util
import json
import os
from pathlib import Path
import secrets
import subprocess
import sys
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
    scope = parent / "probe.scope"

    def check(label, inside, user, via):
        token = secrets.token_hex(12)
        data = subprocess.check_output(
            [sys.executable, "-I", "-c", _CHILD, str(scope) if inside else "",
             str(user), destination, str(port), token],
            timeout=11, cwd="/", text=True,
        )
        message = token + "\n"
        ip, interface = (address, "rlwgpeer") if via else (direct, "rlpeer")
        if json.loads(data) != [[ip, message], [ip, interface, message]]:
            raise AssertionError(f"Wrong application path: {label}")

    parent.mkdir()
    try:
        scope.mkdir()
        try:
            with patch.object(apps, "_cgroup", return_value=group):
                try:
                    routes.start()
                    check("selected", True, uid, True)
                    check("outside", False, uid, False)
                    check("wrong uid", True, uid - 1, False)
                    routes.exclude({destination})
                    check("exclusion", True, uid, False)
                    routes.exclude(set())
                    check("restored", True, uid, True)
                finally:
                    routes.close()
                check("cleaned", True, uid, False)
        finally:
            scope.rmdir()
    finally:
        parent.rmdir()
    print("PASS: TCP/UDP app cgroup, UID, exclusions, restore and cleanup", flush=True)
