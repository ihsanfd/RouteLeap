# SPDX-License-Identifier: AGPL-3.0-only
"""Installed Linux package, real WireGuard and a private two-namespace peer."""
import os
from pathlib import Path
import runpy
import subprocess
import sys
import time
from types import SimpleNamespace

sys.path.insert(0, "/usr/lib/routeleap")
from routeleap.network import Network
from routeleap.profile import parse_profile
from routeleap.route_evidence import Evidence

TEST = Path(__file__).with_name("integration.py")
lab = SimpleNamespace(**runpy.run_path(str(TEST)))

def run():
    uid = int(os.environ["SUDO_UID"])
    lab.require(uid > 0, "need an ordinary user")
    proc = subprocess.Popen(["unshare", "--net", sys.executable, "-IB", str(TEST), "--peer"],
                            stdin=subprocess.PIPE, stdout=subprocess.PIPE)
    try:
        reader = lab.Events(proc.stdout)
        pid = reader.read(time.monotonic() + 10)["pid"]
        lab.require(pid == proc.pid and not os.path.samefile(
            "/proc/self/ns/net", f"/proc/{pid}/ns/net"), "expected separate peer")
        lab.ip("link", "set", "lo", "up")
        lab.ip("link", "add", lab.CLIENT_IF, "type", "veth", "peer", "name", lab.SERVER_IF)
        lab.ip("link", "set", lab.SERVER_IF, "netns", str(pid))
        secret, public = lab.keypair()
        lab.send(proc.stdin, {"public": public, "tls": True})
        remote = reader.read(time.monotonic() + 15)["public"]
        lab.ip("addr", "add", lab.CLIENT_ADDR + "/30", "dev", lab.CLIENT_IF)
        lab.ip("link", "set", lab.CLIENT_IF, "up")
        lab.ip("route", "add", "default", "via", lab.SERVER_ADDR, "dev", lab.CLIENT_IF)
        profile = parse_profile(
            f"[Interface]\nPrivateKey = {secret}\nAddress = {lab.WG_CLIENT}/32\nMTU = 1420\n"
            f"[Peer]\nPublicKey = {remote}\nEndpoint = {lab.SERVER_ADDR}:51820\nAllowedIPs = 0.0.0.0/0\n")
        lab.run("nft", "add", "table", "inet", "preserve")
        before = lab.snapshot()
        net = Network(uid, profile, lab.SERVER_ADDR)
        try:
            net.start(False)
            net.apply({lab.FIRST}, {lab.SECOND})
            reset_ip = lab.PEER_ADDRESSES[1]
            rows = [({"target": name}, {addr: "manual"}) for name, addr in
                    zip(("first", "second", "third"), (lab.FIRST, lab.SECOND, reset_ip))]
            engine = SimpleNamespace(rows=rows, extra=[], items=[
                dict(target=rule["target"], result="tunnel" if i == 0 else "direct")
                for i, (rule, _) in enumerate(rows)])
            obs = Evidence(net)
            lab.require(obs.items(engine) == engine.items and not obs.disabled,
                        "did not install scoped observation table")
            lab.udp_echo(lab.FIRST, 443, lab.CLIENT_ADDR, lab.SERVER_IF)
            lab.require(obs.items(engine) == engine.items, "included another user's UDP")
            code = """
import socket, sys, json
for addr, interface in [(sys.argv[1], 'rlwgpeer'), (sys.argv[2], 'rlpeer')]:
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as udp:
        udp.settimeout(5)
        udp.connect((addr, 443))
        udp.send(b'probe')
        peer = json.loads(udp.recv(1024))
        if peer[1:] != [interface, 'probe']:
            raise RuntimeError('Unexpected path at peer')
try:
    socket.create_connection((sys.argv[3], 443), timeout=3).close()
except ConnectionRefusedError:
    pass
else:
    raise RuntimeError('Missing TCP reset')
"""
            subprocess.run([sys.executable, "-IB", "-c", code, lab.FIRST, lab.SECOND, reset_ip],
                           user=uid, group=int(os.environ["SUDO_GID"]), extra_groups=(), cwd="/",
                           check=True, timeout=20)
            observed = [r.get("observed") for r in obs.items(engine)]
            lab.require(observed == ["tunnel", "direct", "reset"], f"observations {observed}")
            lab.require(obs.resets == {"third"}, "lost direct TCP reset")
            obs.items(engine)
            lab.require(not obs.resets, "same reset repeated")
            obs.invalidate()
            lab.require(obs.items(engine) == obs.items(engine) == engine.items and not obs.disabled,
                        "stale observations after change")
        finally:
            net.close()
        lab.require(before == lab.snapshot(), "residual evidence table or policy")
        print("PASS: user-scoped UDP/443 tunnel and direct, peer TCP reset, expiry reset and cleanup")
    finally:
        lab.terminate(proc)
        proc.stdin.close()
        proc.stdout.close()


if __name__ == "__main__":
    lab.guard_empty_netns()
    with lab.private_hosts(True, True):
        run()
