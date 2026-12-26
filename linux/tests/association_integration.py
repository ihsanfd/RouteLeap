# SPDX-License-Identifier: AGPL-3.0-only
"""Run as root only in a disposable network + private mount namespace.

The actual socket owner, snapshot and promotion logic all run as a regular user.
The public-looking peer addresses are assigned to this namespace's loopback.
"""
from contextlib import ExitStack
import json
import os
import socket
import subprocess
import sys


APP = "/opt/rl-association-test"
IPS = ("93.184.216.37", "93.184.216.38", "93.184.216.39")

SOURCE = r"""
#include <arpa/inet.h>
#include <stdio.h>
#include <unistd.h>

int main(int argc, char **argv) {
    if (argc != 4 || !getuid() || getuid() != geteuid()) return 2;
    for (int i = 1; i < argc; i++) {
        int sock = socket(AF_INET, SOCK_STREAM, 0);
        struct sockaddr_in peer = {.sin_family = AF_INET, .sin_port = htons(443)};
        if (sock < 0 || inet_pton(AF_INET, argv[i], &peer.sin_addr) != 1 ||
            connect(sock, (struct sockaddr*)&peer, sizeof(peer)) < 0) return 3;
    }
    puts("ready");
    fflush(stdout);
    return getchar() == EOF ? 0 : 4;
}
"""

PROBE = r"""
import os
import select
import subprocess
import sys
sys.path.insert(0, "/usr/lib/routeleap")
from routeleap import association, preferences
from routeleap.autolearn import promotions

app, a, b, unrelated = sys.argv[1:]
if not os.getuid() or os.getuid() != os.geteuid() or not association.eligible(app):
    raise RuntimeError("invalid test identity or executable")
mapping = {a: "sample.org", b: "another.org"}
settings = dict(preferences.defaults(), apps=[], app_mode=True, game=False,
                learning=True, learn_apps=True)
with subprocess.Popen([app,a,b,unrelated], stdin=subprocess.PIPE, stdout=subprocess.PIPE) as child:
    try:
        if not select.select([child.stdout], [], [], 4)[0] or child.stdout.readline() != b"ready\n":
            raise RuntimeError("test sockets failed")
        observations = association.snapshot(set(mapping))
        if sorted(observations) != sorted([(app, a), (app, b)]):
            raise AssertionError("did not isolate both verified connections")
        if promotions(settings, mapping, [observations[0]]):
            raise AssertionError("single site triggered an application rule")
        if promotions(settings, mapping, observations) != [app]:
            raise AssertionError("two distinct learned destinations did not promote this exact app")
        import time
        from unittest.mock import Mock
        from routeleap import gui
        from routeleap.engine import lease_time
        os.environ["QT_QPA_PLATFORM"] = "offscreen"
        ui = gui.W.QApplication(["routeleap"])
        session = Mock(revision=3)
        panel = gui.Panel(session, enable_tray=False)
        panel.timer.stop()
        panel.readonly = True
        panel.config.update(settings)
        session.poll.return_value = [dict(event="status", state="ready", handshake=True, apps=True, revision=3,
            items=[dict(target=h, source="learned", result="tunnel") for h in mapping.values()],
            app_evidence=[[ip, host, lease_time()+10] for ip, host in mapping.items()])]
        panel.poll()
        panel.timer.stop()
        if set(panel.config["cached"]) != set(mapping.values()) or panel.app_learner.job is None:
            raise AssertionError("live status did not start a worker with the two verified names")
        stop = time.monotonic() + 4
        while panel.app_learner.job is not None and time.monotonic() < stop:
            ui.processEvents()
            time.sleep(.002)
        if panel.config["learned_apps"] != [app]:
            raise AssertionError("installed desktop did not retain the learned executable")
        session.watch.assert_called_once_with([dict(path=app, match="path", mode="tunnel")])
        panel.close()
        print("PASS: installed Qt learner, asynchronous socket evidence, exact tunnel command")
    finally:
        child.stdin.close()
        child.wait(timeout=4)
if association.snapshot(mapping):
    raise AssertionError("stale association after app exit")
print("PASS: non-root /proc TCP snapshot, unrelated IP ignored, two-site app promotion, exit cleanup")
"""


def run(*argv):
    return subprocess.check_output(argv, text=True, timeout=5).strip()


def main():
    if (not sys.platform.startswith("linux") or os.geteuid() != 0 or
            any(os.path.samefile(f"/proc/1/ns/{ns}", f"/proc/self/ns/{ns}") for ns in ("net", "mnt"))
            or run("findmnt", "-n", "-o", "PROPAGATION", "-T", "/opt") != "private"
            or os.path.realpath("/opt") != "/opt"
            or [i["ifname"] for i in json.loads(run("ip", "-j", "link"))] != ["lo"]
            or any(run("ip", family, "route", "show", "default") for family in ("-4", "-6"))):
        raise RuntimeError("requires a fresh private, loopback-only test namespace")
    run("ip", "link", "set", "lo", "up")
    run("mount", "-n", "-t", "tmpfs", "-o", "size=8m,nosuid,nodev,mode=0755", "tmpfs", "/opt")
    try:
        os.mkdir(APP, 0o700)
        os.chown(APP, 65534, 65534)
        executable = APP + "/SamplePlayer"
        kwargs = dict(user=65534, group=65534, extra_groups=(), cwd=APP, umask=0o077,
                      env={"PATH": "/usr/bin:/bin", "HOME": APP, "TMPDIR": APP},
                      text=True, check=True, timeout=12)
        subprocess.run(["/usr/bin/cc", "-x", "c", "-", "-o", executable], input=SOURCE, **kwargs)
        with ExitStack() as listeners:
            for address in IPS:
                run("ip", "addr", "add", address + "/32", "dev", "lo")
                server = listeners.enter_context(socket.socket(socket.AF_INET, socket.SOCK_STREAM))
                server.bind((address, 443))
                server.listen(4)
            subprocess.run(["/usr/bin/python3", "-IB", "-c", PROBE, executable, *IPS], **kwargs)
    finally:
        run("umount", "-n", "/opt")


if __name__ == "__main__":
    main()
