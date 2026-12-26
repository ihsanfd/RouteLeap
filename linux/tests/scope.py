# SPDX-License-Identifier: AGPL-3.0-only
"""Test an actual unprivileged launcher and systemd user scope on the disposable VM."""
import os
from pathlib import Path
import subprocess
import sys
import tempfile

sys.path.insert(0, "/usr/lib/routeleap")
from routeleap import apps

if os.getuid() == 0:
    raise RuntimeError("Use an ordinary desktop user")

with tempfile.TemporaryDirectory() as td:
    root = Path(td)
    profile = root / "fixture.conf"
    # No real keys. Only the syntax checker reads this profile.
    import base64
    private, public = [base64.b64encode(bytes([n]) * 32).decode() for n in (1, 2)]
    profile.write_text(f"[Interface]\nPrivateKey={private}\nAddress=10.0.0.2/32\n"
                       f"[Peer]\nPublicKey={public}\nAllowedIPs=0.0.0.0/0\n"
                       "Endpoint=192.0.2.1:51820\n")
    profile.chmod(0o600)
    subprocess.run(["routeleap", "--check-profile", profile], check=True, timeout=5)
    exe = root / "scope-test"
    exe.write_text('#!/usr/bin/python3 -I\nimport os, pathlib\n'
                   'pathlib.Path(__file__).with_name("result").write_text('
                   'str(os.getuid()) + "\\n" + pathlib.Path("/proc/self/cgroup").read_text())\n')
    exe.chmod(0o700)
    apps.prepare_slice()
    child = apps.launch(str(exe))
    if child.wait(timeout=12):
        raise RuntimeError("The systemd user launcher failed")
    uid, cgroup = (root / "result").read_text().splitlines()
    if int(uid) != os.getuid() or cgroup != "0::/" + apps._cgroup(os.getuid()) + "/" + child.routeleap_scope:
        raise RuntimeError("Unexpected UID or app scope")
print("PASS: non-root profile validation and systemd user launcher with real cgroup membership")
