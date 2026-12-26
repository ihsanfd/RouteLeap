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


def offline_enrollment(peer_key):
    """Exercise installed WireGuard tools without registering or saving a device."""
    import json
    import socket
    from unittest.mock import patch
    from routeleap import enroll
    from routeleap.profile import parse_profile

    # No sockets, name resolution or real HTTP. The mocked response contains
    # only a syntactically valid peer key and a provider-shaped test hostname.
    with patch.object(socket, "getaddrinfo", side_effect=RuntimeError("DNS forbidden")), \
            patch.object(socket.socket, "connect", side_effect=RuntimeError("Sockets forbidden")), \
            patch.object(enroll.http.client, "HTTPSConnection") as https:
        response = https.return_value.getresponse.return_value
        response.status = 201
        response.length = 0
        response.read1.side_effect = [json.dumps({
            "config": {"interface": {"addresses": {"v4": "172.16.0.2/32"}},
                       "peers": [{"public_key": peer_key,
                                  "endpoint": {"host": "fixture.cloudflareclient.com:2408"}}]}
        }).encode(), b""]
        profile_text = enroll.register(accepted=True)
        parsed = parse_profile(profile_text)
        request = https.return_value.request
        if request.call_count != 1 or parsed.endpoint_port != 2408:
            raise RuntimeError("Unexpected offline enrollment request or profile")
        method, path, body, headers = request.call_args.args
        # Obtain the exact private key that would reach wg setconf. Only the
        # tool's stdin carries it and its value is never printed or persisted.
        rendered = parsed.config("192.0.2.1")
        secret = next(line.split(" = ", 1)[1] for line in rendered.splitlines()
                      if line.startswith("PrivateKey = "))
        derived = subprocess.run(["/usr/bin/wg", "pubkey"], input=secret + "\n",
                                 text=True, capture_output=True, check=True, timeout=5).stdout.strip()
        from routeleap.profiles_ui import profile_identity
        if base64.b64encode(profile_identity(profile_text)).decode() != derived:
            raise RuntimeError("Managed profile identity differs from wg pubkey")
        if (method != "POST" or path != "/v0a5641/reg" or not derived
                or json.loads(body).get("key") != derived
                or secret in body or secret in str(headers)):
            raise RuntimeError("Offline enrollment keys failed independent verification")
    print("PASS: real wg genkey and pubkey with synthetic WARP HTTP only")


offline_enrollment(public)
