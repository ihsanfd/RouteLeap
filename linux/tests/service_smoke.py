# SPDX-License-Identifier: AGPL-3.0-only
"""Explicitly opt in to two real public GETs using the installed Linux client."""
import os
import subprocess
import sys


def main(argv):
    if argv != ["--public-get"] or not os.getuid() or os.getuid() != os.geteuid():
        print("Run as an ordinary user with --public-get to contact Discord and Roblox.")
        return 2
    passed = True
    for name in ("discord", "roblox"):
        try:
            p = subprocess.run(["/usr/bin/python3", "-I", "-B",
                                "/usr/lib/routeleap/routeleap/service_probe.py", "--public-get", name],
                               env={"PATH": "/usr/bin:/bin", "LANG": "C.UTF-8"}, timeout=15,
                               stdin=subprocess.DEVNULL, capture_output=True, text=True)
            code = p.stdout.strip()
            if code not in ("ok", "dns", "network", "tls", "content", "denied", "redirect", "http", "timeout"):
                code = "timeout" if p.returncode == -14 else "error"
            passed &= code == "ok" and p.returncode == 0
        except (OSError, subprocess.TimeoutExpired):
            code = "error"
            passed = False
        print(f"{name} public HTTPS: {code}", flush=True)
    print("Checks public content only. No sign-in, WebSocket, voice or game session tested.")
    return 0 if passed else 1


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
