# SPDX-License-Identifier: AGPL-3.0-only
"""Installed read-only Connection Doctor inside a disposable loopback namespace."""
import json
from pathlib import Path
import runpy
import subprocess
import sys

sys.path.insert(0, "/usr/lib/routeleap")
from routeleap import diagnostics

fixture = runpy.run_path(str(Path(__file__).with_name("dns_integration.py")))
fixture["guard"]()
fixture["run"]("ip", "link", "set", "lo", "up")


def observe():
    result = subprocess.check_output([sys.executable, "-IB", diagnostics.__file__, "local"],
                                     cwd="/", user=65534, group=65534, extra_groups=(),
                                     text=True, timeout=12)
    return json.loads(result)


with fixture["stubs"]({"localhost": "127.0.0.1"}) as seen:
    data = observe()
    fixture["require"](data["interface"] is False and data["rules"] == 0
                       and data["receipt"] is False, "unexpected local project state")
    fixture["require"](data["udp"] is data["tcp"] is True, "missing loopback DNS replies")
    fixture["require"](seen == [("localhost", "127.0.0.53", tcp) for tcp in (False, True)],
                       "unexpected diagnostic requests")

data = observe()
fixture["require"](data["udp"] is data["tcp"] is False, "dead DNS stubs reported as healthy")
print("PASS: installed unprivileged local doctor reports both live and dead DNS transports")
