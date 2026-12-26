# SPDX-License-Identifier: AGPL-3.0-only
"""Route only newly launched applications in the signed-in user's own slice."""
import ipaddress
import json
import os
from pathlib import Path
import stat
import subprocess

_SLICE = "routeleap.slice"
_CGROUP = Path("/sys/fs/cgroup")
_MARK = "0x524c01"
_ENV = {"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL": "C"}
_SPECIAL = (
    "0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8",
    "169.254.0.0/16", "172.16.0.0/12", "192.0.0.0/24", "192.0.2.0/24",
    "192.88.99.0/24", "192.168.0.0/16", "198.18.0.0/15", "198.51.100.0/24",
    "203.0.113.0/24", "224.0.0.0/4", "240.0.0.0/4",
)


def _uid(uid):
    if type(uid) is not int or not 0 < uid < 4294967295:
        raise ValueError("App routing requires a regular user")
    return uid


def _cgroup(uid):
    return f"user.slice/user-{_uid(uid)}.slice/user@{uid}.service/{_SLICE}"


def _check_slice(uid):
    name = _cgroup(uid)
    path = _CGROUP / name
    if (not (_CGROUP / "cgroup.controllers").is_file()
            or not (path / "cgroup.procs").is_file() or path.resolve() != path):
        raise RuntimeError("App routing requires an active systemd user slice and cgroup v2")
    return name


def _user():
    uid = os.getuid()
    if uid == 0 or os.geteuid() != uid:
        raise RuntimeError("Applications must run as the desktop user")
    return uid


def prepare_slice():
    uid = _user()
    try:
        subprocess.run(
            ["/usr/bin/systemctl", "--user", "start", _SLICE],
            stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL, check=True, timeout=6,
        )
    except (OSError, subprocess.SubprocessError):
        raise RuntimeError("Cannot start the systemd user slice for apps") from None
    _check_slice(uid)


def launch(executable_path):
    _check_slice(_user())
    if not isinstance(executable_path, str) or not os.path.isabs(executable_path):
        raise ValueError("Select a local application executable")
    mode = os.stat(executable_path).st_mode
    if (not stat.S_ISREG(mode) or mode & (stat.S_ISUID | stat.S_ISGID)
            or not os.access(executable_path, os.X_OK)):
        raise ValueError("Select an executable without special privileges")
    return subprocess.Popen(
        ["/usr/bin/systemd-run", "--user", "--scope", "--collect", "--quiet", "--expand-environment=no",
         "--slice=" + _SLICE, "--", executable_path],
        stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL, close_fds=True, start_new_session=True,
    )


def _run(command, script=None):
    try:
        return subprocess.run(
            command, input=script, text=True, stdout=subprocess.PIPE,
            stderr=subprocess.PIPE, check=True, timeout=5, env=_ENV,
        ).stdout
    except (OSError, subprocess.SubprocessError):
        raise RuntimeError("App routing requires nftables and kernel socket cgroup v2 support") from None


def _local_networks():
    records = json.loads(_run([
        "/usr/sbin/ip", "-j", "-4", "route", "show", "table", "main", "scope", "link",
    ]))
    return {str(ipaddress.IPv4Network(item["dst"])) for item in records
            if item.get("dst", "default") not in ("default", "0.0.0.0/0")
            and item.get("dev") != "rlwg0"}


def _nft(script):
    _run(["/usr/sbin/nft", "-f", "-"], script)


class AppRoutes:
    """The caller owns the corresponding mark rule and WireGuard routing table."""

    def __init__(self, uid: int, endpoint: str, address: str):
        self.uid = _uid(uid)
        self.endpoint = str(ipaddress.IPv4Address(endpoint))
        self.address = str(ipaddress.IPv4Address(address))
        self.table = f"ip rla_{uid}"
        self._active = False
        self._bypass = None

    def _elements(self, ips):
        # Collapse overlaps before sending nft a disjoint interval set.
        nets = [ipaddress.IPv4Network(value) for value in (*_SPECIAL, *_local_networks())]
        nets.extend(ipaddress.IPv4Network((ipaddress.IPv4Address(ip), 32))
                    for ip in (self.endpoint, self.address, *ips))
        return ", ".join(map(str, ipaddress.collapse_addresses(nets)))

    def start(self, exclusions=()):
        if self._active:
            return
        group = _check_slice(self.uid)
        level = group.count("/") + 1
        elements = self._elements(exclusions)
        # One atomic transaction. 'create' rejects an existing table.
        _nft(f"""create table {self.table}
add set {self.table} bypass {{ type ipv4_addr; flags interval; }}
add element {self.table} bypass {{ {elements} }}
add chain {self.table} select_app {{ type route hook output priority mangle; policy accept; }}
add rule {self.table} select_app ip daddr @bypass return
add rule {self.table} select_app fib daddr type != unicast return
add rule {self.table} select_app meta mark 0 meta skuid {self.uid} socket cgroupv2 level {level} "{group}" meta mark set {_MARK}
add chain {self.table} rewrite_source {{ type nat hook postrouting priority srcnat; policy accept; }}
add rule {self.table} rewrite_source meta mark {_MARK} oifname "rlwg0" ip saddr != {self.address} masquerade
""")
        self._active = True
        self._bypass = elements

    def exclude(self, ips: set[str]):
        if not self._active:
            raise RuntimeError("App routing is inactive")
        elements = self._elements(ips)
        if elements != self._bypass:
            _nft(f"flush set {self.table} bypass\nadd element {self.table} bypass {{ {elements} }}\n")
            self._bypass = elements

    def close(self):
        if self._active:
            _nft(f"delete table {self.table}\n")
            self._active = False
            self._bypass = None
