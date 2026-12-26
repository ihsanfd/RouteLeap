# SPDX-License-Identifier: AGPL-3.0-only
"""Route only newly launched applications in the signed-in user's own slice."""
import ipaddress
import json
import math
import os
from pathlib import Path
import re
import secrets
import stat
import subprocess
import time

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
    unit = "rlapp-" + secrets.token_hex(16)
    child = subprocess.Popen(
        ["/usr/bin/systemd-run", "--user", "--scope", "--collect", "--quiet", "--expand-environment=no",
         "--unit=" + unit, "--slice=" + _SLICE, "--", executable_path],
        stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL, close_fds=True, start_new_session=True,
    )
    child.routeleap_scope = unit + ".scope"
    return child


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


_METERS = ("tcp_tx", "tcp_rx", "udp_tx", "udp_rx")


def _scope_identity(path):
    try:
        if (path / "cgroup.procs").is_file() and path.resolve() == path:
            stat_result = path.stat()
            return stat_result.st_dev, stat_result.st_ino
    except (OSError, RuntimeError):
        pass
    return None


def _meter_counts(table):
    try:
        body = json.loads(_run(["/usr/sbin/nft", "-j", "list", "table", *table.split()]))
        result = {}
        for item in body["nftables"]:
            counter = item.get("counter")
            if not counter:
                continue
            name = counter["name"].removeprefix("rlobs_")
            if name not in _METERS or counter["name"] != "rlobs_" + name:
                continue
            value = counter["packets"]
            if name in result or type(value) is not int or value < 0:
                raise ValueError()
            result[name] = value
        if len(result) != len(_METERS):
            raise ValueError()
        return result
    except (ValueError, KeyError, TypeError, AttributeError):
        raise RuntimeError("Could not read application packet counters") from None


class AppRoutes:
    """The caller owns the corresponding mark rule and WireGuard routing table."""

    def __init__(self, uid: int, endpoint: str, address: str, wg_port: int):
        if type(wg_port) is not int or not 1 <= wg_port <= 65535:
            raise ValueError("Invalid WireGuard socket port")
        self.wg_port = wg_port
        self.uid = _uid(uid)
        self.endpoint = str(ipaddress.IPv4Address(endpoint))
        self.address = str(ipaddress.IPv4Address(address))
        self.table = f"ip rla_{uid}"
        self._active = False
        self._bypass = None
        self._observation = None
        self._meter_installed = False
        self._report = None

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

    def observe(self, scope):
        if (not self._active or not isinstance(scope, str)
                or not re.fullmatch(r"rlapp-[0-9a-f]{32}\.scope", scope)):
            raise RuntimeError("Select a running RouteLeap application")
        group = _check_slice(self.uid) + "/" + scope
        path = _CGROUP / group
        identity = _scope_identity(path)
        if identity is None:
            raise RuntimeError("The application scope is unavailable")
        self.stop_observation()
        level = group.count("/") + 1
        table = self.table
        # Expire counting in the kernel even if the UI stops polling.
        lines = [
            f"create set {table} rlobs_live {{ type inet_proto; flags timeout; timeout 60s; }}",
            f"add element {table} rlobs_live {{ tcp, udp }}",
        ]
        for direction, hook in (("tx", "output"), ("rx", "input")):
            chain = f"rlobs_{direction}"
            lines.append(f"create chain {table} {chain} {{ type filter hook {hook} priority 10; }}")
            for proto in ("tcp", "udp"):
                counter = f"rlobs_{proto}_{direction}"
                # Encapsulation can retain the inner socket's cgroup. Exclude
                # the local WireGuard socket, including after peer roaming.
                local = "sport" if direction == "tx" else "dport"
                inner = f"udp {local} != {self.wg_port} " if proto == "udp" else ""
                lines.append(f"add counter {table} {counter}")
                lines.append(
                    f'add rule {table} {chain} meta l4proto {proto} ip protocol @rlobs_live '
                    f'{inner}socket cgroupv2 level {level} "{group}" counter name {counter}'
                )
        _nft("\n".join(lines) + "\n")
        self._meter_installed = True
        if _scope_identity(path) != identity:
            self.stop_observation()
            raise RuntimeError("The application scope changed")
        self._observation = (path, identity, time.monotonic() + 60)

    def read_observation(self):
        if self._observation is None:
            return dict(self._report) if self._report is not None else None
        path, identity, deadline = self._observation
        try:
            counts = _meter_counts(self.table)
        except RuntimeError:
            self.stop_observation()
            raise
        remaining = max(0, min(60, math.ceil(deadline - time.monotonic())))
        if _scope_identity(path) != identity:
            remaining = 0
        report = dict(counts, remaining=remaining, finished=remaining == 0)
        if report["finished"]:
            self.stop_observation()
            self._report = dict(report)
        return report

    def stop_observation(self):
        self._observation = None
        self._report = None
        if self._meter_installed:
            lines = []
            for chain in ("rlobs_tx", "rlobs_rx"):
                lines.append(f"flush chain {self.table} {chain}")
                lines.append(f"delete chain {self.table} {chain}")
            lines.extend(f"delete counter {self.table} rlobs_{name}" for name in _METERS)
            lines.append(f"delete set {self.table} rlobs_live")
            _nft("\n".join(lines) + "\n")
            self._meter_installed = False

    def close(self):
        if self._active:
            _nft(f"delete table {self.table}\n")
            self._active = False
            self._bypass = None
            self._observation = None
            self._meter_installed = False
            self._report = None
