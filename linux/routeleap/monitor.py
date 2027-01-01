# SPDX-License-Identifier: AGPL-3.0-only
"""Observe Linux main-table uplinks and suspend time without sending probes."""
import fcntl
from pathlib import Path
import socket
import struct
import time

from .network import IFACE

_INTERVAL = 3.0
_SKIP = {"lo", IFACE}


def _rows(name):
    try:
        return [line.split() for line in Path("/proc/net", name).read_text("ascii").splitlines()]
    except FileNotFoundError:
        return []  # IPv6 can be disabled at boot.


def _address(interface):
    # Linux SIOCGIFADDR returns the primary IPv4 in sockaddr_in.sin_addr.
    # This control socket is neither connected nor bound and sends no packets.
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        request = struct.pack("256s", interface.encode("ascii"))
        return fcntl.ioctl(sock, 0x8915, request)[20:24]


def _best(routes):
    if not routes:
        return ()
    metric = min(r[0] for r in routes)
    return tuple(sorted((dev, via) for cost, dev, via in routes if cost == metric))


def _up(flags):
    # RTF_UP without RTF_REJECT.
    return int(flags, 16) & 0x201 == 1


def resolver_scope():
    """Capture only local resolver context in memory, with a bounded read."""
    # Order matters during IPv6 or DHCP transitions even if all server
    # addresses were already present in the old configuration.
    servers, suffixes = {}, {}
    for path in ("/etc/resolv.conf", "/run/systemd/resolve/resolv.conf"):
        try:
            with Path(path).open("rb") as data:
                raw = data.read(65537)
        except FileNotFoundError:
            continue
        except OSError:
            return (), ("",)
        if len(raw) > 65536:
            return (), ("",)
        for line in raw.decode("ascii", "replace").lower().splitlines():
            fields = line.partition("#")[0].partition(";")[0].split()
            if len(fields) < 2:
                continue
            if fields[0] == "nameserver":
                servers.setdefault(fields[1], None)
            if fields[0] in ("search", "domain"):
                suffixes.update(dict.fromkeys(v.rstrip(".") for v in fields[1:] if v != "."))
    return tuple(servers), tuple(suffixes)


def _snapshot():
    v4 = _best([
        (int(r[6]), r[0], r[2]) for r in _rows("route")
        if len(r) >= 8 and r[0] not in _SKIP and r[1] == r[7] == "00000000" and _up(r[3])
    ])
    v6 = _best([
        (int(r[5], 16), r[9], r[4]) for r in _rows("ipv6_route")
        if len(r) == 10 and r[9] not in _SKIP and r[1] == r[3] == "00" and _up(r[8])
    ])
    if not v4 and not v6:
        return None
    devices = {dev for dev, _ in v6}
    # Do not treat rotation of temporary IPv6 addresses as an uplink switch.
    global_v6 = [(r[5], r[0], int(r[4], 16)) for r in _rows("if_inet6")
                 if len(r) == 6 and r[5] in devices and r[3] == "00" and not int(r[4], 16) & 0x48]
    stable = tuple(sorted((dev, addr) for dev, addr, flags in global_v6 if not flags & 1))
    return tuple((dev, via, _address(dev)) for dev, via in v4), v6, stable, resolver_scope(), bool(global_v6)


def _sample():
    try:
        return _snapshot()
    except (OSError, ValueError):
        # DHCP renewal can briefly leave a route without an assigned address.
        return None


def _suspended():
    return time.clock_gettime(time.CLOCK_BOOTTIME) - time.monotonic()


class Monitor:
    """Call poll() from the helper loop. Only confirmed changes emit events."""
    def __init__(self):
        self._sleep = _suspended()
        self._next = time.monotonic() + _INTERVAL
        self._last = _sample()
        self.has_ipv6 = bool(self._last and self._last[-1])
        self._missing = 0
        self._candidate = None
        self.reason = ""

    def poll(self):
        sleep = _suspended()
        now = time.monotonic()
        resumed = sleep - self._sleep >= 1.0
        self._sleep = sleep
        if not resumed and now < self._next:
            return False
        self._next = now + _INTERVAL
        current = _sample()
        if resumed:
            self._candidate = None
            self._missing = 0
            self._last = current
            self.has_ipv6 = bool(current and current[-1])
            self.reason = "resume"
            return True
        if current is None:
            self._candidate = None
            self._missing += 1
            if self._missing >= 2:
                # Refresh after recovery, never during a missing-link interval.
                self._last = None
                self.has_ipv6 = False
            return False
        self._missing = 0
        if current == self._last:
            self._candidate = None
            return False
        if current != self._candidate:
            self._candidate = current
            return False
        self._last, self._candidate = current, None
        self.has_ipv6 = current[-1]
        self.reason = "uplink"
        return True
