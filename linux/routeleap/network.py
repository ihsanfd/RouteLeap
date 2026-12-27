# SPDX-License-Identifier: AGPL-3.0-only
"""Own one ephemeral WireGuard link and isolated IPv4 and optional IPv6 policies."""
import base64
from dataclasses import replace
from pathlib import Path
import fcntl
import ipaddress
import json
import os
import secrets
import stat
import subprocess
import time

from .apps import AppRoutes

IFACE = "rlwg0"
SITES, PROBE = "48931", "48932"
TUNNEL_MARK, DIRECT_MARK = 0x524C01, 0x524C02
PRIORITY = 16571
IP = "/usr/sbin/ip"
WG = "/usr/bin/wg"


class NetworkError(RuntimeError):
    pass


def run(*argv, data=None):
    try:
        r = subprocess.run(argv, input=data or b"", capture_output=True, timeout=5,
                           cwd="/", env={"LC_ALL": "C", "PATH": "/usr/sbin:/usr/bin:/sbin:/bin"})
    except (OSError, subprocess.TimeoutExpired):
        raise NetworkError("Linux networking tools unavailable or timed out.") from None
    if r.returncode:
        # wg can include private keys in stderr on configuration errors.
        raise NetworkError("Linux could not complete " + os.path.basename(argv[0]) +
                           " " + argv[1] + ". Check profile, permissions and conflicts.")
    return r.stdout.decode("utf-8", "replace")


def ip(*args):
    return run(IP, "-4", *args)


def ip6(*args):
    return run(IP, "-6", *args)


def _host_ipv6():
    # Never enable IPv6 for a host that deliberately disabled it.
    try:
        return Path("/proc/sys/net/ipv6/conf/default/disable_ipv6").read_text().strip() == "0"
    except OSError:
        return False


def policy(uid, game):
    ports = ("ipproto", "tcp", "dport", "443") if game else ()
    specs = (("fwmark", hex(DIRECT_MARK), "lookup", "main"),
             ("fwmark", hex(TUNNEL_MARK), "lookup", PROBE),
             ("uidrange", f"{uid}-{uid}", *ports, "lookup", SITES))
    return [("priority", str(PRIORITY + i), *spec) for i, spec in enumerate(specs)]


class Network:
    def __init__(self, uid, profile, endpoint, alternatives=()):
        self.uid, self.profile, self.endpoint = uid, profile, endpoint
        self._alternates = list(alternatives[:3])
        self.endpoints = frozenset([endpoint, *self._alternates])
        self._first_tx = None
        self._baseline = 0
        self.lock = self.index = self.apps = None
        self.guard = None
        self.app_started = False
        self.routes = set()
        self.next_check = 0
        self.rules = []

    def _claim(self):
        ns = os.stat("/proc/self/ns/net").st_ino
        self.lock = os.open(f"/run/routeleap-{ns}.lock",
                            os.O_RDWR | os.O_CREAT | os.O_CLOEXEC | os.O_NOFOLLOW, 0o600)
        st = os.fstat(self.lock)
        if not stat.S_ISREG(st.st_mode) or st.st_uid or st.st_mode & 0o077:
            raise NetworkError("Unsafe runtime lock.")
        try:
            fcntl.flock(self.lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise NetworkError("Another RouteLeap session is active.") from None
        self._claim_family(ip, self.profile.address)
        if self.profile.address6:
            self._claim_family(ip6, self.profile.address6)

    @staticmethod
    def _claim_family(tool, source):
        rows = json.loads(tool("-N", "-j", "rule", "show"))
        tables = {SITES, PROBE}
        if any(str(x.get("table")) in tables or x.get("priority") in range(PRIORITY, PRIORITY + 3)
               or x.get("fwmark") in (hex(TUNNEL_MARK), hex(DIRECT_MARK)) for x in rows):
            raise NetworkError("A routing policy already uses RouteLeap priorities or tables.")
        if any(str(r.get("table")) in tables for r in json.loads(tool("-N", "-j", "route", "show", "table", "all"))):
            raise NetworkError("Another application is using a RouteLeap table.")
        addresses = json.loads(tool("-j", "addr", "show"))
        if any(a.get("local") == source for i in addresses for a in i.get("addr_info", [])):
            raise NetworkError("Profile address is already assigned on this machine.")

    @staticmethod
    def link_index():
        try:
            import socket
            return socket.if_nametoindex(IFACE)
        except OSError:
            return None

    def start(self, want_apps, game=False):
        if type(game) is not bool or (game and want_apps):
            raise NetworkError("Game mode and whole-app routing cannot run together.")
        self.game = game
        if self.profile.address6 and not _host_ipv6():
            self.profile = replace(self.profile, address6=None)
        self._claim()
        cfg = self.profile.config(self.endpoint)
        ip("link", "add", "dev", IFACE, "type", "wireguard")
        self.index = self.link_index()
        if not self.index:
            raise NetworkError("WireGuard link did not appear.")
        run(WG, "setconf", IFACE, "/dev/stdin", data=cfg.encode())
        ip("address", "add", self.profile.address + "/32", "dev", IFACE)
        if self.profile.address6:
            ip6("address", "add", self.profile.address6 + "/128", "dev", IFACE, "nodad")
        alias = "routeleap-" + secrets.token_hex(16)
        ip("link", "set", "dev", IFACE, "mtu", str(self.profile.mtu), "alias", alias, "up")
        # This default is scoped to a dedicated mark. Never replace the host default.
        for tool, source in ((ip, self.profile.address), (ip6, self.profile.address6)):
            if not source:
                continue
            tool("route", "add", "table", PROBE, "default", "dev", IFACE, "src", source)
            for row in policy(self.uid, game):
                tool("rule", "add", *row)
                self.rules.append((tool, row))
        if want_apps:
            if ipaddress.ip_network("0.0.0.0/0") not in self.profile.allowed:
                raise NetworkError("App routing requires a peer with AllowedIPs 0.0.0.0/0.")
            wg_port = int(run(WG, "show", IFACE, "listen-port").strip())
            self.apps = AppRoutes(self.uid, self.endpoint, self.profile.address, wg_port,
                                  address6=self.profile.address6)
            # Defer activation until the first direct exclusions are known.
        from .guardian import Guardian
        self.guard = Guardian(self.lock, self.index, alias, self.uid, game, bool(self.profile.address6))

    def guard_dns(self, table):
        self.guard.track("dns", table)

    def apply(self, wanted, exceptions):
        if not self.index or self.index != self.link_index():
            raise NetworkError("The WireGuard link changed. Session stopped.")
        if self.endpoints.intersection(wanted):
            raise NetworkError("A selected route conflicts with the WireGuard peer.")
        if any(":" in addr and not self.profile.address6 for addr in wanted):
            raise NetworkError("An IPv6 route requires a dual-stack profile and a compatible host.")
        if self.apps:
            exceptions = self.endpoints.union(exceptions)
            if self.app_started:
                self.apps.exclude(exceptions)
            else:
                self.apps.start(exceptions)
                self.app_started = True
                self.guard.track("apps", self.apps.table)
        additions = wanted - self.routes
        for addr in sorted(self.routes - wanted):
            tool, mask = (ip6, "/128") if ":" in addr else (ip, "/32")
            tool("route", "del", "table", SITES, addr + mask, "dev", IFACE)
            self.routes.remove(addr)
        for addr in sorted(wanted - self.routes):
            if ":" in addr:
                tool, mask, source = ip6, "/128", self.profile.address6
            else:
                tool, mask, source = ip, "/32", self.profile.address
            tool("route", "add", "table", SITES, addr + mask, "dev", IFACE, "src", source)
            self.routes.add(addr)
        # Other higher-priority routing policies may win. Never report a path
        # solely because an entry exists in one table.
        now = time.monotonic()
        validate = wanted if now >= self.next_check else additions
        if now >= self.next_check:
            self.next_check = now + 45
        for addr in sorted(validate):
            ports = ("ipproto", "tcp", "dport", "443") if self.game else ()
            tool = ip6 if ":" in addr else ip
            route = json.loads(tool("-j", "route", "get", addr, "uid", str(self.uid), *ports))
            if not route or route[0].get("dev") != IFACE:
                raise NetworkError("A higher-priority network policy conflicts with a selected route.")

    def _initial_retry(self, handshake, tx):
        """Only during startup. Kernel WireGuard owns roaming after authentication."""
        if handshake:
            self._alternates.clear()
        if not self._alternates or tx <= self._baseline:
            return
        now = time.monotonic()
        if self._first_tx is None:
            self._first_tx = now
            return
        if now - self._first_tx < 10:
            return
        key = base64.b64encode(self.profile._public).decode("ascii")
        port = self.profile.endpoint_port
        while self._alternates:
            address = self._alternates.pop(0)
            try:
                route = json.loads(ip("-j", "route", "get", address))
            except (ValueError, NetworkError):
                continue
            if (not route or route[0].get("dev") in (None, "lo", IFACE)
                    or route[0].get("type", "unicast") != "unicast"):
                continue
            # Check both peer identity and current destination immediately
            # before the update. Never reset keys, counters, MTU or keepalive.
            current = run(WG, "show", IFACE, "endpoints").split()
            latest = run(WG, "show", IFACE, "latest-handshakes").split()
            if (current != [key, f"{self.endpoint}:{port}"] or latest != [key, "0"]
                    or self.link_index() != self.index):
                self._alternates.clear()
                return
            run(WG, "set", IFACE, "peer", key, "endpoint", f"{address}:{port}")
            self.endpoint = address
            self._first_tx, self._baseline = None, tx
            return

    def counters(self):
        self.guard.check()
        if self.index != self.link_index() or not self.index:
            raise NetworkError("RouteLeap interface no longer available.")
        handshake = int(run(WG, "show", IFACE, "latest-handshakes").split()[-1])
        rx, tx = map(int, run(WG, "show", IFACE, "transfer").split()[-2:])
        self._initial_retry(handshake, tx)
        return dict(handshake=bool(handshake and 0 <= time.time() - handshake < 180), rx=rx, tx=tx)

    def close(self):
        errors = []
        def remove(fn, *args):
            try:
                fn(*args)
            except Exception:
                errors.append("cleanup")
        if self.apps is not None:
            # The guardian owns the nft table, the helper owns the session
            # socket link. Release it even when closing a fully active table.
            if self.app_started:
                remove(self.apps.sockets.close)
            else:
                remove(self.apps.close)
        self.apps = None
        self.app_started = False
        if self.guard is not None:
            remove(self.guard.close)
            self.guard = None
        else:
            # A partial startup failed before the watcher could be armed.
            if self.index is not None and self.index == self.link_index():
                for tool, row in reversed(self.rules):
                    remove(tool, "rule", "del", *row)
                remove(ip, "link", "del", "dev", IFACE)
        self.rules.clear()
        self.index = None
        if self.lock is not None:
            os.close(self.lock)
            self.lock = None
        if errors:
            raise NetworkError("Some RouteLeap objects could not be removed. Inspect your network before reconnecting.")
