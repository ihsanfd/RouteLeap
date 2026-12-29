# SPDX-License-Identifier: AGPL-3.0-only
"""Route dedicated desktop scopes and explicit launches for one user."""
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

from .appwatch import Scope, Tagged, discover, validate_app_rules
from .identity import SocketIdentity

_SLICE = "routeleap.slice"
_DIRECT_SLICE = "routeleapdirect.slice"
_DIRECT = "0x524c02"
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


def _check_slice(uid, direct=False):
    name = _cgroup(uid)
    if direct:
        name = name.rsplit("/", 1)[0] + "/" + _DIRECT_SLICE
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
            ["/usr/bin/systemctl", "--user", "start", _SLICE, _DIRECT_SLICE],
            stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL, check=True, timeout=6,
        )
    except (OSError, subprocess.SubprocessError):
        raise RuntimeError("Cannot start the systemd user slice for apps") from None
    _check_slice(uid)
    _check_slice(uid, direct=True)


def launch(executable_path, mode="tunnel"):
    if mode not in ("direct", "tunnel"):
        raise ValueError("Choose direct or tunnel")
    direct = mode == "direct"
    _check_slice(_user(), direct)
    if not isinstance(executable_path, str) or not os.path.isabs(executable_path):
        raise ValueError("Select a local application executable")
    flags = os.stat(executable_path).st_mode
    if (not stat.S_ISREG(flags) or flags & (stat.S_ISUID | stat.S_ISGID)
            or not os.access(executable_path, os.X_OK)):
        raise ValueError("Select an executable without special privileges")
    unit = ("rldirect-" if direct else "rlapp-") + secrets.token_hex(16)
    child = subprocess.Popen(
        ["/usr/bin/systemd-run", "--user", "--scope", "--collect", "--quiet", "--expand-environment=no",
         "--unit=" + unit, "--slice=" + (_DIRECT_SLICE if direct else _SLICE), "--", executable_path],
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


def _local_networks6():
    records = json.loads(_run(["/usr/sbin/ip", "-j", "-6", "route", "show", "table", "main"]))
    return {str(ipaddress.IPv6Network(item["dst"])) for item in records
            if item.get("dst", "default") not in ("default", "::/0")
            and item.get("dev") != "rlwg0" and not item.get("gateway")
            and not item.get("via") and not item.get("nexthops")}


def _nft(script):
    _run(["/usr/sbin/nft", "-f", "-"], script)


def _udp_guard(table, dual_stack):
    """Keep short-lived executable ownership across port reuse and app updates.

    Only a socket-tagged tunnel request reaches claim_udp. The input hook sees
    the inverse pre-masquerade tuple after Linux has undone source NAT. Match
    the *receiving socket* as well. No global conntrack marks or packet bodies.
    """
    lines = [f"add counter {table} udp_stale",
             f"add chain {table} claim_udp",
             f"add chain {table} check_udp {{ type filter hook input priority -5; policy accept; }}"]
    for family, ip in (("ipv4", "ip"), ("ipv6", "ip6")):
        if ip == "ip6" and not dual_stack:
            continue
        seen, owners = "used_" + ip, "owner_" + ip
        types = f"{family}_addr . inet_service . {family}_addr . inet_service"
        for name, key in ((seen, types), (owners, types + " . mark")):
            lines.append(f"add set {table} {name} {{ type {key}; flags timeout,dynamic; "
                         "timeout 30s; size 8192; }")
        tx = f"{ip} saddr . udp sport . {ip} daddr . udp dport"
        rx = f"{ip} daddr . udp dport . {ip} saddr . udp sport"
        proto = (f"meta nfproto {family} " if dual_stack else "") + "meta l4proto udp"
        outbound = f"add rule {table} claim_udp {proto}"
        inbound = f'add rule {table} check_udp iifname "rlwg0" {proto}'
        lines.extend([
            f"{outbound} {tx} @{seen} {tx} . meta mark != @{owners} drop",
            f"{outbound} update @{owners} {{ {tx} . meta mark }} update @{seen} {{ {tx} }} return",
            f"{outbound} drop",
            f"{inbound} {rx} . socket mark @{owners} return",
            f"{inbound} {rx} @{seen} counter name udp_stale drop",
        ])
    return "\n".join(lines)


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

    def __init__(self, uid: int, endpoint: str, address: str, wg_port: int, address6=None):
        if type(wg_port) is not int or not 1 <= wg_port <= 65535:
            raise ValueError("Invalid WireGuard socket port")
        self.wg_port = wg_port
        self.uid = _uid(uid)
        self.endpoint = str(ipaddress.IPv4Address(endpoint))
        self.address = str(ipaddress.IPv4Address(address))
        self.address6 = str(ipaddress.IPv6Address(address6)) if address6 else None
        if self.address6 and "%" in self.address6:
            raise ValueError("Scoped IPv6 addresses cannot be tunnel sources")
        self.table = f"{'inet' if self.address6 else 'ip'} rla_{uid}"
        self._active = False
        self._bypass = None
        self._compiled = None
        self._observation = None
        self._meter_installed = False
        self._report = None
        self.sockets = SocketIdentity(dual_stack=bool(self.address6))
        self._rules = []
        self._policy = {}
        self._tokens = {}
        self.app_status = []

    def _elements(self, ips):
        # Collapse overlaps before sending nft a disjoint interval set.
        # Kernel routes may change without a preference change. Re-read both
        # local prefix sets before reusing this session's compiled nft inputs.
        addresses = frozenset(ips)
        local4 = frozenset(_local_networks())
        local6 = frozenset(_local_networks6()) if self.address6 else frozenset()
        key = addresses, local4, local6, self.endpoint, self.address, self.address6
        if self._compiled is not None and key == self._compiled[0]:
            return self._compiled[1].copy()
        ips = [ipaddress.ip_address(value) for value in addresses]
        if any(getattr(a, "scope_id", None) for a in ips):
            raise ValueError("Scoped exceptions must not be routed")
        nets = [ipaddress.IPv4Network(value) for value in (*_SPECIAL, *local4)]
        nets.extend(ipaddress.IPv4Network((ipaddress.IPv4Address(ip), 32))
                    for ip in [self.endpoint, self.address] + [a for a in ips if a.version == 4])
        elements = {"bypass": ", ".join(map(str, ipaddress.collapse_addresses(nets)))}
        if self.address6:
            # Global unicast only. Keep on-link prefixes, transition and
            # documentation ranges, the peer's local address and exceptions out.
            nets6 = [ipaddress.IPv6Network(value) for value in (
                "2001::/23", "2001:db8::/32", "2002::/16", "3fff::/20",
                self.address6, *local6)]
            nets6.extend(ipaddress.IPv6Network((a, 128)) for a in ips if a.version == 6)
            elements["bypass6"] = ", ".join(map(str, ipaddress.collapse_addresses(nets6)))
        self._compiled = key, elements.copy()
        return elements

    def start(self, exclusions=()):
        if self._active:
            return
        group = _check_slice(self.uid)
        direct = _check_slice(self.uid, direct=True)
        level = group.count("/") + 1
        elements = self._elements(exclusions)
        extra = skip = nat = ""
        if self.address6:
            extra = (f"add set {self.table} bypass6 {{ type ipv6_addr; flags interval; }}\n"
                     f"add element {self.table} bypass6 {{ {elements['bypass6']} }}\n")
            skip = (f"add rule {self.table} select_app ip6 daddr != 2000::/3 return\n"
                    f"add rule {self.table} select_app ip6 daddr @bypass6 return\n")
            nat = (f'add rule {self.table} rewrite_source meta mark {_DIRECT} oifname != "rlwg0" '
                   f'ip6 saddr {self.address6} masquerade\n'
                   f'add rule {self.table} rewrite_source meta mark {_MARK} oifname "rlwg0" '
                   f'ip6 saddr != {self.address6} masquerade\n')
        # One atomic transaction. 'create' rejects an existing table.
        _nft(f"""create table {self.table}
add set {self.table} bypass {{ type ipv4_addr; flags interval; }}
add element {self.table} bypass {{ {elements['bypass']} }}
{extra}add chain {self.table} watch_app
add chain {self.table} socket_app
{_udp_guard(self.table, self.address6)}
add chain {self.table} select_app {{ type route hook output priority mangle; policy accept; }}
add rule {self.table} select_app ip daddr @bypass return
{skip}add rule {self.table} select_app fib daddr type != unicast return
add rule {self.table} select_app meta mark 0 meta skuid {self.uid} socket cgroupv2 level {level} "{direct}" oifname "rlwg0" meta mark set {_DIRECT} return
add rule {self.table} select_app meta mark 0 meta skuid {self.uid} socket cgroupv2 level {level} "{direct}" return
add rule {self.table} select_app meta skuid {self.uid} meta mark != 0 jump socket_app
add rule {self.table} select_app meta mark 0 meta skuid {self.uid} jump watch_app
add rule {self.table} select_app meta mark 0 meta skuid {self.uid} socket cgroupv2 level {level} "{group}" meta mark set {_MARK}
add chain {self.table} rewrite_source {{ type nat hook postrouting priority srcnat; policy accept; }}
add rule {self.table} rewrite_source meta mark {_DIRECT} oifname != "rlwg0" ip saddr {self.address} masquerade
add rule {self.table} rewrite_source meta mark {_MARK} oifname "rlwg0" ip saddr != {self.address} masquerade
{nat}""")
        self._active = True
        self._bypass = elements

    def exclude(self, ips: set[str]):
        if not self._active:
            raise RuntimeError("App routing is inactive")
        elements = self._elements(ips)
        if elements != self._bypass:
            _nft("".join(f"flush set {self.table} {name}\nadd element {self.table} {name} {{ {value} }}\n"
                         for name, value in elements.items() if self._bypass[name] != value))
            self._bypass = elements

    def _socket_parent(self, parent):
        # Terminals in login session scopes can be siblings of user@.service.
        # Never move above the desktop account's own cgroup.
        own = f"user.slice/user-{self.uid}.slice"
        return own if parent == f"{own}/user@{self.uid}.service" else parent

    def set_rules(self, rules):
        if not self._active:
            raise RuntimeError("App routing is inactive")
        rules = validate_app_rules(rules)
        group = _check_slice(self.uid).rsplit("/", 1)[0]
        had_tags = bool(self.sockets.rules)
        self.sockets.start(self.uid, _CGROUP / self._socket_parent(group), rules)
        if self.sockets.rules or had_tags:
            lines = [f"flush chain {self.table} socket_app"]
            for index, item in self.sockets.rules.items():
                tag = hex(item.mark)
                select = (f"add rule {self.table} socket_app meta mark {tag} "
                          f"socket mark {tag} ")
                direct = _check_slice(self.uid, direct=True)
                level = direct.count("/") + 1
                launched = select + f'socket cgroupv2 level {level} "{direct}"'
                lines.append(launched + f' oifname "rlwg0" meta mark set {_DIRECT} return')
                lines.append(launched + " return")
                if rules[index]["mode"] == "direct":
                    lines.append(select + f'oifname "rlwg0" meta mark set {_DIRECT}')
                else:
                    lines.append(select + "meta l4proto udp jump claim_udp")
                    lines.append(select + f"meta mark set {_MARK}")
            try:
                _nft("\n".join(lines) + "\n")
            except RuntimeError:
                self.sockets.close()
                raise
        self._rules = rules
        return self.refresh()

    def _apply_policy(self, policy):
        if policy == self._policy:
            return
        if not self._alive(policy):
            raise RuntimeError("Application scope changed before routing")
        lines = [f"flush chain {self.table} watch_app"]
        for scope, mode in sorted(policy.items()):
            level = scope.group.count("/") + 1
            # Entry is already restricted by UID, direct IP exclusions and
            # unicast checks. Only override RouteLeap's own site table, leaving
            # other policy routes alone. A direct exception also vetoes the
            # blanket tunnel applied to an explicit panel launch.
            rule = (f'add rule {self.table} watch_app socket cgroupv2 '
                    f'level {level} "{scope.group}"')
            if mode == "direct":
                lines.append(rule + f' oifname "rlwg0" meta mark set {_DIRECT}')
                if "/routeleap.slice/" in scope.group:
                    lines.append(rule + " accept")
            else:
                lines.append(rule + f" meta mark set {_MARK}")
        _nft("\n".join(lines) + "\n")
        self._policy = policy
        if not self._alive(policy):
            raise RuntimeError("Application scope changed during routing")

    def refresh(self):
        if not self._active:
            raise RuntimeError("App routing is inactive")
        try:
            parent = _check_slice(self.uid).rsplit("/", 1)[0]
            policy, groups, status = discover(self.uid, _CGROUP, parent, self._rules,
                                              self.sockets.rules, self._socket_parent(parent))
            self._apply_policy(policy)
        except (OSError, RuntimeError):
            # Never let a previous positive match stand after discovery failed.
            self._tokens = {}
            self.app_status = [dict(state="unavailable", count=0, scope="")
                               for _ in self._rules]
            self._apply_policy({})
            if self._observation and self._observation[0].startswith("matched-"):
                self.stop_observation()
            raise RuntimeError("Cannot verify dedicated application scopes") from None
        old = {members: token for token, members in self._tokens.items()}
        current = {}
        for i, (row, group) in enumerate(zip(status, groups)):
            row["socket_match"] = (any(isinstance(x, Tagged) for x in group)
                                   or (not group and i in self.sockets.rules))
            if group:
                members = tuple(sorted(group))
                token = old.get(members) or "matched-" + secrets.token_hex(16)
                old[members] = token
                current[token] = members
                row["scope"] = token
        self._tokens = current
        self.app_status = status
        if self._observation is not None:
            token = self._observation[0]
            if token.startswith("matched-") and token not in self._tokens:
                # Do not count newly unrelated processes in a once-valid scope.
                self.stop_observation()
        return status

    def _alive(self, members):
        return all(_scope_identity(_CGROUP / scope.group) == scope.identity for scope in members)

    def observe(self, scope):
        if not self._active or not isinstance(scope, str):
            raise RuntimeError("Select a running RouteLeap application")
        if re.fullmatch(r"matched-[0-9a-f]{32}", scope):
            self.refresh()
            members = self._tokens.get(scope)
            if not members or not self._alive(members):
                raise RuntimeError("The selected application is no longer isolated")
        elif re.fullmatch(r"(?:rlapp|rldirect)-[0-9a-f]{32}\.scope", scope):
            group = _check_slice(self.uid, scope.startswith("rldirect-")) + "/" + scope
            identity = _scope_identity(_CGROUP / group)
            if identity is None:
                raise RuntimeError("The application scope is unavailable")
            members = (Scope(group, identity),)
        else:
            raise RuntimeError("Select a running RouteLeap application")
        self.stop_observation()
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
                for member in set(members):
                    if isinstance(member, Tagged):
                        if any(isinstance(x, Tagged) and x.mark == member.mark and x < member
                               for x in members):
                            continue
                        lines.append(
                            f'add rule {table} {chain} meta l4proto {proto} meta l4proto @rlobs_live '
                            f'{inner}socket mark {hex(member.mark)} counter name {counter}'
                        )
                        continue
                    level = member.group.count("/") + 1
                    lines.append(
                        f'add rule {table} {chain} meta l4proto {proto} meta l4proto @rlobs_live '
                        f'{inner}socket cgroupv2 level {level} "{member.group}" counter name {counter}'
                    )
        _nft("\n".join(lines) + "\n")
        self._meter_installed = True
        if not self._alive(members):
            self.stop_observation()
            raise RuntimeError("The application scope changed")
        self._observation = (scope, members, time.monotonic() + 60)

    def read_observation(self):
        if self._observation is None:
            return dict(self._report) if self._report is not None else None
        _, members, deadline = self._observation
        try:
            counts = _meter_counts(self.table)
        except RuntimeError:
            self.stop_observation()
            raise
        remaining = max(0, min(60, math.ceil(deadline - time.monotonic())))
        if not self._alive(members):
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
        self.sockets.close()
        if self._active:
            _nft(f"delete table {self.table}\n")
            self._active = False
            self._bypass = None
            self._compiled = None
            self._observation = None
            self._meter_installed = False
            self._report = None
            self._policy = {}
            self._tokens = {}
            self._rules = []
            self.app_status = []
