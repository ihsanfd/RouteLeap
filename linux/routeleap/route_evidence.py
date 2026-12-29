# SPDX-License-Identifier: AGPL-3.0-only
"""Short-lived address observations. No packet logging, payloads or routing decisions."""
import ipaddress
import json
import secrets
from .engine import lease_time
from .guardian import NFT
from .network import IFACE, run

LIMIT = 1024
WINDOW = 30
KINDS = ("direct", "tunnel", "reset")


def _unique(engine):
    # Exclude ambiguity across *all* rows before applying the size limit or
    # choosing rows shown to the user. One known name is still not proof that
    # a given socket belongs to that name (e.g. an unrelated CDN customer).
    seen = {}
    visible = {row["target"] for row in engine.items if row["result"] != "pending"}
    now = lease_time()
    for rule, values in engine.rows + engine.extra:
        target = rule["target"]
        if target not in visible or ("expires" in rule and rule["expires"] <= now):
            target = None
        for value in values:
            addr = ipaddress.ip_address(value)
            if not addr.is_global or addr.is_multicast or getattr(addr, "scope_id", None):
                continue
            key = str(addr)
            if seen.setdefault(key, target) != target:
                seen[key] = None
    return dict([(a, name) for a, name in seen.items() if name][:LIMIT])


def _rules(table, uid):
    # Postrouting runs after application output rules and before source NAT.
    # A reset has to match a recent direct TCP tuple in reverse. The inbound
    # socket is not necessarily available during connection establishment.
    lines = [f"create table {table}",
             f"add chain {table} rl_tx {{ type filter hook postrouting priority 10; }}",
             f"add chain {table} rl_rx {{ type filter hook input priority 10; }}"]
    for v, ip in ((4, "ip"), (6, "ip6")):
        addr = f"ipv{v}_addr"
        lines.append(f"add set {table} watch{v} {{ type {addr}; size {LIMIT}; }}")
        for kind in (*KINDS, "sent"):
            typ = addr if kind != "sent" else f"{addr} . {addr} . inet_service"
            lines.append(f"add set {table} {kind}{v} {{ type {typ}; flags timeout,dynamic; "
                         f"timeout {WINDOW}s; size {4096 if kind == 'sent' else LIMIT}; }}")
        tx = f"add rule {table} rl_tx meta skuid {uid} {ip} daddr @watch{v}"
        for proto in ("tcp", "udp"):
            for kind, comp in (("direct", "!="), ("tunnel", "==")):
                line = (f'{tx} {proto} dport 443 oifname {comp} "{IFACE}" '
                        f'update @{kind}{v} {{ {ip} daddr }}')
                if kind == "direct" and proto == "tcp":
                    line += f" update @sent{v} {{ {ip} saddr . {ip} daddr . tcp sport }}"
                lines.append(line)
        lines.append(f'add rule {table} rl_rx iifname != "{IFACE}" {ip} saddr @watch{v} '
                     f'tcp sport 443 tcp flags & rst == rst {ip} daddr . {ip} saddr . tcp dport '
                     f'@sent{v} update @reset{v} {{ {ip} saddr }}')
    return lines


def _apply(lines):
    run(NFT, "-f", "-", data=("\n".join(lines) + "\n").encode("ascii"))


def _read(table, handle, *, identity_only=False):
    family, name = table.split()
    # No need to transfer or decode thousands of live tuples for an
    # ownership check. Actual status reads still request all elements.
    flags = ("-t",) if identity_only else ()
    rows = json.loads(run(NFT, "-j", "-a", *flags, "list", "table", family, name))["nftables"]
    if [(r["table"]["name"], r["table"]["handle"]) for r in rows if "table" in r] != [(name, handle)]:
        raise ValueError("Observation table changed")
    out = {k: set() for k in KINDS}
    for row in rows:
        obj = row.get("set", {})
        label = obj.get("name", "")
        if label[:-1] not in out or label[-1:] not in ("4", "6"):
            continue
        for elem in obj.get("elem", ()):
            if isinstance(elem, dict):
                elem = elem["elem"]
                if elem.get("expires", 1) <= 0:
                    continue
                elem = elem["val"]
            if isinstance(elem, str):
                out[label[:-1]].add(elem)
    return out


class Evidence:
    def __init__(self, net):
        self.net = net
        self.table = f"inet rlev_{net.uid}_{secrets.token_hex(6)}"
        self.disabled = type(net.uid) is not int or not 0 < net.uid < 4294967295
        self.handle = None
        self.owners = {}
        self.resets = self.previous = frozenset()

    def _sync(self, owners):
        lines = []
        if self.handle is None:
            if not owners:
                return
            lines.extend(_rules(self.table, self.net.uid))
        else:
            # No writes to a replacement table. Refresh all observation sets in
            # the same transaction so an IP can never inherit another label.
            _read(self.table, self.handle, identity_only=True)
            for v in (4, 6):
                for kind in ("watch", "sent", *KINDS):
                    lines.append(f"flush set {self.table} {kind}{v}")
        for v in (4, 6):
            values = ", ".join(a for a in owners if (":" in a) == (v == 6))
            if values:
                lines.append(f"add element {self.table} watch{v} {{ {values} }}")
        _apply(lines)
        if self.handle is None:
            self.net.guard.track("evidence", self.table)
            self.handle = self.net.guard.session.tables["evidence"][1]
        self.owners = owners
        self.previous = frozenset()

    def invalidate(self):
        self.resets = self.previous = frozenset()
        if not self.disabled and self.owners:
            try:
                self._sync({})
            except (OSError, RuntimeError, ValueError, KeyError, TypeError):
                self.disabled = True

    def items(self, engine):
        self.resets = frozenset()
        if self.disabled:
            return engine.items
        try:
            owners = _unique(engine)
            if self.owners != owners:
                self._sync(owners)
                return engine.items
            if not owners:
                return engine.items
            data = _read(self.table, self.handle)
            seen = {kind: frozenset(owners[addr] for addr in values if addr in owners)
                    for kind, values in data.items()}
        except (OSError, RuntimeError, ValueError, KeyError, TypeError):
            self.disabled = True
            return engine.items
        self.resets = seen["reset"] - self.previous
        self.previous = seen["reset"]
        result = []
        for item in engine.items:
            name = item["target"]
            paths = [key for key in ("tunnel", "direct") if name in seen[key]]
            if name in seen["reset"]:
                result.append(dict(item, observed="reset"))
            elif paths:
                result.append(dict(item, observed="both" if len(paths) == 2 else paths[0]))
            else:
                result.append(item)
        return result
