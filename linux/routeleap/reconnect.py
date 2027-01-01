# SPDX-License-Identifier: AGPL-3.0-only
"""Retry inside one authorized session. No background daemon or stored keys."""
import base64
import json
import math
import random
from .network import IFACE, WG, NetworkError, ip, run

_DELAYS = (1, 2, 4, 8, 15, 30, 60)


class Backoff:
    def __init__(self):
        self.reset()

    def reset(self):
        self.step = 0
        self.due = 0

    def failed(self, now):
        seconds = _DELAYS[self.step]
        self.step = min(self.step + 1, len(_DELAYS) - 1)
        self.due = now + random.uniform(.9 * seconds, seconds)

    def remaining(self, now):
        return max(0, math.ceil(self.due - now))


def has_route(net):
    # Query the transport route, not the user's site-specific policy. A VPN
    # can legitimately route the peer without a system-wide default route.
    try:
        rows = json.loads(ip("-j", "route", "get", net.endpoint))
        return bool(rows and rows[0].get("dev") not in (None, IFACE, "lo")
                    and rows[0].get("type", "unicast") == "unicast")
    except (NetworkError, ValueError):
        return False


def wake_peer(net):
    """Request a kernel WireGuard keepalive without any application payload."""
    if net.profile._keepalive:
        # A configured keepalive already gives the kernel a retransmit clock.
        return
    key = base64.b64encode(net.profile._public).decode("ascii")
    current = run(WG, "show", IFACE, "persistent-keepalive").split()
    if current not in ([key, "off"], [key, "0"]) or net.index != net.link_index():
        raise NetworkError("WireGuard peer or keepalive setting changed. Check the session.")
    # Transitioning from disabled to enabled queues an empty authenticated
    # packet. Restore the disabled setting immediately on this ephemeral link.
    args = (WG, "set", IFACE, "peer", key, "persistent-keepalive")
    run(*args, "25")
    if net.index != net.link_index():
        raise NetworkError("WireGuard link changed during peer check.")
    run(*args, "off")


class Health:
    """Separate route absence, authenticated peer liveness and an idle session.

    A failed site check must never tear down a working tunnel. Kernel roaming
    and retransmission keep working while the panel waits in the background.
    """
    def __init__(self):
        self.retry = Backoff()
        self.retry_since = self.silent_since = None
        self.reason = None
        self.rx = self.tx = 0
        self.started = self.authenticated = False
        self.next_path = 0
        self.path = None

    def expedite(self):
        self.retry.due = self.next_path = 0

    def update(self, net, sample, now):
        if now >= self.next_path:
            self.path = has_route(net)
            self.next_path = now + 3
        rx, tx = sample["rx"], sample["tx"]
        incoming, outgoing = rx > self.rx, tx > self.tx
        self.rx, self.tx = rx, tx
        if incoming or sample["handshake"]:
            self.authenticated = True
            self.silent_since = None
        elif outgoing and self.silent_since is None:
            self.silent_since = now
        just_started = self.path and not self.started
        if just_started:
            wake_peer(net)
            self.started = True
            if not self.authenticated:
                self.silent_since = now

        if not self.path:
            reason = "network"
        elif self.silent_since is not None and now - self.silent_since >= 18:
            reason = "tunnel"
        else:
            reason = None
        if self.reason == "network" and self.path and not just_started and not reason:
            # Startup and a due tunnel retry already wake the same peer below
            # or above. Request only one keepalive when the route returns.
            wake_peer(net)
        if reason != self.reason:
            self.retry.reset()
            self.retry_since = now if reason else None
            self.reason = reason
        if not reason:
            return {}
        if now >= self.retry.due:
            if self.path:
                wake_peer(net)
            self.retry.failed(now)
        return dict(reason=reason, retry_in=self.retry.remaining(now))

    def refresh_endpoint(self, now):
        # Allow the built-in three initial failovers and WireGuard's own
        # retries to run first. Never replace an authenticated roaming peer.
        return (self.reason == "tunnel" and self.retry_since is not None
                and now - self.retry_since >= 120)
