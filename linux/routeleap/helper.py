# SPDX-License-Identifier: AGPL-3.0-only
"""Bounded, session-scoped standard I/O channel. No listener and no arbitrary commands."""
import json
import os
import resource
import select
import signal
import sys
import time

from .features import Features
from .engine import Decisions, peer_candidates, validate
from .network import Network, NetworkError
from .profile import parse_profile

MAX_REQUEST = 10 * 1024 * 1024


def send(event, **values):
    print(json.dumps({"event": event, **values}, separators=(",", ":")), flush=True)


def settle_returns(net, interrupted):
    """Bounded grace on normal UI disconnect. WireGuard processes RX in kernel."""
    from pathlib import Path
    from .network import IFACE
    rx = Path("/sys/class/net", IFACE, "statistics/rx_packets")
    until = time.monotonic() + .25
    quiet = 0
    try:
        previous = int(rx.read_text("ascii"))
        for _ in range(5):
            if interrupted() or net.index != net.link_index():
                return
            remaining = until - time.monotonic()
            if remaining <= 0:
                return
            time.sleep(min(.05, remaining))
            value = int(rx.read_text("ascii"))
            quiet = quiet + 1 if value == previous else 0
            if quiet >= 2:
                return
            previous = value
    except (OSError, ValueError):
        return


def main():
    polkit = "PKEXEC_UID" in os.environ
    uid = int(os.environ.get("PKEXEC_UID", os.getuid()))
    if os.geteuid() != 0 or not 0 <= uid < 4294967295 or len(sys.argv) != 1:
        return 1
    os.umask(0o077)
    os.chdir("/")
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    os.environ.clear()
    os.environ.update(PATH="/usr/sbin:/usr/bin:/sbin:/bin", LANG="C.UTF-8", HOME="/root")
    net = engine = features = None
    stopped = False
    def stop(*args):
        nonlocal stopped
        stopped = True
    for sig in (signal.SIGINT, signal.SIGTERM, signal.SIGHUP):
        signal.signal(sig, stop)

    revision = 0
    observed = None

    def stop_observation():
        nonlocal observed
        observed = None
        if net.apps and net.app_started:
            try:
                net.apps.stop_observation()
            except (RuntimeError, OSError, ValueError):
                send("error", message="Could not remove the observation counters. Disconnect to clean up.")

    def status():
        sample = None
        if observed and net.apps:
            try:
                current = net.apps.read_observation()
                if current:
                    sample = dict(current, scope=observed)
            except (RuntimeError, OSError, ValueError, KeyError):
                stop_observation()
                send("error", message="Cannot read application packet counters.")
        previous = net.endpoint
        counters = net.counters()
        if net.endpoint != previous:
            send("info", message="Trying another IPv4 address for the same WireGuard peer.")
        send("status", state="ready", revision=revision, routes=len(net.routes), learned=engine.learned,
             apps=bool(net.app_started), observation=sample, items=engine.items, **features.status(), **counters)

    if polkit:
        send("authorized")
    pending = bytearray()
    start = time.monotonic()
    next_status = 0
    rc = 0
    try:
        while not stopped:
            if net is None and time.monotonic() - start > 30:
                raise ValueError("Initial request timed out.")
            if select.select([0], [], [], 0.15)[0]:
                data = os.read(0, 65536)
                if not data:
                    break
                pending += data
                if len(pending) > MAX_REQUEST:
                    raise ValueError("Request too large.")
                while b"\n" in pending and not stopped:
                    raw, pending = pending.split(b"\n", 1)
                    msg = json.loads(raw)
                    if not isinstance(msg, dict):
                        raise ValueError("Invalid request.")
                    op = msg.get("op")
                    if op in ("update", "reset", "forget", "apps", "cancel_check"):
                        revision += 1
                    if op == "disconnect":
                        if net is not None:
                            settle_returns(net, lambda: stopped)
                        stopped = True
                    elif op == "connect" and net is None:
                        rules = validate(msg.get("rules"))
                        if type(msg.get("apps")) is not bool:
                            raise ValueError("Invalid app setting.")
                        profile = parse_profile(msg.get("profile"))
                        peer = peer_candidates(profile)
                        if not peer:
                            raise ValueError("No usable public IPv4 address for the WireGuard hostname.")
                        net = Network(uid, profile, peer[0], alternatives=peer[1:])
                        net.start(msg["apps"], msg.get("game", False))
                        engine = Decisions(net, net.endpoints)
                        options = msg.get("options", {})
                        features = Features(engine, options, send)
                        features.begin(rules, options.get("scopes", []))
                        features.start(options)
                    elif engine is None:
                        raise ValueError("Connect first.")
                    elif op == "update":
                        rules = msg.get("rules")
                        scopes = msg.get("scopes", [])
                        features.begin(rules, scopes)
                        features.configure(rules, scopes, msg.get("learning", features.discovery.enabled))
                        send("info", message="Resolving changes. Previous rules remain active until applied.")
                    elif op == "reset":
                        features.begin(engine.rules, list(features.discovery.scopes), reset=True)
                        features.configure(engine.rules, list(features.discovery.scopes),
                                           features.discovery.enabled, reset=True)
                    elif op == "forget":
                        host = msg.get("host")
                        if isinstance(host, str):
                            if features.job and features.job[0] == host:
                                features.cancel_check()
                            features.forget(host)
                            features.discovery.tick()
                            next_status = 0
                    elif op == "repair":
                        features.request(msg.get("host"))
                    elif op == "check_tunnel":
                        features.request("www.cloudflare.com", True)
                    elif op == "apps":
                        if not net.app_started:
                            raise ValueError("App routing is off.")
                        features.app_rules = msg["rules"]
                        net.apps.set_rules(features.app_rules)
                        next_status = 0
                    elif op == "cancel_check":
                        features.cancel_check()
                        features.discovery.tick()
                        next_status = 0
                    elif op in ("observe", "stop_observation"):
                        stop_observation()
                        if op == "observe":
                            try:
                                if not net.app_started or not isinstance(msg.get("scope"), str):
                                    raise ValueError("Not available")
                                net.apps.observe(msg["scope"])
                                observed = msg["scope"]
                            except (RuntimeError, OSError, ValueError):
                                send("error", message="Cannot observe this app. Check that it is running in RouteLeap.")
                        next_status = 0
                    elif op in ("diagnose", "status"):
                        if engine.pending:
                            if op == "diagnose":
                                send("info", message="Waiting for the latest routing decisions.")
                        else:
                            status()
                            if op == "diagnose":
                                send("info", message="WireGuard handshake and byte counters checked. "
                                     "An idle peer may need traffic before a handshake.")
                    else:
                        raise ValueError("Unsupported operation.")
                    del msg, raw
            if stopped or engine is None:
                continue
            now = time.monotonic()
            features.poll_network()
            changed = features.tick()
            if engine.finish():
                features.tick()
                changed = True
            if changed or (now >= next_status and (not engine.pending or observed)):
                status()
                next_status = now + (1 if observed else 3)
            if not engine.pending and now >= engine.next_refresh:
                engine.begin(engine.rules, refresh=True)
    except BrokenPipeError:
        pass
    except Exception as exc:
        rc = 1
        try:
            if type(exc) in (ValueError, NetworkError, RuntimeError):
                send("error", message=str(exc)[:170])
            else:
                send("error", message="Session failed. Check Linux networking dependencies and profile.")
        except BrokenPipeError:
            pass
    finally:
        if features:
            try:
                features.close()
            except Exception:
                rc = 1
        if engine:
            engine.close()
        if net:
            try:
                net.close()
            except Exception:
                rc = 1
                try:
                    send("error", message="RouteLeap cleanup incomplete. Check the route tables.")
                except BrokenPipeError:
                    pass
    return rc
