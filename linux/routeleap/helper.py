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
from .dnsproxy import StubPending
from .engine import Decisions, DirectUnavailable, lease_time, peer_candidates, validate
from .monitor import Monitor
from .reconnect import Health, Backoff
from .route_evidence import Evidence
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
    profile = evidence = health = None
    startup_retry = Backoff()
    startup_monitor = None
    rechecked = {}
    next_dns = 0
    replacements = ()
    resume_reason = "peer_dns"

    def release():
        # Never stack an unverified second session on a failed cleanup.
        nonlocal net, engine, features, observed, evidence, health
        old = (features, engine, net)
        net = engine = features = observed = evidence = health = None
        rechecked.clear()
        failed = False
        for obj in old:
            if obj is not None:
                try:
                    obj.close()
                except Exception:
                    failed = True
        if failed:
            raise NetworkError("RouteLeap cleanup incomplete. Check the route tables.")

    def suspend(reason):
        nonlocal rules, options, resume_reason, startup_monitor
        rules = engine.rules
        options.update(scopes=list(features.discovery.scopes), learning=features.discovery.enabled,
                       cached=list(features.discovery.known), app_rules=features.app_rules)
        release()
        resume_reason = reason
        startup_monitor = Monitor()
        startup_retry.failed(lease_time())
        waiting()

    def waiting():
        send("status", state="retrying", reason=resume_reason, revision=revision,
             retry_in=startup_retry.remaining(lease_time()), apps=False, items=[], routes=0)

    def stop_observation():
        nonlocal observed
        observed = None
        if net.apps and net.app_started:
            try:
                net.apps.stop_observation()
            except (RuntimeError, OSError, ValueError):
                send("error", message="Could not remove the observation counters. Disconnect to clean up.")

    def status():
        nonlocal next_dns, replacements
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
        now = lease_time()
        retry = health.update(net, counters, now)
        features.link_health(bool(retry))
        details = features.status()
        items = evidence.items(engine)
        if evidence.resets and not retry:
            for name in sorted(evidence.resets)[:4]:
                if now >= rechecked.get(name, 0):
                    if len(rechecked) >= 128:
                        rechecked.pop(next(iter(rechecked)))
                    rechecked[name] = now + 30
                    features.discovery.recheck_reset(name)
        send("status", state="retrying" if retry else "ready", revision=revision,
             routes=len(net.routes), learned=engine.learned, apps=bool(net.app_started),
             observation=sample, items=items, **details, **counters, **retry)
        if (health.refresh_endpoint(now) and now >= next_dns and not engine.pending
                and profile.endpoint_host != net.endpoint):
            # A hostname can acquire new addresses during a long outage.
            # Rebuild only on changed DNS plus a still silent authenticated path.
            next_dns = now + 60
            candidates = peer_candidates(profile)
            if candidates and (net.endpoint not in candidates or
                               (len(candidates) > 1 and not health.authenticated)):
                fresh = net.counters()
                if fresh["rx"] == counters["rx"] and not fresh["handshake"]:
                    replacements = tuple(ip for ip in candidates if ip != net.endpoint)
                    if net.endpoint in candidates:
                        replacements += (net.endpoint,)


    if polkit:
        send("authorized")
    pending = bytearray()
    start = time.monotonic()
    next_status = 0
    rc = 0
    try:
        while not stopped:
            if profile is None and time.monotonic() - start > 30:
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
                    elif op == "connect" and profile is None:
                        rules = validate(msg.get("rules"))
                        if type(msg.get("apps")) is not bool:
                            raise ValueError("Invalid app setting.")
                        profile = parse_profile(msg.get("profile"))
                        use_apps, game = msg["apps"], msg.get("game", False)
                        options = msg.get("options", {})
                        if not isinstance(options, dict) or type(game) is not bool or (use_apps and game):
                            raise ValueError("Invalid session settings.")
                        startup_monitor = Monitor()
                    elif profile is None:
                        raise ValueError("Connect first.")
                    elif op == "try_now":
                        if health is not None:
                            health.expedite()
                        startup_retry.due = next_status = 0
                    elif engine is None:
                        # A UI edit can already be in the pipe when an exclusion
                        # becomes unavailable. Keep its revision and exact intent.
                        if op == "update":
                            rules = validate(msg.get("rules"))
                            options.update(scopes=msg.get("scopes", []),
                                           learning=msg.get("learning", options.get("learning", False)))
                        elif op == "apps":
                            options["app_rules"] = msg.get("rules")
                        elif op == "forget":
                            options["cached"] = [n for n in options.get("cached", []) if n != msg.get("host")]
                        elif op == "reset":
                            options["cached"] = []
                        elif op not in ("diagnose", "status", "cancel_check", "stop_observation",
                                       "repair", "check_tunnel", "observe"):
                            raise ValueError("Unsupported operation.")
                        waiting()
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
            if stopped or profile is None:
                continue
            if replacements and engine is not None:
                suspend("tunnel")
            if engine is None:
                if startup_monitor.poll():
                    replacements = ()
                    startup_retry.due = 0
                if lease_time() < startup_retry.due:
                    continue
                peer = replacements or peer_candidates(profile)
                if not peer:
                    resume_reason = "peer_dns"
                    startup_retry.failed(lease_time())
                    waiting()
                    continue
                if stopped:
                    break
                replacements = ()
                net = Network(uid, profile, peer[0], alternatives=peer[1:])
                net.start(use_apps, game)
                engine = Decisions(net, net.endpoints)
                features = Features(engine, options, send)
                evidence = Evidence(net)
                health = Health()
                features.begin(rules, options.get("scopes", []))
                try:
                    features.start(options)
                except StubPending:
                    # Do not snapshot half-applied rules. Keep the original
                    # request and retry only after all owned resources closed.
                    release()
                    resume_reason = "network"
                    startup_retry.failed(lease_time())
                    send("info", message="Waiting for the local DNS service to start.")
                    waiting()
                    continue
                next_status = 0
            now = time.monotonic()
            if features.poll_network():
                health.expedite()
                evidence.invalidate()
                rechecked.clear()
                next_status = 0
            changed = features.tick()
            try:
                finished = engine.finish()
            except DirectUnavailable:
                # No selective policy is safe until exclusions can be applied.
                suspend("network")
                continue
            if finished:
                startup_retry.reset()
                features.tick()
                changed = True
            if changed or (now >= next_status and (not engine.pending or observed)):
                status()
                next_status = now + (1 if observed or health.reason else 3)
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
        try:
            release()
        except NetworkError as exc:
            rc = 1
            try:
                send("error", message=str(exc))
            except BrokenPipeError:
                pass
    return rc
