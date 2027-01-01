# SPDX-License-Identifier: AGPL-3.0-only
"""Learn an app only from two different live, unambiguous site routes."""
import ipaddress
import json
import os
from . import preferences
from .engine import lease_time
from .filters import public_name, protected


def evidence(engine):
    """Helper side. Bound the view to verified, installed DNS leases."""
    if engine.pending or not engine.dynamic:
        return []
    now = lease_time()
    unique = {}
    active = {i["target"] for i in engine.items
              if i.get("source") == "learned" and i["result"] == "tunnel"}
    for rule, values in engine.extra:
        host = rule["target"]
        for addr in values:
            if ":" in addr and not getattr(engine.net.profile, "address6", None):
                continue
            valid = (host in active and rule["mode"] == "auto"
                     and rule["expires"] > now and values[addr] == "verified"
                     and addr in engine.net.routes and addr in engine.dynamic.get(host, ())
                     and addr not in engine.base_routes and addr not in engine.exceptions)
            # Another known name or a negative observation vetoes association.
            unique[addr] = (host, rule["expires"]) if valid and addr not in unique else None
    if len(unique) > 256:
        return []
    return [[addr, *data] for addr, data in unique.items() if data]


def enabled(config):
    return (config.get("learn_apps") is True and config.get("app_mode") is True
            and config.get("learning") is True and config.get("game") is False
            and len(config.get("learned_apps", [])) < 16)


def promotions(settings, mapping, observations):
    """Require two live leases. Never pool stale, shared or cross-session matches."""
    if not enabled(settings) or len(mapping) > 256 or len(observations) > 512:
        return []
    from .association import eligible
    rules = preferences.app_rules(settings)
    room = min(16 - len(settings["learned_apps"]), 32 - len(rules))
    if room <= 0:
        return []
    paths = {r["path"] for r in rules} | set(settings["apps"]) | set(settings["learned_apps"])
    names = {os.path.basename(r["path"]) for r in rules if r["match"] == "name"}
    seen = {}
    for path, addr in observations:
        host = mapping.get(addr)
        if (not host or not public_name(host) or protected(host)
                or path in paths or os.path.basename(path) in names):
            continue
        ip = ipaddress.ip_address(addr)
        if ip.is_global and not ip.is_multicast and not ip.is_reserved:
            seen.setdefault(path, set()).add(host)
    output = []
    for path, hosts in sorted(seen.items()):
        if len(hosts) < 2 or not eligible(path):
            continue
        candidate = dict(settings, learned_apps=settings["learned_apps"] + output + [path])
        if any(r["path"] == path and r["mode"] == "tunnel" and r["match"] == "path"
               for r in preferences.app_rules(candidate)):
            output.append(path)
        if len(output) == room:
            break
    return output


def _current(panel):
    state = panel.status
    if (panel.closed or state["state"] != "ready" or not state.get("apps")
            or not state.get("handshake") or not enabled(panel.config)
            or panel.session.revision != state.get("revision")):
        return {}
    now = lease_time()
    return {ip: host for ip, host, deadline in state.get("app_evidence", [])
            if deadline > now and host in panel.config["cached"]}


_PROBE = """
import json, os, sys
if not os.getuid() or os.getuid() != os.geteuid():
    sys.exit(1)
sys.path.insert(0, '/usr/lib/routeleap')
from routeleap.association import snapshot
data = json.loads(sys.stdin.buffer.read(8192))
if not isinstance(data, list) or len(data) > 256:
    sys.exit(1)
result = json.dumps(snapshot(data))
if len(result) <= 65536:
    print(result)
"""


class Recent:
    """Short-lived associations only. No IP history on disk or in the keyring."""
    def __init__(self):
        self.samples = {}

    def join(self, current, found, now):
        # Both names must still have the same current, independently verified
        # addresses. Replacing the executable invalidates its previous sample.
        paths = {}
        for path, addr in found:
            if addr not in current:
                continue
            try:
                st = os.stat(path, follow_symlinks=False)
            except OSError:
                continue
            paths[path] = (st.st_dev, st.st_ino, st.st_ctime_ns)
        self.samples = {key: item for key, item in self.samples.items()
                        if item[0] > now and current.get(key[1]) == item[1]
                        and (key[0] not in paths or paths[key[0]] == item[2])}
        for path, addr in found:
            if path in paths and addr in current and len(self.samples) < 512:
                self.samples[path, addr] = (now + 20, current[addr], paths[path])
        return [pair for pair in self.samples if pair[0] in paths]


class Learner:
    def __init__(self, panel):
        self.panel = panel
        self.job = None
        self.until = 0
        self.blocked = set()
        self.recent = Recent()
        self.generation = None

    def clear(self, removed=()):
        self.recent.samples.clear()
        self.blocked.update(removed)
        if self.job is not None:
            proc, self.job = self.job, None
            proc.kill()
            proc.deleteLater()
        self.until = 0

    def tick(self):
        from PyQt5 import QtCore as C
        panel = self.panel
        now = lease_time()
        if panel.status["state"] != "ready":
            self.clear()
            self.blocked.clear()
            return
        # A fast resume or route replacement need not produce a non-ready
        # panel state. Even an identical address mapping belongs to a new
        # observation window after the helper's network generation changes.
        generation = panel.status.get("network_generation")
        if generation != self.generation:
            self.clear()
            self.generation = generation
        if self.job is not None or now < self.until:
            return
        mapping = _current(panel)
        if not mapping:
            self.recent.samples.clear()
            return
        self.until = now + 5
        proc = self.job = C.QProcess(panel)
        deadline = C.QTimer(proc)
        deadline.setSingleShot(True)
        deadline.timeout.connect(proc.kill)
        proc.setStandardErrorFile(C.QProcess.nullDevice())
        env = C.QProcessEnvironment()
        env.insert("PATH", "/usr/bin:/bin")
        env.insert("LANG", "C.UTF-8")
        proc.setProcessEnvironment(env)

        def finish(code, status=C.QProcess.NormalExit):
            if self.job is not proc:
                return
            self.job = None
            deadline.stop()
            proc.deleteLater()
            if (generation != panel.status.get("network_generation")
                    or code or status != C.QProcess.NormalExit or lease_time() - now >= 2):
                return
            try:
                current = _current(panel)
                valid = {ip: host for ip, host in mapping.items() if current.get(ip) == host}
                data = json.loads(bytes(proc.readAllStandardOutput()))
                observations = self.recent.join(valid, data, lease_time())
                fresh = [p for p in promotions(panel.config, valid, observations) if p not in self.blocked]
            except (OSError, TypeError, ValueError, KeyError):
                return
            if fresh and panel.save(learned_apps=panel.config["learned_apps"] + fresh):
                panel.sync_apps()
                panel.log(panel.t(f"Learned applications added: {len(fresh)}",
                                  f"Öğrenilen uygulama sayısı: {len(fresh)}"))

        proc.finished.connect(finish)
        proc.errorOccurred.connect(lambda err: finish(-1) if err == C.QProcess.FailedToStart else None)
        deadline.start(1800)
        proc.start("/usr/bin/python3", ["-IB", "-c", _PROBE])
        proc.write(json.dumps(sorted(mapping)).encode("ascii"))
        proc.closeWriteChannel()
