# SPDX-License-Identifier: AGPL-3.0-only
"""Unprivileged desktop side of a single Polkit-authorized session."""
import json
import os
import stat
import subprocess

from . import apps
from .engine import validate
from .profile import parse_profile, MAX_PROFILE_BYTES


def read_profile(path, *, nofollow=False):
    fd = os.open(path, os.O_RDONLY | os.O_CLOEXEC | os.O_NONBLOCK | (os.O_NOFOLLOW if nofollow else 0))
    with os.fdopen(fd, "rb") as f:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise ValueError("Choose a regular WireGuard profile file.")
        data = f.read(MAX_PROFILE_BYTES + 1)
    if len(data) > MAX_PROFILE_BYTES:
        raise ValueError("Profile too large.")
    try:
        text = data.decode()
    except UnicodeError:
        raise ValueError("Expected a UTF-8 WireGuard configuration.") from None
    parse_profile(text)
    return text


class Session:
    def __init__(self):
        self.child = None
        self.confirm_profile = None
        self.authorization_cancelled = False
        self.active_apps = False
        self.outgoing = self.incoming = b""
        self.approved = self.closing = False
        self.launched = []
        self.observed = None
        self.scopes = {}
        self.options = {}
        self.managed = None
        self.reported = False
        self.revision = 0

    def _enqueue(self, obj):
        if not self.child or self.closing:
            raise ValueError("No active session.")
        message = (json.dumps(obj, ensure_ascii=False) + "\n").encode("utf-8")
        if len(message) + len(self.outgoing) > 9 * 1024 * 1024:
            raise ValueError("Session busy. Retry after the pending change.")
        self.outgoing += message
        if obj["op"] in ("update", "reset", "forget", "apps", "cancel_check"):
            self.revision += 1

    def connect(self, profile_path, rules, apps_enabled, game=False):
        if self.child is not None:
            raise ValueError("A session is already open.")
        if game and apps_enabled:
            raise ValueError("Game mode and whole-app routing cannot run together.")
        validate(rules)
        profile = self.managed if self.managed else read_profile(profile_path)
        self.managed = None
        parse_profile(profile)
        self.scopes = {}
        self.revision = 0
        if self.confirm_profile is not None:
            self.confirm_profile(profile)
        if apps_enabled:
            apps.prepare_slice()
        self.child = subprocess.Popen(
            ["/usr/bin/pkexec", "--disable-internal-agent", "/usr/lib/routeleap/helper"],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
            bufsize=0, close_fds=True)
        os.set_blocking(self.child.stdout.fileno(), False)
        os.set_blocking(self.child.stdin.fileno(), False)
        self.authorization_cancelled = False
        self.approved = self.closing = self.reported = self.active_apps = False
        self.outgoing = self.incoming = b""
        payload = dict(op="connect", profile=profile, rules=rules, apps=apps_enabled, game=game)
        if self.options:
            payload["options"] = self.options
        try:
            self._enqueue(payload)
        except Exception:
            self.disconnect()
            raise

    def update(self, rules):
        validate(rules)
        self._enqueue(dict(op="update", rules=rules, scopes=self.options.get("scopes", []),
                           learning=self.options.get("learning", False)))

    def watch(self, rules):
        self._enqueue(dict(op="apps", rules=rules))
        self.scopes = {}
        self.options["app_rules"] = rules

    def repair(self, host):
        self._enqueue(dict(op="repair", host=host))

    def forget(self, host):
        self._enqueue(dict(op="forget", host=host))

    def cancel_check(self):
        self._enqueue(dict(op="cancel_check"))

    def try_now(self):
        self._enqueue(dict(op="try_now"))

    def check_tunnel(self):
        self._enqueue(dict(op="check_tunnel"))

    def diagnose(self):
        self._enqueue(dict(op="diagnose"))

    def reset(self):
        self._enqueue(dict(op="reset"))

    def launch(self, executable_path):
        if not self.active_apps or self.closing:
            raise ValueError("Enable app routing and reconnect first.")
        name = os.path.basename(executable_path)
        direct = any(rule["mode"] == "direct" and
                     (rule["path"] == executable_path or rule["match"] == "name"
                      and os.path.basename(rule["path"]) == name)
                     for rule in self.options.get("app_rules", []))
        process = apps.launch(executable_path, "direct") if direct else apps.launch(executable_path)
        process.routeleap_path = executable_path
        self.launched.append(process)

    def observe(self, executable_path):
        if self.active_apps and not self.closing:
            if self.scopes.get(executable_path):
                token = self.scopes[executable_path]
                self._enqueue(dict(op="observe", scope=token))
                self.observed = (token, executable_path)
                return
            for process in reversed(self.launched):
                if process.routeleap_path == executable_path and process.poll() is None:
                    # Only the launch identifier crosses the privilege boundary.
                    self._enqueue(dict(op="observe", scope=process.routeleap_scope))
                    self.observed = (process.routeleap_scope, executable_path)
                    return
        raise ValueError("Wait for a dedicated application group or launch this app from RouteLeap.")

    def stop_observation(self):
        self._enqueue(dict(op="stop_observation"))
        self.observed = None

    def disconnect(self, graceful=False):
        if (graceful and self.approved and not self.closing and not self.outgoing
                and self.child and not self.child.stdin.closed):
            # A complete request fits in PIPE_BUF. Never block the UI on a
            # busy helper or splice this command into a pending request.
            try:
                os.write(self.child.stdin.fileno(), b'{"op":"disconnect"}\n')
            except OSError:
                pass
        self.closing = True
        self.outgoing = b""
        if self.child and not self.child.stdin.closed:
            # EOF also handles abrupt GUI exit.
            self.child.stdin.close()

    def poll(self):
        events = []
        alive = []
        for launched in self.launched:
            if launched.poll() is None:
                alive.append(launched)
            elif launched.returncode:
                events.append(dict(event="error", message="The application returned an error."))
        self.launched = alive
        if not self.child:
            return events
        code = self.child.poll()
        while True:
            try:
                data = os.read(self.child.stdout.fileno(), 32768)
            except BlockingIOError:
                break
            if not data:
                break
            self.incoming += data
            while b"\n" in self.incoming:
                row, self.incoming = self.incoming.split(b"\n", 1)
                event = json.loads(row)
                if event.get("event") == "authorized":
                    self.approved = True
                    continue
                if event.get("event") == "status":
                    if event.get("revision", 0) != self.revision:
                        # A previous snapshot can arrive after Reset, Forget or
                        # an app edit. It must never repopulate preferences.
                        continue
                    self.active_apps = event.get("apps", False)
                    self.scopes = {row["path"]: row["scope"] for row in event.get("applications", [])
                                   if row.get("scope") and row.get("path")}
                    sample = event.pop("observation", None)
                    if sample and self.observed and sample.pop("scope", None) == self.observed[0]:
                        event["observation"] = dict(sample, executable=self.observed[1])
                if event.get("event") == "error":
                    self.reported = True
                events.append(event)
        if code is not None:
            self.authorization_cancelled = code == 126 and not self.approved and not self.closing
            if code != 0 and not self.reported and not self.closing:
                events.append(dict(event="error", message="Authorization cancelled or helper unavailable. "
                                   "Check the desktop Polkit agent." if not self.approved else "Session stopped."))
            self.child.stdout.close()
            self.child.stdin.close()
            self.child = None
            self.outgoing = self.incoming = b""
            self.active_apps = False
            self.observed = None
            self.scopes = {}
            self.options = {}
            events.append(dict(event="status", state="offline"))
        elif self.outgoing and self.approved:
            try:
                self.outgoing = self.outgoing[os.write(self.child.stdin.fileno(), self.outgoing):]
            except BlockingIOError:
                pass
            except BrokenPipeError:
                self.outgoing = b""
        return events

    def close(self):
        self.disconnect()
