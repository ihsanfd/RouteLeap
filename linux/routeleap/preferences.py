# SPDX-License-Identifier: AGPL-3.0-only
"""Linux settings and translation to the small privileged control protocol."""
import fcntl
import os
import stat
from pathlib import Path
import tempfile
import time
from .appwatch import validate_app_rules
from .discovery import valid_scopes
from .filters import Filters, public_name, protected
from .profile import parse_profile

FLAGS = ("doh", "recover", "prefer_ipv4", "learning", "learn_apps", "ads", "trackers", "check_tunnel",
         "auto_check", "dark", "preview_updates", "discord_login")


def defaults():
    return {**{k: k == "preview_updates" for k in FLAGS}, "last_check": 0,
            "last_request": None, "session_events": [],
            "cached": [], "scopes": [], "custom": "", "app_choices": {}, "learned_apps": [],
            "slots": [None]*8, "active": -1}


def validate(d):
    from .intent import valid_history, valid_request
    extra = defaults()
    for k in extra:
        if k in d:
            extra[k] = d[k]
    if (not valid_request(extra["last_request"]) or not valid_history(extra["session_events"])
            or any(type(extra[k]) is not bool for k in FLAGS)
            or type(extra["last_check"]) is not int or extra["last_check"] < 0
            or type(extra["active"]) is not int or not -1 <= extra["active"] < 8
            or type(extra["slots"]) is not list or len(extra["slots"]) != 8
            or type(extra["cached"]) is not list or len(extra["cached"]) > 128
            or any(not public_name(h) or protected(h) for h in extra["cached"])
            or type(extra["app_choices"]) is not dict):
        raise ValueError("Invalid preferences")
    for slot in extra["slots"]:
        if slot is None:
            continue
        if (type(slot) is not dict or set(slot) != {"text", "name"} or type(slot["name"]) is not str
                or not slot["name"].isprintable() or not 0 < len(slot["name"]) <= 128):
            raise ValueError("Invalid stored profile")
        parse_profile(slot["text"])
    if extra["active"] >= 0 and not extra["slots"][extra["active"]]:
        raise ValueError("Missing selected profile")
    valid_scopes(extra["scopes"], d["rules"])
    if len(Filters(extra["ads"], extra["trackers"], extra["custom"]).direct_apps) > 32:
        raise ValueError("At most 32 direct application names")
    for path, choice in extra["app_choices"].items():
        if (path not in d["apps"] or not isinstance(choice, dict)
                or set(choice) != {"match", "mode"} or choice["match"] not in ("path", "name")
                or choice["mode"] not in ("direct", "tunnel")):
            raise ValueError("Invalid application selection")
    validate_learned_apps(extra["learned_apps"], d["apps"])
    return extra


def validate_learned_apps(paths, manual=()):
    if type(paths) is not list or len(paths) > 16:
        raise ValueError("At most 16 learned applications")
    validate_app_rules([dict(path=p, mode="tunnel", match="path") for p in paths])
    if any(p in manual or p.endswith(".desktop") for p in paths):
        raise ValueError("Invalid learned executable")


def _manual(data, direct_names):
    rules = []
    for app in data["apps"]:
        selection = data["app_choices"].get(app, {"mode": "tunnel", "match": "path"})
        if selection["match"] != "name" or os.path.basename(app) not in direct_names:
            rules.append(dict(selection, path=app))
    rules.extend(dict(mode="direct", match="name", path="/"+name) for name in sorted(direct_names))
    return rules


def learned_plan(data, direct_names):
    """Project exact paths without displacing a manual or imported rule."""
    if not data.get("learned_apps"):
        return
    yield from _project(data["learned_apps"], _manual(data, direct_names))


def _project(paths, manual):
    remaining = 32 - len(manual)
    exact = {r["path"]: r["mode"] for r in manual if r["match"] == "path"}
    names = {os.path.basename(r["path"]): r["mode"] for r in manual if r["match"] == "name"}
    for path in paths:
        overrides = (exact.get(path), names.get(os.path.basename(path)))
        if "direct" in overrides:
            yield path, "direct"
        elif "tunnel" in overrides:
            yield path, "manual"
        elif remaining <= 0:
            yield path, "limit"
        else:
            remaining -= 1
            yield path, "tunnel"


def app_rules(data, filters=None):
    if not data["app_mode"] or data["game"]:
        return []
    direct_names = (filters or Filters(custom=data["custom"])).direct_apps
    rules = _manual(data, direct_names)
    # Pausing discovery affects new decisions only.
    paths = data.get("learned_apps", [])
    validate_learned_apps(paths)
    learned = [dict(mode="tunnel", match="path", path=path)
               for path, action in _project(paths, rules) if action == "tunnel"]
    return validate_app_rules(rules + learned)


def options(data):
    policy = Filters(data["ads"], data["trackers"], data["custom"])
    if policy.direct_apps and not data["app_mode"] and not data["game"]:
        raise ValueError("Enable app routing for the imported direct rules.")
    values = {k: data[k] for k in ("ads", "trackers", "custom", "learning", "scopes", "check_tunnel",
                                   "doh", "recover", "prefer_ipv4")}
    values["cached"] = data["cached"]
    values["app_rules"] = app_rules(data, policy)
    return values


def desktop_entry():
    root = Path(os.environ.get("XDG_CONFIG_HOME", ""))
    if not root.is_absolute():
        root = Path.home() / ".config"
    return root / "autostart" / "io.github.ihsanfd.RouteLeap.desktop"


_START = """[Desktop Entry]
Type=Application
Name=RouteLeap
Exec=/usr/bin/routeleap
TryExec=/usr/bin/routeleap
X-GNOME-Autostart-enabled=true
"""


_CONNECT = _START.replace("Exec=/usr/bin/routeleap\n", "Exec=/usr/bin/routeleap --login\n", 1)


def _entry(path):
    try:
        info = path.lstat()
        if (stat.S_ISREG(info.st_mode) and info.st_uid == os.getuid()
                and info.st_size < 2048 and not info.st_mode & 0o022):
            return path.read_bytes()
    except OSError:
        pass
    return None


def startup_state():
    return _entry(desktop_entry()) in (_START.encode(), _CONNECT.encode())


def login_connect():
    return _entry(desktop_entry()) == _CONNECT.encode()


def startup(active, connect=False):
    """Keep older, open-only entries unchanged until a separate explicit opt-in."""
    path = desktop_entry()
    if path.is_symlink() or (path.exists() and not startup_state()):
        raise ValueError("A different login entry already exists.")
    if not active:
        path.unlink(missing_ok=True)
        return
    data = (_CONNECT if connect else _START).encode()
    old = _entry(path)
    if old == data:
        return
    path.parent.mkdir(mode=0o700, exist_ok=True, parents=True)
    fd, tmp = tempfile.mkstemp(dir=path.parent)
    try:
        with os.fdopen(fd, "wb") as out:
            out.write(data)
        if old is None:
            os.link(tmp, path)
        elif _entry(path) == old:
            os.replace(tmp, path)
        else:
            raise ValueError("The login entry changed.")
    finally:
        Path(tmp).unlink(missing_ok=True)


class PanelInstance:
    """Per-user lock. A late --login can request the normal opt-in check."""
    def __init__(self):
        runtime = Path(os.environ.get("XDG_RUNTIME_DIR", ""))
        if not runtime.is_absolute():
            runtime = Path.home() / ".cache"
        self.runtime = runtime / "routeleap-runtime"
        self.lock = self.watcher = self.restore = self.resume = None
        self.waiting = False

    def claim(self, login=False):
        from PyQt5.QtCore import QFileSystemWatcher
        if self.lock is not None:
            return True
        self.runtime.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        parent = self.runtime.parent.stat()
        if parent.st_uid != os.getuid() or parent.st_mode & 0o022:
            raise PermissionError("Unsafe desktop runtime parent")
        self.runtime.mkdir(mode=0o700, exist_ok=True)
        info = self.runtime.lstat()
        if (not stat.S_ISDIR(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o077):
            raise PermissionError("Private desktop runtime directory required")
        path = self.runtime / "routeleap-panel.lock"
        fd = os.open(path, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK, 0o600)
        try:
            info = os.fstat(fd)
            if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid()
                    or info.st_mode & 0o077 or info.st_size or info.st_nlink != 1):
                raise PermissionError("Unsafe desktop lock")
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError:
                # Signal the owner using only metadata. No network listener,
                # process ID, command payload or user-provided file contents.
                # Zero access time signals --login. The owner must still
                # verify its startup entry, intent, profile and session state.
                if login and login_connect():
                    os.utime(fd, ns=(0, time.time_ns()))
                else:
                    os.utime(fd)
                return False
            watcher = QFileSystemWatcher()
            if not watcher.addPath(str(path)):
                raise OSError("Cannot monitor the local desktop lock")
            watcher.fileChanged.connect(self._raise)
            self.watcher, self.lock = watcher, fd
            return True
        finally:
            if self.lock is None:
                os.close(fd)

    def bind(self, restore, resume=None):
        self.restore, self.resume = restore, resume
        if self.waiting:
            self.waiting = False
            self._raise()

    def _raise(self):
        if self.resume and self.lock is not None and os.fstat(self.lock).st_atime_ns == 0:
            self.resume()
        elif self.restore:
            self.restore()
        else:
            self.waiting = True

    def close(self):
        if self.watcher is not None:
            self.watcher.fileChanged.disconnect(self._raise)
            self.watcher.removePaths(self.watcher.files())
            self.watcher = None
        if self.lock is not None:
            os.close(self.lock)
            self.lock = None
        self.restore = self.resume = None
