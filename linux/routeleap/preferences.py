# SPDX-License-Identifier: AGPL-3.0-only
"""Linux settings and translation to the small privileged control protocol."""
import os
from pathlib import Path
import tempfile
from .appwatch import validate_app_rules
from .discovery import valid_scopes
from .filters import Filters, public_name, protected
from .profile import parse_profile

FLAGS = ("learning", "ads", "trackers", "check_tunnel", "auto_check", "dark", "preview_updates")


def defaults():
    return {**{k: k == "preview_updates" for k in FLAGS}, "last_check": 0,
            "cached": [], "scopes": [], "custom": "", "app_choices": {},
            "slots": [None]*8, "active": -1}


def validate(d):
    extra = defaults()
    for k in extra:
        if k in d:
            extra[k] = d[k]
    if (any(type(extra[k]) is not bool for k in FLAGS)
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
    Filters(extra["ads"], extra["trackers"], extra["custom"])
    for path, choice in extra["app_choices"].items():
        if (path not in d["apps"] or not isinstance(choice, dict)
                or set(choice) != {"match", "mode"} or choice["match"] not in ("path", "name")
                or choice["mode"] not in ("direct", "tunnel")):
            raise ValueError("Invalid application selection")
    return extra


def app_rules(data, filters=None):
    if not data["app_mode"] or data["game"]:
        return []
    rules = []
    for app in data["apps"]:
        selection = data["app_choices"].get(app, {"mode": "tunnel", "match": "path"})
        rules.append(dict(selection, path=app))
    policy = filters or Filters(custom=data["custom"])
    for name in sorted(policy.direct_apps):
        rules = [r for r in rules if not (r["match"] == "name" and os.path.basename(r["path"]) == name)]
        rules.append(dict(mode="direct", match="name", path="/"+name))
    return validate_app_rules(rules)


def options(data):
    policy = Filters(data["ads"], data["trackers"], data["custom"])
    if policy.direct_apps and not data["app_mode"] and not data["game"]:
        raise ValueError("Enable app routing for the imported direct rules.")
    values = {k: data[k] for k in ("ads", "trackers", "custom", "learning", "scopes", "check_tunnel")}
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


def startup_state():
    path = desktop_entry()
    return path.is_file() and not path.is_symlink() and path.stat().st_size < 2048 and path.read_bytes() == _START.encode()


def startup(active):
    path = desktop_entry()
    if path.is_symlink() or (path.exists() and not startup_state()):
        raise ValueError("A different login entry already exists.")
    if not active:
        path.unlink(missing_ok=True)
    elif not path.exists():
        path.parent.mkdir(mode=0o700, exist_ok=True, parents=True)
        fd, tmp = tempfile.mkstemp(dir=path.parent)
        try:
            with os.fdopen(fd, "w") as out:
                out.write(_START)
            os.link(tmp, path)
        finally:
            os.unlink(tmp)
