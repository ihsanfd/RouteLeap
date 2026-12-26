# SPDX-License-Identifier: AGPL-3.0-only
"""Match already-isolated, per-user application scopes. Never move a process."""
import os
from pathlib import Path
import re
from typing import NamedTuple

_PROC = Path("/proc")
# Shared launchers, interpreters and terminal emulators are not app identities.
# A process inheriting one of these scopes is also rejected by the whole-group
# membership check below, even if the child happens to match an exact path.
_SHARED = re.compile(
    r"(?:ba|da|z|fi|k|c|tc|a)?sh|busybox|env|systemd(?:-.+)?|dbus-.+|"
    r"(?:python|perl|ruby|node|java|electron|php|wine|qemu)(?:[0-9.]+|[0-9]*-.*)?|"
    r"gnome-(?:shell|terminal.*)|konsole|kitty|alacritty|xterm|tmux|screen|"
    r"login|sudo|su|sshd?|flatpak|snap|bwrap|dotnet", re.ASCII | re.IGNORECASE)
# Only literal-safe systemd names go to nft. No escaped bytes, quotes or spaces.
_APP = re.compile(r"app\.slice/(?:app-[a-zA-Z0-9_.@:-]{1,120}\.slice/){0,3}"
                  r"(?:app|run)-[a-zA-Z0-9_.@:-]{1,180}\.(?:scope|service)")
_PANEL = re.compile(r"(?:routeleap\.slice/rlapp|routeleapdirect\.slice/rldirect)-"
                    r"[0-9a-f]{32}\.scope")


class Scope(NamedTuple):
    group: str
    identity: tuple[int, int]


class Tagged(NamedTuple):
    group: str
    identity: tuple[int, int]
    mark: int


def validate_app_rules(rows):
    """Validate literal values only. Never follow an IPC-supplied path as root."""
    if type(rows) is not list or len(rows) > 32:
        raise ValueError("Select at most 32 application rules")
    result, seen = [], set()
    for row in rows:
        if type(row) is not dict or set(row) != {"path", "match", "mode"}:
            raise ValueError("Malformed application rule")
        path, match, mode = row["path"], row["match"], row["mode"]
        if (type(path) is not str or not path.startswith("/") or path.startswith("//")
                or not path.isprintable() or len(path.encode()) > 4095
                or path == "/" or path != os.path.normpath(path)
                or path.endswith(" (deleted)") or match not in ("name", "path")
                or mode not in ("direct", "tunnel")):
            raise ValueError("Choose an absolute executable path and a valid application rule")
        name = os.path.basename(path)
        key = match, path if match == "path" else name
        if key in seen:
            raise ValueError("An application rule already exists for this path or name")
        if _SHARED.fullmatch(name):
            raise ValueError("A shared launcher, shell or interpreter cannot be watched")
        seen.add(key)
        result.append(dict(path=path, match=match, mode=mode))
    return result


def _group(proc):
    value = (proc / "cgroup").read_text(encoding="ascii")
    if not value.startswith("0::/") or value.count("\n") != 1 or not value.endswith("\n"):
        raise ValueError("Not a unified systemd cgroup")
    return value[4:-1]


def _belongs(proc, uid):
    return proc.stat().st_uid == uid


def _member(proc, uid, exe, group):
    if (not _belongs(proc, uid) or os.readlink(proc / "exe") != exe
            or _group(proc) != group
            or not os.path.samefile(proc / "ns/net", _PROC / "self/ns/net")):
        return False
    raw = (proc / "status").read_bytes().splitlines()
    return any(line.startswith(b"Uid:") and line.split()[1:] == [str(uid).encode()] * 4
               for line in raw)


def _identity(path):
    info = path.stat()
    return info.st_dev, info.st_ino


def _pids(path):
    with (path / "cgroup.procs").open("rb") as handle:
        data = handle.read(16385)
    if len(data) > 16384:
        return set()
    pids = set(data.split())
    if len(pids) > 512 or not all(pid.isdigit() for pid in pids):
        return set()
    return {pid.decode("ascii") for pid in pids}


def _dedicated(root, group, uid, exe, candidate):
    """Require a stable leaf containing only instances of this exact executable."""
    path = root / group
    identity = _identity(path)
    if path.resolve() != path or any(entry.is_dir() for entry in path.iterdir()):
        return None
    pids = _pids(path)
    if not pids or candidate not in pids:
        return None
    if not all(_member(_PROC / pid, uid, exe, group) for pid in pids):
        return None
    if _identity(path) != identity or pids != _pids(path):
        return None
    return Scope(group, identity)


def discover(uid, root, user_group, rules, sockets=None, socket_parent=None):
    """Return effective group policies and matching observations in rule order."""
    status = [dict(state="waiting", count=0, scope="") for _ in rules]
    matched = [set() for _ in rules]
    policy, examined = {}, set()
    if not rules:
        return policy, matched, status
    paths, names = {}, {}
    for index, row in enumerate(rules):
        if row["match"] == "path":
            paths[row["path"]] = index
        else:
            names[os.path.basename(row["path"])] = index

    prefix = user_group + "/"
    tag_prefix = (socket_parent or user_group) + "/"
    own = 0
    for proc in _PROC.iterdir():
        if not proc.name.isdigit():
            continue
        try:
            if not _belongs(proc, uid):
                continue
            own += 1
            exe = os.readlink(proc / "exe")
        except OSError:
            continue
        if own > 8192 or len(examined) > 256:
            raise RuntimeError("Too many local processes to verify application ownership")
        indexes = [i for i in (paths.get(exe), names.get(os.path.basename(exe))) if i is not None]
        if not indexes:
            continue
        failure = "unavailable"
        scope = None
        try:
            group = _group(proc)
            if (group, exe) in examined:
                continue
            examined.add((group, exe))
            unit = group.removeprefix(prefix)
            if (sockets and group.startswith(tag_prefix) and not unit.startswith("routeleapdirect.slice/")
                    and _member(proc, uid, exe, group)):
                choices = [i for i in indexes if i in sockets and sockets[i].matches(proc)]
                path = root / group
                if choices and path.resolve() == path and (path / "cgroup.procs").is_file():
                    # Exact then basename, matching the socket policy priority.
                    winner = choices[0]
                    mode = rules[winner]["mode"]
                    if mode == "direct" or not any(rules[i]["mode"] == "direct" for i in indexes):
                        tag = Tagged(group, _identity(path), sockets[winner].mark)
                        for i in indexes:
                            if rules[i]["mode"] == mode:
                                matched[i].add(tag)
                            else:
                                status[i]["state"] = "conflict"
                        continue
            if group.startswith(prefix) and (_APP.fullmatch(unit) or _PANEL.fullmatch(unit)):
                scope = _dedicated(root, group, uid, exe, proc.name)
            failure = "shared"
        except (OSError, ValueError, RuntimeError):
            pass
        if not scope:
            for i in indexes:
                status[i]["state"] = failure
            continue
        # Direct always beats overlapping path/name requests and panel tunnels.
        direct = unit.startswith("routeleapdirect.slice/") or any(
            rules[i]["mode"] == "direct" for i in indexes)
        mode = "direct" if direct else "tunnel"
        policy[scope] = mode
        for i in indexes:
            if rules[i]["mode"] != mode:
                status[i]["state"] = "conflict"
            else:
                matched[i].add(scope)
    for row, groups in zip(status, matched):
        row["count"] = len(groups)
        if groups and row["state"] == "waiting":
            row["state"] = "matched"
    return policy, matched, status
