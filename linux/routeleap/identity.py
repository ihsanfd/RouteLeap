# SPDX-License-Identifier: AGPL-3.0-only
"""Optional per-executable socket marks. No pinned maps or persistent hooks."""
import ctypes as c
import json
import os
from pathlib import Path
import pwd
import secrets
import socket
import stat
import struct
import subprocess
from typing import NamedTuple

_OBJECT = Path("/usr/lib/routeleap/identity.bpf.o")
_CREATE = 2  # BPF_CGROUP_INET_SOCK_CREATE
_KEY = struct.Struct("=QQII256s")

# Only the unprivileged account resolves configured paths. The helper neither
# opens an IPC-supplied file as root nor executes the selected binary.
_STAT = r"""
import json, os, stat, sys
for i, path in enumerate(json.load(sys.stdin)):
    if not path:
        continue
    try:
        if os.path.realpath(path) != path or not os.access(path, os.X_OK):
            continue
        info = os.stat(path)
        if (info.st_nlink == 1 and stat.S_ISREG(info.st_mode)
                and not info.st_mode & (stat.S_ISUID | stat.S_ISGID)):
            print(i, info.st_dev, info.st_ino)
    except OSError:
        continue
"""


class SocketRule(NamedTuple):
    mark: int
    device: int
    inode: int

    def matches(self, proc):
        if self.inode == 0:
            return True
        info = (proc / "exe").stat()
        return (info.st_dev, info.st_ino, info.st_nlink) == (self.device, self.inode, 1)


def _identities(uid, rules):
    paths = [r["path"] if r["match"] == "path" else None for r in rules]
    result = {i: (0, 0) for i, path in enumerate(paths) if path is None}
    if any(paths):
        data = subprocess.run(
            ["/usr/bin/python3", "-IB", "-c", _STAT],
            cwd="/", input=json.dumps(paths), text=True, stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL, check=True, timeout=2,
            user=uid, group=pwd.getpwuid(uid).pw_gid, extra_groups=(),
            env={"LC_ALL": "C.UTF-8"})
        for line in data.stdout.splitlines():
            i, dev, ino = map(int, line.split())
            if 0 <= i < len(paths) and paths[i] and ino > 0:
                result[i] = dev, ino
    return result


def _pack(cookie, uid, dev, ino, name):
    raw = os.fsencode(name)
    if not 0 < len(raw) <= 255 or b"\0" in raw:
        raise ValueError("Invalid executable name")
    return _KEY.pack(cookie, ino, (os.major(dev) << 20) | os.minor(dev), uid, raw)


def _lib():
    lib = c.CDLL("libbpf.so.1", use_errno=True)
    ptr, num, string = c.c_void_p, c.c_int, c.c_char_p
    for fn, result, arguments in (
        (lib.bpf_object__open_file, ptr, [string, ptr]),
        (lib.libbpf_get_error, c.c_long, [ptr]),
        (lib.bpf_object__load, num, [ptr]),
        (lib.bpf_object__close, None, [ptr]),
        (lib.bpf_object__find_map_fd_by_name, num, [ptr, string]),
        (lib.bpf_object__find_program_by_name, ptr, [ptr, string]),
        (lib.bpf_program__fd, num, [ptr]),
        (lib.bpf_map_update_elem, num, [num, ptr, ptr, c.c_uint64]),
        (lib.bpf_link_create, num, [num, num, num, ptr]),
    ):
        fn.argtypes, fn.restype = arguments, result
    return lib


def _attach(path, entries, dual_stack):
    lib = _lib()
    obj = lib.bpf_object__open_file(os.fsencode(_OBJECT), None)
    if not obj or lib.libbpf_get_error(obj):
        raise OSError("Socket identity object rejected")
    try:
        if lib.bpf_object__load(obj):
            raise OSError("Kernel socket identity unavailable")
        prog = lib.bpf_object__find_program_by_name(obj, b"identify")
        fd = lib.bpf_object__find_map_fd_by_name(obj, b"identities")
        if not prog or fd < 0:
            raise OSError("Socket policy unavailable")
        for key, mark in entries:
            value = (c.c_uint32 * 2)(mark, int(dual_stack))
            if lib.bpf_map_update_elem(fd, key, value, 1):
                raise OSError("Cannot prepare executable policy")
        group = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC | os.O_NOFOLLOW)
        try:
            # bpf_link_create detaches on fd close, including process death.
            # No legacy attach fallback, which would survive the helper.
            link = lib.bpf_link_create(lib.bpf_program__fd(prog), group, _CREATE, None)
            if link < 0:
                raise OSError("Cannot create scoped socket link")
            return link
        finally:
            os.close(group)
    finally:
        lib.bpf_object__close(obj)


def plan(uid, rules, ids, cookie, previous=None):
    by_name = {os.path.basename(row["path"]): i for i, row in enumerate(rules)
               if row["match"] == "name"}
    previous = previous or {}
    marks, entries, used = {}, [], set(previous.values())
    for i, (dev, ino) in ids.items():
        row = rules[i]
        name = os.path.basename(row["path"])
        wide = by_name.get(name)
        # Exact entries have precedence in the kernel. Do not shadow a
        # broader direct exclusion with a more specific positive route.
        if ino and wide is not None and rules[wide]["mode"] == "direct" and row["mode"] != "direct":
            continue
        key = _pack(cookie, uid, dev, ino, name)
        # A learned application can join a live session. Keep other selected
        # sockets valid only when the exact identity and policy are unchanged.
        tag = previous.get((key, row["path"], row["mode"]))
        if tag is None:
            tag = secrets.randbits(32)
            while tag < 0x01000000 or tag in used:
                tag = secrets.randbits(32)
        used.add(tag)
        marks[i] = SocketRule(tag, dev, ino)
        entries.append((key, tag))
    return marks, entries


class SocketIdentity:
    def __init__(self, *, dual_stack=False):
        self._dual_stack = dual_stack
        self.fd = None
        self.rules = {}
        self.previous = {}

    def start(self, uid, group, rules):
        if not rules or not _OBJECT.is_file():
            self.close()
            return
        try:
            ids = _identities(uid, rules)
            if not ids:
                self.close()
                return
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
                cookie = int.from_bytes(sock.getsockopt(socket.SOL_SOCKET,
                                        getattr(socket, "SO_NETNS_COOKIE", 71), 8), "little")
            marks, entries = plan(uid, rules, ids, cookie, self.previous)
            previous = {(key, rules[i]["path"], rules[i]["mode"]): mark
                        for i, (key, mark) in zip(marks, entries)}
            if previous != self.previous:
                self.close()
                self.fd = _attach(group, entries, self._dual_stack)
                self.previous = previous
            self.rules = marks
        except (OSError, ValueError, AttributeError, OverflowError, KeyError,
                struct.error, subprocess.SubprocessError):
            # Dedicated cgroups and explicit launches remain available.
            self.close()

    def close(self):
        self.rules = {}
        self.previous = {}
        if self.fd is not None:
            os.close(self.fd)
            self.fd = None
