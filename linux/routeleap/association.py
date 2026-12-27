# SPDX-License-Identifier: AGPL-3.0-only
"""One desktop-user snapshot of established TLS-port socket ownership.

No packet capture, process arguments, persistent state, elevated worker or IPC.
A destination is only evidence of a connection, never proof of an HTTP hostname.
"""
import errno
import ipaddress
import os
from pathlib import Path
import re
import stat
import sys
import time

from .appwatch import _SHARED

_PROC = Path("/proc")
_APP_ROOTS = ("/opt/", "/home/", "/usr/local/lib/", "/usr/lib/")
_MAX_ADDRESSES = 2048
_MAX_CONNECTIONS = 512
_MAX_PROCESSES = 8192
_MAX_FDS = 65536
_MAX_ROWS = 16384
_MAX_SECONDS = 0.55

# Be deliberately conservative about executable identity. A browser or shared
# broker can use many otherwise unrelated websites from one native process.
_BROWSER = re.compile(
    r"browser|chrom(?:e|ium)|firefox|waterfox|librewolf|floorp|tor-browser|"
    r"brave|edge-browser|msedge|microsoft-edge|opera(?:[-_.]|$)|vivaldi|"
    r"webkit|webengine|webview|webhelper|iceweasel|seamonkey|epiphany|"
    r"thorium|midori|pale[- ]?moon|qutebrowser|falkon|zen-bin|navigator",
    re.ASCII | re.IGNORECASE)
_UNSAFE = re.compile(
    r"(?:routeleap|sudo|polkit|systemd|dbus|gnome|xdg|snap|flatpak|networkmanager|"
    r"openvpn|wireguard|vpn|proxy|openconnect|tor|ssh|curl|wget|git|aria2|rsync|"
    r"terminal|xterm|konsole|alacritty|kitty|busybox|env|bash|fish|zsh|pwsh|shell|"
    r"python|pypy|perl|ruby|node|deno|bun|npm|npx|java|jre|electron|php|lua|tcl|wish|"
    r"awk|mono|wine|proton|qemu|dotnet|ld-linux|gjs|js|chromedriver|steam|code|"
    r"zen|edge|firebird|helper|launcher|updater|update|utility|crashpad|sandbox|"
    r"mount|gpg|apt|dpkg|desktop|nss|openssl|socat|ncat|system|security).*",
    re.ASCII | re.IGNORECASE)


def _user():
    uid = os.getuid()
    if not uid or os.geteuid() != uid:
        raise ValueError("desktop session required")
    return uid


def _trusted_parent(parent, uid):
    info = parent.lstat()
    return (stat.S_ISDIR(info.st_mode) and info.st_uid in (0, uid)
            and not info.st_mode & 0o022)


def _identity(path, uid):
    if (not isinstance(path, str) or not path.isprintable() or len(path.encode()) > 4095
            or not path.startswith(_APP_ROOTS)
            or path.endswith(" (deleted)") or _BROWSER.search(path)):
        return None
    exe = Path(path)
    if (len(exe.parts) < 4 or not exe.name.isascii() or not exe.name[0].isalnum()
            or _SHARED.fullmatch(exe.name) or _UNSAFE.fullmatch(exe.name)
            or any(part in ("..", "Downloads", "tmp", ".cache", "Trash") for part in exe.parts)
            or str(exe.resolve(strict=True)) != path):
        return None
    if not all(_trusted_parent(parent, uid) for parent in exe.parents):
        return None
    before = exe.lstat()
    if not stat.S_ISREG(before.st_mode) or not os.access(path, os.X_OK):
        return None
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK)
    try:
        info = os.fstat(fd)
        if (not os.path.samestat(before, info) or info.st_nlink != 1 or info.st_uid not in (0, uid)
                or info.st_mode & (stat.S_ISUID | stat.S_ISGID | 0o022)):
            return None
        try:
            os.getxattr(fd, "security.capability")
            return None
        except OSError as error:
            if error.errno not in (errno.ENODATA, errno.ENOTSUP):
                return None
        header = os.read(fd, 20)
        if (len(header) != 20 or header[:4] != b"\x7fELF" or header[4] not in (1, 2)
                or header[5] != 1 or int.from_bytes(header[16:18], "little") not in (2, 3)):
            return None
        return info.st_dev, info.st_ino, info.st_ctime_ns
    finally:
        os.close(fd)


def eligible(path):
    """Require a canonical executable, not a launcher alias or script."""
    try:
        return _identity(path, _user()) is not None
    except (OSError, ValueError, RuntimeError):
        return False


def _destinations(addresses):
    if not isinstance(addresses, (list, tuple, set, frozenset, dict)) or len(addresses) > _MAX_ADDRESSES:
        return {}
    result = {}
    for address in addresses:
        if not isinstance(address, str):
            return {}
        ip = ipaddress.ip_address(address)
        if (not ip.is_global or ip.is_multicast or ip.is_reserved
                or address.startswith(("192.0.0.", "192.88.99.")) or address == "195.175.254.2"
                or (ip.version == 6 and (ip.scope_id or ip.packed[0] >> 5 != 1
                                         or ip.sixtofour or ip.teredo))):
            continue
        # /proc/net/tcp6 renders four native-endian 32-bit words.
        key = "".join(f"{int.from_bytes(ip.packed[i:i+4], sys.byteorder):08X}"
                      for i in range(0, len(ip.packed), 4))
        result[(key + ":01BB").encode()] = str(ip)
    return result


def _tcp(uid, destinations, deadline):
    found = {}
    remaining = _MAX_ROWS
    for table, width in (("net/tcp", 13), ("net/tcp6", 37)):
        if not any(len(key) == width for key in destinations):
            continue
        with (_PROC / table).open("rb") as source:
            source.readline(1024)
            for line in source:
                remaining -= 1
                if remaining < 0 or time.monotonic() > deadline:
                    raise TimeoutError()
                fields = line.split()
                if (len(fields) < 10 or fields[3] != b"01" or len(fields[2]) != width
                        or fields[2] not in destinations or int(fields[7]) != uid):
                    continue
                inode = int(fields[9])
                if inode <= 0 or inode in found or len(found) >= _MAX_CONNECTIONS:
                    raise ValueError("ambiguous socket ownership")
                found[inode] = destinations[fields[2]]
    return found


def _owner(proc, uid):
    info = proc.stat()
    if info.st_uid != uid or not os.path.samefile(proc / "ns/net", _PROC / "self/ns/net"):
        return None
    with (proc / "status").open("rb") as f:
        ids = next((r.split()[1:] for r in f.read(4096).splitlines() if r.startswith(b"Uid:")), [])
    if ids != [str(uid).encode()] * 4:
        return None
    path = os.readlink(proc / "exe")
    identity = _identity(path, uid)
    if not identity:
        return None
    exe = (proc / "exe").stat()
    if identity != (exe.st_dev, exe.st_ino, exe.st_ctime_ns):
        return None
    return path, identity, info.st_ino


def _socket(fd):
    info = os.stat(fd)
    return info.st_ino if stat.S_ISSOCK(info.st_mode) else None


def _holders(uid, wanted, deadline):
    owners, ambiguous = {}, set()
    count = 0
    with os.scandir(_PROC) as processes:
        for number, item in enumerate(processes):
            if number >= _MAX_PROCESSES or time.monotonic() > deadline:
                raise TimeoutError()
            if not item.name.isdigit():
                continue
            proc = Path(item.path)
            try:
                if item.stat().st_uid != uid or not os.path.samefile(proc / "ns/net", _PROC / "self/ns/net"):
                    continue
                with os.scandir(proc / "fd") as files:
                    for fd in files:
                        count += 1
                        if count > _MAX_FDS or time.monotonic() > deadline:
                            raise ValueError("snapshot budget")
                        try:
                            inode = _socket(fd.path)
                        except OSError:
                            continue
                        if inode not in wanted:
                            continue
                        # Ignore inherited sockets even if a browser or interpreter
                        # would have been excluded as a candidate in its own right.
                        if inode in owners:
                            if owners[inode][0] != proc:
                                ambiguous.add(inode)
                            continue
                        try:
                            owners[inode] = (proc, fd.path, _owner(proc, uid))
                        except OSError:
                            ambiguous.add(inode)
            except OSError:
                continue  # A process may exit during enumeration.
    return {i: row for i, row in owners.items() if i not in ambiguous and row[2]}


def snapshot(addresses):
    """Return distinct (absolute executable path, verified destination) pairs."""
    try:
        uid = _user()
        wanted = _destinations(addresses)
        if not wanted:
            return []
        deadline = time.monotonic() + _MAX_SECONDS
        first = _tcp(uid, wanted, deadline)
        if not first:
            return []
        owners = _holders(uid, first, deadline)
        final = _tcp(uid, wanted, deadline)
        pairs = set()
        for inode, (proc, fd, identity) in owners.items():
            if time.monotonic() > deadline:
                return []
            if (final.get(inode) == first[inode] and _socket(fd) == inode
                    and _owner(proc, uid) == identity and _socket(fd) == inode):
                pairs.add((identity[0], first[inode]))
        return sorted(pairs) if time.monotonic() <= deadline else []
    except (OSError, ValueError, RuntimeError):
        return []
