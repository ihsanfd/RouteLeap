# SPDX-License-Identifier: AGPL-3.0-only
"""Authenticated desktop preferences. Key retrieval is never delegated to root."""
import functools
import json
import re
import secrets
import subprocess

from cryptography.fernet import Fernet, InvalidToken

LIMIT = 12 * 1024 * 1024


class Locked(ValueError):
    def __init__(self):
        super().__init__("Unlock your desktop keyring to save or read RouteLeap data.")


def _secret(action, slot, value=None):
    try:
        command = ["/usr/bin/secret-tool", action]
        if action == "store":
            command.append("--label=RouteLeap Linux")
        command += ["application", "io.github.ihsanfd.RouteLeap", "vault", slot]
        p = subprocess.run(command, input=value or b"", capture_output=True,
                           timeout=20, close_fds=True, check=True)
        return p.stdout.strip()
    except (OSError, subprocess.SubprocessError):
        raise Locked() from None


@functools.lru_cache(maxsize=2)
def _existing(slot):
    if not re.fullmatch("[a-f0-9]{32}", slot):
        raise Locked()
    try:
        return Fernet(_secret("lookup", slot))
    except ValueError:
        raise Locked() from None


def create():
    slot = secrets.token_hex(16)
    material = Fernet.generate_key()
    _secret("store", slot, material)
    if _secret("lookup", slot) != material:
        raise Locked()
    return slot


def seal(data, slot):
    payload = json.dumps(data, ensure_ascii=False, separators=(',', ':')).encode()
    wrapped = dict(format="RouteLeap-linux-v2", vault=slot,
                   sealed=_existing(slot).encrypt(payload).decode())
    result = json.dumps(wrapped)
    if len(result) > LIMIT:
        raise ValueError("Preferences too large.")
    return result


def open_data(data):
    if not isinstance(data, dict) or data.get("format") != "RouteLeap-linux-v2":
        raise Locked()
    try:
        slot = data["vault"]
        result = json.loads(_existing(slot).decrypt(data["sealed"].encode("ascii")))
        if not isinstance(result, dict):
            raise Locked()
        return result, slot
    except (ValueError, InvalidToken, AttributeError, TypeError, KeyError):
        raise Locked() from None
