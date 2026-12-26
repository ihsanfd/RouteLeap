#!/bin/bash
# SPDX-License-Identifier: AGPL-3.0-only
# Run in a private D-Bus session on a disposable VM only.
set -eu
test "$(id -u)" != 0
export HOME="$(mktemp -d)"
export XDG_DATA_HOME="$HOME/share" XDG_CONFIG_HOME="$HOME/config" XDG_RUNTIME_DIR="$HOME/run"
mkdir -m700 "$XDG_RUNTIME_DIR" "$XDG_DATA_HOME" "$XDG_CONFIG_HOME"
trap 'rm -rf -- "$HOME"' EXIT
printf %s "ephemeral-dummy-password" | gnome-keyring-daemon --unlock --components=secrets >/dev/null
gnome-keyring-daemon --start --components=secrets >/dev/null
/usr/bin/python3 -IB - <<'PY'
import sys
sys.path.insert(0,'/usr/lib/routeleap')
from routeleap import gui, vault
from routeleap.client import Session
app = gui.W.QApplication([])
w = gui.Panel(Session(), enable_tray=False)
assert w.save(rules=[{"target":"vault-only.org","mode":"direct"}])
path = w.path
assert b"vault-only.org" not in path.read_bytes()
assert (path.stat().st_mode & 0o777) == 0o600
vault._existing.cache_clear()
assert gui.read_config(path) == w.config
print("PASS: desktop Secret Service encryption and settings reopened after key cache clear")
from unittest.mock import patch
from routeleap import preferences
slot = w.config["_vault"]
preferences.startup(True)
assert preferences.startup_state()
assert w.erase_data.isEnabled()
with patch.object(gui.W.QMessageBox, "warning", return_value=gui.W.QMessageBox.Yes):
    w.erase_data.click()
assert w.closed and not path.exists() and not preferences.startup_state()
try:
    vault._existing(slot)
except vault.Locked:
    print("PASS: opted-in erasure of temporary settings, login entry and matching desktop key")
else:
    raise RuntimeError("Desktop key still present")
PY
