#!/bin/bash
# SPDX-License-Identifier: AGPL-3.0-only
set -euo pipefail
test "$(id -u)" -ne 0
umask 077
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
mkdir -p "$work/run" "$work/config"
env -i HOME="$work" XDG_RUNTIME_DIR="$work/run" XDG_CONFIG_HOME="$work/config" \
    LANG=C.UTF-8 PATH=/usr/bin:/bin XDG_SESSION_TYPE=wayland QT_QPA_PLATFORM=wayland \
    WAYLAND_DISPLAY=routeleap-screen dbus-run-session -- bash -eu -o pipefail <<'TEST'
weston --no-config --backend=headless-backend.so --idle-time=0 \
    --width=1440 --height=900 --socket="$WAYLAND_DISPLAY" >"$HOME/weston.log" 2>&1 &
server=$!
trap 'kill "$server" 2>/dev/null || true; wait "$server" || true' EXIT
for i in {1..100}; do
    if [[ -S "$XDG_RUNTIME_DIR/$WAYLAND_DISPLAY" ]]; then break; fi
    sleep .05
done
if [[ ! -S "$XDG_RUNTIME_DIR/$WAYLAND_DISPLAY" ]]; then cat "$HOME/weston.log"; exit 1; fi
timeout 30s /usr/bin/python3 -IB - <<'PY'
import sys, time
sys.path.insert(0, "/usr/lib/routeleap")
from routeleap import gui
from routeleap.client import Session
app = gui.W.QApplication(["routeleap"])
assert app.platformName().startswith("wayland")
panel = gui.Panel(Session(), enable_tray=False)
panel.show()
end = time.monotonic() + 6
while not panel.windowHandle().isExposed() and time.monotonic() < end:
    app.processEvents()
    time.sleep(.005)
assert panel.windowHandle().isExposed()
for lang in ("tr", "en"):
    panel.config["language"] = lang
    panel.translate()
    for n in range(panel.tabs.count()):
        panel.tabs.setCurrentIndex(n)
        app.processEvents()
        assert panel.tabs.currentIndex() == n and panel.tabs.widget(n).isVisible()
        assert not panel.grab().isNull()
assert not panel.session.child and panel.status["state"] == "offline"
panel.quit()
print("PASS: installed Qt Wayland client on Weston, both languages and all tabs")
PY
TEST
