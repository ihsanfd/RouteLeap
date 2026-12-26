#!/bin/bash
# SPDX-License-Identifier: AGPL-3.0-only
# Run once, as the unprivileged runner user, after installing the candidate.
set -euo pipefail
[[ $(id -u) != 0 ]]
umask 077
test_dir=$(cd "$(dirname "$0")" && pwd -P)
work=$(mktemp -d /tmp/routeleap-x11.XXXXXXXX)
trap 'rm -rf -- "$work"' EXIT
mkdir -m700 "$work"/{config,cache,share,run,tmp}
: > "$work/Xauthority"
# Do not reuse a desktop, user bus, credentials, Xauthority or login keyring.
# The package-wide check script exports QT_QPA_PLATFORM=offscreen; explicitly
# exclude it here. xvfb-run owns the display, access cookie and shutdown.
env -i PATH=/usr/bin:/bin HOME="$work" USER="$(id -un)" LOGNAME="$(id -un)" \
    TMPDIR="$work/tmp" XDG_CONFIG_HOME="$work/config" XDG_DATA_HOME="$work/share" \
    XDG_CACHE_HOME="$work/cache" XDG_RUNTIME_DIR="$work/run" LANG=C.UTF-8 \
    QT_QPA_PLATFORM=xcb XDG_SESSION_TYPE=x11 QT_SCALE_FACTOR=1 \
    NO_AT_BRIDGE=1 QT_LINUX_ACCESSIBILITY_ALWAYS_ON=0 \
    xvfb-run -a -f "$work/Xauthority" -s "-screen 0 1500x980x24 -dpi 96 -nolisten tcp" \
    dbus-run-session -- bash -eu -o pipefail -c '
        printf %s "disposable-desktop-test" | gnome-keyring-daemon --unlock --components=secrets >/dev/null
        gnome-keyring-daemon --start --components=secrets >/dev/null
        openbox --sm-disable >"$HOME/openbox.log" 2>&1 &
        wm=$!
        trap "kill $wm 2>/dev/null || true; wait $wm || true" EXIT
        timeout -k 5s 100s /usr/bin/python3 -IB "$1"
    ' desktop-check "$test_dir/desktop_live.py"
