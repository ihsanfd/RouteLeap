#!/bin/bash
# SPDX-License-Identifier: AGPL-3.0-only
# Disposable Ubuntu runner only. Local fixtures exercise the transaction layer,
# not release provenance. No test modes or file inputs in the installed helper.
set -euo pipefail
[[ $EUID == 0 && $# == 1 && -d /home/runner/work ]] || {
    echo 'Run in the disposable GitHub Ubuntu VM, as root, with the installed package file.' >&2
    exit 2
}
tmp=$(mktemp -d)
armed=false
cleanup() {
    if $armed; then dpkg --install "$tmp/current.deb"; fi
    rm -rf -- "$tmp"
}
trap cleanup EXIT
install -m600 "$1" "$tmp/current.deb"
[[ $(dpkg-deb -f "$tmp/current.deb" Package) == routeleap ]]
[[ $(dpkg-deb -f "$tmp/current.deb" Version) == "$(dpkg-query -W -f='${Version}' routeleap)" ]]
cd "$tmp"
dpkg-deb -R current.deb candidate
sed -i 's/^Version: .*/Version: 9999.0.0/' candidate/DEBIAN/control
echo '__version__ = "9999.0.0"' >>candidate/usr/lib/routeleap/routeleap/__init__.py
dpkg-deb --build --root-owner-group candidate working.deb
echo 'raise RuntimeError("intentional startup failure")' >>candidate/usr/lib/routeleap/routeleap/gui.py
dpkg-deb --build --root-owner-group candidate broken.deb
armed=true
/usr/bin/python3 -IB - <<'PY'
from pathlib import Path
import sys
sys.path.insert(0, '/usr/lib/routeleap')
from routeleap import upgrade as u
base, working, broken = [Path(p).resolve() for p in ('current.deb', 'working.deb', 'broken.deb')]
candidate = 'linux-v9999.0.0'
u.inspect(base, u.CURRENT)
u.inspect(working, candidate)
u.inspect(broken, candidate)
u.smoke(u.CURRENT)
if u.transaction(base, broken, candidate) != u.RESTORED:
    raise RuntimeError('Expected failed GUI to roll back and pass readiness')
u.smoke(u.CURRENT)
print('PASS: failed GUI startup automatically restored original package')
if u.transaction(base, working, candidate) != 0:
    raise RuntimeError('Valid update failed')
u.smoke(candidate)
print('PASS: working upgrade, desktop and Rust engine checks')
u.install(base)
u.smoke(u.CURRENT)
print('PASS: original package reinstalled and verified')
PY
armed=false
