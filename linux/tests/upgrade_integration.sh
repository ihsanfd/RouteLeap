#!/bin/bash
# SPDX-License-Identifier: AGPL-3.0-only
# --verify is an unprivileged post-signing check. Disposable VM fixtures below
# exercise the transaction layer. The installed helper has no test modes.
set -euo pipefail
if [[ ${1:-} == --verify ]]; then
    [[ $EUID != 0 && $# == 3 ]]
    /usr/bin/python3 -IB - "$(dirname "$0")/.." "$2" "$3" <<'PY'
from pathlib import Path
import shutil, subprocess, sys, tempfile
sys.path.insert(0, str(Path(sys.argv[1]).resolve()))
from routeleap import upgrade as u
gh = u.find_gh()
if not gh:
    raise RuntimeError('No trusted GitHub CLI binary found')
with tempfile.TemporaryDirectory() as work:
    package = Path(work) / u.asset(u.CURRENT)
    bundle = Path(work) / u.BUNDLE
    shutil.copyfile(sys.argv[2], package)
    shutil.copyfile(sys.argv[3], bundle)
    print(u.run(gh, '--version', env=dict(u.ENV, HOME=work)).decode().splitlines()[0])
    u.verify(gh, package, bundle)
    u.inspect(package, u.CURRENT)
    print('PASS: cold GitHub CLI verification with empty HOME and no credentials')
    with package.open('ab') as out:
        out.write(b'changed')
    try:
        u.verify(gh, package, bundle)
    except (subprocess.CalledProcessError, ValueError):
        print('PASS: modified package refused')
    else:
        raise RuntimeError('Accepted a modified file')
PY
    exit 0
fi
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
u.run('/usr/bin/dpkg', '--install', base, timeout=None, umask=0o022)
u.smoke(u.CURRENT)
print('PASS: original package reinstalled and verified')
PY
armed=false
